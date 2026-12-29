//! SQLite persistence for the hub tables (Reference schemas, "Database schema").
//!
//! The in-memory `HubState` stays the hot path; this store is the durable copy.
//! Every accepted share is written in one transaction (share row, receipt, the
//! miner's score and the ledger state) before the engine returns, so a restart
//! reloads exactly the receipts the hub issued. `shares` and `receipts` live
//! only here (they grow at the share rate); everything else is also held in
//! memory and loaded at startup.
//!
//! Differences from the reference DDL, all forced by retention or by the engine:
//! `receipts` is keyed by an integer `seq` (the API's paging cursor) with
//! `share_hash` UNIQUE and carries `local_target` and `d_fp_after` so the signed
//! receipt can be rebuilt; foreign keys are not declared because `shares` is
//! pruned long before the `receipts` and `hub_shares` that reference it;
//! `shares.local_target` is the compact nBits form; and `hub_meta`,
//! `binding_state`, `aliases`, `pay_scripts` and `standalone_blocks` hold
//! engine state the reference schema has no table for. u128 values are decimal
//! strings throughout. A miner that mines as its payout address (ADR-006 §6)
//! has a `bindings` row with no event: `event_id` is its address id and
//! `raw_event` is `null` (schema version 2; version 1 had none, and a version-1
//! database is upgraded in place). `snapshots.version` is the snapshot's format
//! version (amendment 15), which fixes its header bytes and the layout of its
//! `leaves`. Schema version 3 added the column; an older database gains it on
//! open, with every snapshot it holds at version 1, which is what they are.
//!
//! Each path keeps its own ledger (TDR 06 §5.1): `ledger_state`, `scores`,
//! `snapshots`, `rescales`, `receipts`, `shares`, `workers` and
//! `ledger_entries` carry the path of each row, and a snapshot is keyed by
//! `(snapshot_seq, path)`, each path numbering its own. Schema version 4
//! writes upstream rows: it adds `standalone_blocks.path` (a block found on
//! an upstream job is the hub's, not a snapshot's to split) and indexes
//! receipts by `(npub, path, seq)`. An older database is upgraded in place;
//! everything it holds is federation, the column's default, and it gains an
//! empty upstream ledger. The version is raised so an older build, which
//! reads one ledger and prunes snapshots and receipts without regard to path,
//! refuses the file.
//!
//! Schema version 5 adds the SV2 upstream link's tables (TDR 06 §5.2, steps 3
//! and 4): `pool_shares`, every hub share that met its upstream job's pool
//! target with the pool's verdict, and `upstream_outages`, each interval the
//! pool or its JDS was unreachable or refused custom jobs. An older database
//! gains both, empty, on open; the version is raised so an older build, which
//! would neither write nor keep them, refuses the file. Neither is pruned yet:
//! step 5's statements read them.
//!
//! Schema version 6 adds the upstream path's FPPS accounting (TDR 06 §5.5 to
//! §5.7, step 5): `upstream_terms` (the hub's kind-1383 terms chain),
//! `upstream_rates` (each settled UTC day's `R` and `T`), `upstream_days`
//! (what the hub owes each miner per day and terms version, as credited),
//! `upstream_payments` (the pool's payments to the hub's upstream payout
//! script, as its blocks show them) and `ledger_entries.period_day` (the day
//! an upstream credit, fee or donation is for). The chain scan's next height
//! and its last block's hash are `hub_meta` keys. An older database gains the
//! tables and the column (null on every older entry) on open.
//!
//! Schema version 7 adds `split_auto` (TDR 06 §5.4, step 6): each UTC day's
//! `split=auto` federation fraction as the hub computed it from the share
//! chain, with its inputs (the share range searched, the shares counted and
//! left out, the Q64 mean of their ratios), the terms version whose split
//! parameters it
//! used and when. An older database gains the table, empty, on open.
//!
//! Schema version 8 adds `key_rotations`. Version 9 adds `distributions.raw`: a
//! distribution `bitcoind`'s wallet signed is written with its ledger entries and
//! this transaction before it is sent, and is `built` until it is. The version is
//! raised so an older build, which would never send one, refuses the file.
//!
//! Added without a version bump, since an older build ignores them: `block_rewards`
//! (`getblockstats` of each block the upstream payment scan read, for a pruned node's
//! settlement), and the indexes `entries_block`, `distribution_outputs_npub` and
//! `receipts_upstream_work`, which replaces `receipts_upstream_time`. A distribution or
//! sweep is committed with `synchronous = FULL` whatever `[storage] synchronous` says
//! ([`Store::put_distribution`], [`Store::put_wallet_tx`]).

//! Schema version 12 adds durable `account_balances` (updated atomically with every
//! `ledger_entries` write and populated from existing `ledger_entries` during migration
//! so ancient settled `ledger_entries` can be pruned and startup reloads balances in
//! O(accounts) without loading unbounded history into RAM), `pool_share_day_counts`
//! (preserving finalized UTC day totals before ancient `pool_shares` rows are pruned so
//! `/upstream/statements` stays intact), and pruning indexes for bounded retention. The
//! version is raised so an older build, which reconstructs balances by scanning all of
//! `ledger_entries`, refuses a database whose ancient entries may have been pruned.

//! Schema version 13 (amendment 47) adds `tx_candidates`: every transaction the hub signed for
//! one payment (a distribution, a coin merge or a sweep), the first and each fee bump (BIP-125),
//! with its fee rate and the height it was signed at, written before it is sent; whichever a
//! block has is the payment, and the distribution is re-keyed to it. `wallet_psbts` holds what
//! an external signer has yet to sign (`[wallet] psbt_dir`), and `distributions.status` gains
//! `psbt` for a distribution recorded and waiting for its signature, which an older build
//! would never send: the version is raised, and the table rebuilt for its new CHECK.

//! Schema version 14 (amendment 53, B#6) adds arrangement 2 (miners' own pool accounts at
//! the primary upstream pool): `miner_accounts`, `account_receipts`, `account_pool_shares`
//! (kept separate from `pool_shares` so no FPPS statement query counts them), and
//! `account_outages`.

//! Schema version 15 (amendment 54, B#8) adds mode B eHash: `ehash_issuances`,
//! `ehash_blinded`, `ehash_spent`, `ehash_redemptions` and `ehash_keysets`;
//! `bindings.payout_mode`; `account_positive_since` (since when an account's balance has
//! been above zero, written with the entries that move it); and `ledger_entries.kind`
//! gains `ehash_mint` and `ehash_redeem`, so the table is rebuilt for its CHECK, every
//! row kept under its id.

//! Schema version 16 (amendment 62) adds `pending_blocks` (ADR-0010), the hash-chained
//! `spend_journal` with `spend_allocations` and `account_settled` (B9), and
//! `upstream_open_work`, `upstream_luck` and `upstream_forwarding` (B11); see [`v16`]. `hub_meta` gains the payment
//! guard's anchor, freeze and reconciled height. The version is raised so an older build,
//! which would pay without spending the anchor and lose the blocks still to be submitted,
//! refuses the file.

//! Version 17 adds the work clocks and the daily route and receipt totals, and version 18
//! keeps the splits of a miner named by an address alone apart (amendment 63).

//! Schema version 19 (amendment 64) adds `node_submits`: each hub-share sent to the node, with
//! what sending it again takes, from the commit of its `hub_shares` row until the node's
//! last word on it, and how often it was sent. A `queued` one is sent again on a new link and
//! after a restart; an
//! `undecided` one the node has, or may have, and the share chain is yet to show.
//! `sv1_submits` holds the same of a block-level share for an SV1 pool, the operator's or a
//! miner's own account there, for as long as the session it was found on.
//! The rows of both that are blocks are on disk (`synchronous = FULL`) before the miner is
//! answered. `hub_shares.accepted` is NULL until the share is decided. The version is raised
//! so an older build, which would neither send the rows again nor close them, refuses the file.

use crate::engine::NodeSubmit;
use crate::state::*;
use anyhow::{anyhow, bail, Context, Result};
use hubledger::account::AccountReceipt;
use hubledger::fpps::{DayRate, RateSource};
use hubledger::keyrot::{self, HubKeys};
use hubledger::nostr::Event;
use hubledger::scoring::{ScoreLedger, StoredScore};
use hubledger::types::{
    leaves_from_bytes, leaves_to_bytes, Path, Receipt, Rescale, SnapshotHeader,
};
use hubledger::util::Key32;
use hubledger::{Hash32, SigningKey};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use std::collections::{BTreeMap, HashMap, HashSet};

mod v16;
#[cfg(test)]
pub(crate) use v16::witness_line_for;
pub use v16::{
    lock_database, obligation_id, witnessed_allocations, Allocation, DbLock, JournalRow, LuckRow,
    PendingBlockRow, PendingBlockState, Witnessed,
};

const SCHEMA_VERSION: i64 = 19;

#[cfg(test)]
thread_local! {
    /// How often this thread's stores committed through [`Store::durably`].
    static DURABLE_COMMITS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Commits of this thread that were synced to disk ([`Store::durably`]).
#[cfg(test)]
pub(crate) fn durable_commits() -> u64 {
    DURABLE_COMMITS.with(|c| c.get())
}

/// What version 18 gave as the reason of a hub-share it had sent, until the node answered.
const V18_UNANSWERED: &str = "no answer from the node before a restart";
const OLD_SHARES: &str = "SELECT id,accepted_ms FROM shares WHERE id>?1 ORDER BY id LIMIT ?2";
const DELETE_OLD_SHARES: &str = "DELETE FROM shares WHERE id>?1 AND id<=?2
    AND NOT EXISTS (SELECT 1 FROM hub_shares h WHERE h.share_hash=shares.share_hash)";
const PATHS: [Path; 2] = [Path::Federation, Path::Upstream];
const DAY_MS: i64 = 86_400_000;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS key_rotations (
  n            INTEGER PRIMARY KEY,
  rotation     TEXT NOT NULL,
  confirmation TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hub_meta (
  key             TEXT PRIMARY KEY,
  value           TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS miners (
  npub            BLOB PRIMARY KEY,
  alias           TEXT,
  first_seen_ms   INTEGER NOT NULL,
  last_seen_ms    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS aliases (
  alias           TEXT PRIMARY KEY,
  npub            BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS bindings (
  event_id        BLOB PRIMARY KEY,
  npub            BLOB NOT NULL,
  payout_script   BLOB NOT NULL,
  donation_bps    INTEGER,
  alias           TEXT,
  created_ms      INTEGER NOT NULL,
  effective_block INTEGER NOT NULL,
  raw_event       TEXT NOT NULL,
  payout_mode     TEXT NOT NULL DEFAULT 'A'
);
CREATE INDEX IF NOT EXISTS bindings_npub_eff ON bindings (npub, effective_block DESC);
CREATE TABLE IF NOT EXISTS binding_state (
  npub            BLOB PRIMARY KEY,
  active_event    BLOB,
  pending_event   BLOB
);
CREATE TABLE IF NOT EXISTS workers (
  id              INTEGER PRIMARY KEY,
  npub            BLOB NOT NULL,
  name            TEXT NOT NULL,
  path            TEXT NOT NULL CHECK (path IN ('federation','upstream')),
  local_target    INTEGER NOT NULL DEFAULT 0,
  last_share_ms   INTEGER,
  accepted        INTEGER NOT NULL DEFAULT 0,
  stale           INTEGER NOT NULL DEFAULT 0,
  rejected        INTEGER NOT NULL DEFAULT 0,
  best_share_diff REAL NOT NULL DEFAULT 0,
  UNIQUE (npub, name, path)
);
CREATE TABLE IF NOT EXISTS shares (
  id              INTEGER PRIMARY KEY,
  worker_id       INTEGER NOT NULL,
  path            TEXT NOT NULL,
  job_id          INTEGER NOT NULL,
  template_id     INTEGER NOT NULL,
  version         INTEGER NOT NULL,
  ntime           INTEGER NOT NULL,
  nonce           INTEGER NOT NULL,
  extranonce2     BLOB NOT NULL,
  share_hash      BLOB NOT NULL UNIQUE,
  local_target    INTEGER NOT NULL,
  weight          INTEGER NOT NULL,
  snapshot_seq    INTEGER NOT NULL,
  meets_federation INTEGER NOT NULL DEFAULT 0,
  meets_bitcoin   INTEGER NOT NULL DEFAULT 0,
  accepted_ms     INTEGER NOT NULL,
  UNIQUE (job_id, version, ntime, nonce, extranonce2)
);
CREATE INDEX IF NOT EXISTS shares_worker_time ON shares (worker_id, accepted_ms);
-- The hourly job reads a path's shares by age, under the engine's lock.
CREATE INDEX IF NOT EXISTS shares_path_id ON shares (path, id);
CREATE TABLE IF NOT EXISTS scores (
  npub            BLOB NOT NULL,
  path            TEXT NOT NULL,
  stored_score    TEXT NOT NULL,
  PRIMARY KEY (npub, path)
);
CREATE TABLE IF NOT EXISTS route_groups (
    day INTEGER NOT NULL, miner BLOB NOT NULL, account BLOB NOT NULL,
    split TEXT NOT NULL, fed TEXT NOT NULL, up TEXT NOT NULL,
    scope TEXT NOT NULL,
    PRIMARY KEY(day,miner,account,scope)
);
CREATE TABLE IF NOT EXISTS receipt_counts(day INTEGER PRIMARY KEY,n INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS ledger_state (
  path            TEXT PRIMARY KEY,
  d_fp            TEXT NOT NULL,
  scale_gen       INTEGER NOT NULL,
  total_stored    TEXT NOT NULL,
  work_clock TEXT,
  next_snapshot_seq INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS receipts (
  seq             INTEGER PRIMARY KEY,
  share_hash      BLOB NOT NULL UNIQUE,
  npub            BLOB NOT NULL,
  path            TEXT NOT NULL,
  snapshot_seq    INTEGER NOT NULL,
  scale_gen       INTEGER NOT NULL,
  local_target    INTEGER NOT NULL,
  d_fp_after      TEXT NOT NULL,
  stored_score_after TEXT NOT NULL,
  total_stored_after TEXT NOT NULL,
  unix_ms         INTEGER NOT NULL,
  sig             BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS receipts_npub_path_seq ON receipts (npub, path, seq);
-- A day's settlement sums its upstream receipts from this index alone, under the engine's
-- lock. It replaces `receipts_upstream_time`, on `unix_ms` only, which `open` drops.
CREATE INDEX IF NOT EXISTS receipts_upstream_work ON receipts (unix_ms, npub, local_target)
  WHERE path = 'upstream';
CREATE TABLE IF NOT EXISTS snapshots (
  snapshot_seq    INTEGER NOT NULL,
  path            TEXT NOT NULL,
  scale_gen       INTEGER NOT NULL,
  d_at_snapshot   TEXT NOT NULL,
  total_stored    TEXT NOT NULL,
  leaf_count      INTEGER NOT NULL,
  tree_root       BLOB NOT NULL,
  hub_ledger_root BLOB NOT NULL,
  donation_bps_committed INTEGER NOT NULL,
  template_id     INTEGER NOT NULL,
  taken_at_ms     INTEGER NOT NULL,
  leaves          BLOB NOT NULL,
  referenced_by   BLOB,
  work_clock TEXT,
  version         INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (snapshot_seq, path)
);
CREATE INDEX IF NOT EXISTS snapshots_prunable ON snapshots (template_id) WHERE referenced_by IS NULL;
CREATE INDEX IF NOT EXISTS snapshots_path_seq ON snapshots (path, snapshot_seq);
CREATE TABLE IF NOT EXISTS rescales (
  path            TEXT NOT NULL,
  scale_gen_new   INTEGER NOT NULL,
  scale_gen_old   INTEGER NOT NULL,
  factor_fp       TEXT NOT NULL,
  at_snapshot_seq INTEGER NOT NULL,
  sig             BLOB NOT NULL,
  PRIMARY KEY (path, scale_gen_new)
);
CREATE TABLE IF NOT EXISTS hub_shares (
  share_hash      BLOB PRIMARY KEY,
  snapshot_seq    INTEGER NOT NULL,
  height          INTEGER NOT NULL,
  sent_ms         INTEGER NOT NULL,
  acked           INTEGER NOT NULL DEFAULT 0,
  accepted        INTEGER,
  reason          TEXT,
  block_hash      BLOB
);
CREATE INDEX IF NOT EXISTS hub_shares_seq ON hub_shares (snapshot_seq);
-- What retention may take, by age: it walks this and never reads one without a verdict.
CREATE INDEX IF NOT EXISTS hub_shares_prune_idx ON hub_shares (sent_ms)
  WHERE block_hash IS NULL AND accepted IS NOT NULL;
-- Hub-shares the node has not had its last word on (version 19): 'queued' ones it is to be
-- sent (again), 'undecided' ones it has, or may have, and the share chain is yet to show.
CREATE TABLE IF NOT EXISTS node_submits (
  share_hash      BLOB PRIMARY KEY,
  node_job_id     TEXT NOT NULL,
  extranonce2     BLOB NOT NULL,
  ntime           INTEGER NOT NULL,
  nonce           INTEGER NOT NULL,
  version         INTEGER NOT NULL,
  is_block        INTEGER NOT NULL,
  created_ms      INTEGER NOT NULL,
  state           TEXT NOT NULL CHECK (state IN ('queued', 'undecided')),
  -- How often it was sent. One never sent is on no share chain.
  sends           INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS node_submits_state ON node_submits (state, created_ms);
-- Block-level shares an SV1 pool has yet to answer for (version 19), beside their
-- `pool_shares` or `account_pool_shares` rows. They are of a running session, the operator's
-- (`account_id` '') or that of a miner's own account (its id in hex, and its link's `epoch`):
-- a pool takes no share of another, so what a stopped hub left is closed when the file is
-- opened. `version_bits` is the header's version XOR the pool job's: the bits the miner
-- flipped, in both SV1 modes (plain SV1 sends the version's own bits under the mask).
CREATE TABLE IF NOT EXISTS sv1_submits (
  share_hash      BLOB PRIMARY KEY,
  session         INTEGER NOT NULL,
  pool_job_id     TEXT NOT NULL,
  extranonce2     BLOB NOT NULL,
  ntime           INTEGER NOT NULL,
  nonce           INTEGER NOT NULL,
  version_bits    INTEGER NOT NULL,
  created_ms      INTEGER NOT NULL,
  account_id      TEXT NOT NULL DEFAULT '',
  epoch           INTEGER NOT NULL DEFAULT 0
);
-- What the BDK wallet signed, written before it is sent: a transaction here that the
-- chain has not confirmed is sent again. Added without a schema bump, since a build
-- without that wallet never touched it.
CREATE TABLE IF NOT EXISTS wallet_txs (
  txid            BLOB PRIMARY KEY,
  raw             BLOB NOT NULL,
  kind            TEXT NOT NULL,
  created_ms      INTEGER NOT NULL,
  confirmed       INTEGER NOT NULL DEFAULT 0
);
-- What is still to confirm, read under the engine's lock: `bitcoind`'s wallet writes its
-- coin merges (`consolidation`) here too. Added without a schema bump.
CREATE INDEX IF NOT EXISTS wallet_txs_unconfirmed ON wallet_txs (kind) WHERE confirmed = 0;
-- ADR-005: what a hub-share forwarded to a P2Poolv2 node committed. The node's
-- API gives the share's header but not its coinbase, so the hub keeps both for
-- auditors (/hubshare). Added without a schema bump: older databases gain the
-- empty table on open. Pruned with hub_shares, `[storage] hub_share_days`.
CREATE TABLE IF NOT EXISTS hub_share_proofs (
  share_hash      BLOB PRIMARY KEY,
  header          BLOB NOT NULL,
  coinbase        BLOB NOT NULL,
  branch          BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS window_payouts (
  block_hash      BLOB PRIMARY KEY,
  path            TEXT NOT NULL,
  height          INTEGER,
  total_sats      INTEGER NOT NULL,
  donation_sats   INTEGER NOT NULL,
  received_ms     INTEGER NOT NULL,
  matured_ms      INTEGER
);
CREATE TABLE IF NOT EXISTS payout_shares (
  block_hash      BLOB NOT NULL,
  share_hash      BLOB NOT NULL,
  snapshot_seq    INTEGER NOT NULL,
  sats            INTEGER NOT NULL,
  PRIMARY KEY (block_hash, share_hash)
);
CREATE INDEX IF NOT EXISTS payout_shares_seq ON payout_shares (snapshot_seq);
CREATE TABLE IF NOT EXISTS ledger_entries (
  id              INTEGER PRIMARY KEY,
  npub            BLOB NOT NULL,
  path            TEXT NOT NULL,
  kind            TEXT NOT NULL CHECK (kind IN ('credit','hub_fee','donation','payout','dust_carry',
                    'ehash_mint','ehash_redeem')),
  sats            INTEGER NOT NULL,
  block_hash      BLOB,
  snapshot_seq    INTEGER,
  txid            BLOB,
  created_ms      INTEGER NOT NULL,
  period_day      INTEGER
);
CREATE INDEX IF NOT EXISTS entries_npub ON ledger_entries (npub, created_ms);
-- Durable running balance per account and path (schema 12), kept in lockstep with
-- `ledger_entries` so startup loads O(miners) balances without loading the whole
-- `ledger_entries` table into RAM (`ledger_entries` stays permanent on disk).
CREATE TABLE IF NOT EXISTS account_balances (
  npub            BLOB NOT NULL,
  path            TEXT NOT NULL,
  balance_sats    INTEGER NOT NULL,
  PRIMARY KEY (npub, path)
);
-- Schema 15: since when an account's balance (both paths) has been above zero, kept
-- with the entries that move it. Mode B holds a balance this long before mode A pays it.
CREATE TABLE IF NOT EXISTS account_positive_since (
  npub            BLOB PRIMARY KEY,
  since_ms        INTEGER NOT NULL
);
-- Schema 15 (B#8): the hub's mode B mint. An issuance is one POST /ehash/blind, its id
-- by content; every blind signature the hub made is in ehash_blinded under the
-- issuance or swap it came from (origin); every proof burned is in ehash_spent.
CREATE TABLE IF NOT EXISTS ehash_issuances (
  seq             INTEGER PRIMARY KEY AUTOINCREMENT,
  id              BLOB NOT NULL UNIQUE,
  npub            BLOB NOT NULL,
  keyset_day      INTEGER NOT NULL,
  sats            INTEGER NOT NULL,
  ledger_entry_ids TEXT NOT NULL,
  auth_event      TEXT NOT NULL,
  unix_ms         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ehash_issuances_npub ON ehash_issuances (npub, seq);
CREATE TABLE IF NOT EXISTS ehash_blinded (
  seq             INTEGER PRIMARY KEY AUTOINCREMENT,
  b               BLOB NOT NULL UNIQUE,
  keyset_day      INTEGER NOT NULL,
  amount          INTEGER NOT NULL,
  c               BLOB NOT NULL,
  dleq_e          BLOB NOT NULL,
  dleq_s          BLOB NOT NULL,
  origin          BLOB NOT NULL,
  output_idx      INTEGER NOT NULL,
  unix_ms         INTEGER NOT NULL,
  listed          INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_ehash_blinded_day_seq ON ehash_blinded (keyset_day, seq);
CREATE INDEX IF NOT EXISTS idx_ehash_blinded_origin ON ehash_blinded (origin, output_idx);
CREATE TABLE IF NOT EXISTS ehash_spent (
  seq             INTEGER PRIMARY KEY AUTOINCREMENT,
  y               BLOB NOT NULL UNIQUE,
  keyset_day      INTEGER NOT NULL,
  amount          INTEGER NOT NULL,
  origin          BLOB NOT NULL,
  unix_ms         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ehash_spent_day_seq ON ehash_spent (keyset_day, seq);
CREATE INDEX IF NOT EXISTS idx_ehash_spent_origin ON ehash_spent (origin);
CREATE TABLE IF NOT EXISTS ehash_redemptions (
  id              BLOB PRIMARY KEY,
  script          BLOB NOT NULL,
  sats            INTEGER NOT NULL,
  unix_ms         INTEGER NOT NULL,
  queued_sats     INTEGER
);
CREATE TABLE IF NOT EXISTS ehash_keysets (
  day             INTEGER PRIMARY KEY,
  id              TEXT NOT NULL UNIQUE,
  issued_sats     INTEGER NOT NULL,
  burned_sats     INTEGER NOT NULL
);
-- What a block credited, read again when it is decided again. Added without a schema bump,
-- as are the indexes and the table below: an older build ignores them.
CREATE INDEX IF NOT EXISTS entries_block ON ledger_entries (block_hash)
  WHERE block_hash IS NOT NULL;
-- `raw`: the transaction `bitcoind`'s wallet signed, kept from when it is recorded
-- (`built`) for the hub to send, and send again. The BDK wallet's are in `wallet_txs`.
CREATE TABLE IF NOT EXISTS distributions (
  txid            BLOB PRIMARY KEY,
  created_ms      INTEGER NOT NULL,
  broadcast_ms    INTEGER,
  confirmed_height INTEGER,
  fee_sats        INTEGER NOT NULL,
  status          TEXT NOT NULL CHECK (status IN ('built','broadcast','confirmed','replaced','psbt')),
  raw             BLOB
);
-- Schema 13: each transaction signed for one payment, the first (seq 0) and its fee bumps,
-- written before it is sent. `origin` is the first one's txid, which `distributions` and
-- `wallet_txs` key the payment by until a block has one of them.
CREATE TABLE IF NOT EXISTS tx_candidates (
  txid            BLOB PRIMARY KEY,
  origin          BLOB NOT NULL,
  kind            TEXT NOT NULL,
  seq             INTEGER NOT NULL,
  raw             BLOB NOT NULL,
  feerate_sat_vb  REAL,
  fee_sats        INTEGER,
  created_height  INTEGER,
  created_ms      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS tx_candidates_origin ON tx_candidates (origin, seq);
-- Schema 13: a payment with candidates a block has confirmed, watched until it is
-- PAYMENT_FINALITY blocks deep: `txid` is the transaction its rows are keyed by now. A
-- reorganisation re-keys it to the candidate the new chain has, or back to `origin`, unconfirmed.
CREATE TABLE IF NOT EXISTS payment_watch (
  origin          BLOB PRIMARY KEY,
  txid            BLOB NOT NULL,
  kind            TEXT NOT NULL,
  confirmed_height INTEGER
);
-- Schema 13: transactions built for an external signer (`[wallet] psbt_dir`) and not yet
-- signed. `kind` is distribution, consolidation, sweep or bump; a bump's `origin` is the
-- payment it replaces a transaction of.
CREATE TABLE IF NOT EXISTS wallet_psbts (
  txid            BLOB PRIMARY KEY,
  kind            TEXT NOT NULL,
  origin          BLOB NOT NULL,
  psbt            BLOB NOT NULL,
  feerate_sat_vb  REAL,
  fee_sats        INTEGER,
  created_height  INTEGER,
  created_ms      INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS distribution_outputs (
  txid            BLOB NOT NULL,
  vout            INTEGER NOT NULL,
  npub            BLOB NOT NULL,
  script          BLOB NOT NULL,
  sats            INTEGER NOT NULL,
  PRIMARY KEY (txid, vout)
);
-- A miner's page lists its payouts.
CREATE INDEX IF NOT EXISTS distribution_outputs_npub ON distribution_outputs (npub);
CREATE TABLE IF NOT EXISTS standalone_blocks (
  block_hash      BLOB PRIMARY KEY,
  height          INTEGER NOT NULL,
  value           INTEGER NOT NULL,
  snapshot_seq    INTEGER NOT NULL,
  paid            INTEGER NOT NULL DEFAULT 0,
  path            TEXT NOT NULL DEFAULT 'federation'
);
CREATE TABLE IF NOT EXISTS pay_scripts (
  npub            BLOB PRIMARY KEY,
  script          BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS pool_shares (
  share_hash      BLOB PRIMARY KEY,
  job_id          INTEGER NOT NULL,
  pool_job_id     INTEGER NOT NULL,
  channel_id      INTEGER NOT NULL,
  target          INTEGER NOT NULL,
  seq             INTEGER,
  verdict         TEXT NOT NULL CHECK (verdict IN
                    ('pending','submitted','accepted','rejected','unconfirmed','dropped')),
  code            TEXT,
  ack_seq         INTEGER,
  block           INTEGER NOT NULL DEFAULT 0,
  created_ms      INTEGER NOT NULL,
  updated_ms      INTEGER NOT NULL,
  pool            TEXT
);
CREATE INDEX IF NOT EXISTS pool_shares_created ON pool_shares (created_ms);
-- Finalized UTC day rollups preserved when ancient `pool_shares` rows are pruned
-- (schema 12), so `/upstream/statements` stays exact across restarts.
CREATE TABLE IF NOT EXISTS pool_share_day_counts (
  day             INTEGER NOT NULL,
  verdict         TEXT NOT NULL,
  code            TEXT NOT NULL DEFAULT '',
  target          INTEGER NOT NULL,
  pool            TEXT NOT NULL DEFAULT '',
  count           INTEGER NOT NULL,
  PRIMARY KEY (day, verdict, code, target, pool)
);
CREATE TABLE IF NOT EXISTS upstream_outages (
  id              INTEGER PRIMARY KEY,
  start_ms        INTEGER NOT NULL,
  end_ms          INTEGER,
  routed_ms       INTEGER,
  reason          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS upstream_outages_end ON upstream_outages (end_ms) WHERE end_ms IS NOT NULL;
CREATE TABLE IF NOT EXISTS upstream_pool_periods (
  id              INTEGER PRIMARY KEY,
  pool            TEXT NOT NULL,
  start_ms        INTEGER NOT NULL,
  end_ms          INTEGER,
  end_reason      TEXT
);
CREATE INDEX IF NOT EXISTS upstream_pool_periods_end ON upstream_pool_periods (end_ms) WHERE end_ms IS NOT NULL;
CREATE TABLE IF NOT EXISTS federation_fallbacks (
  id              INTEGER PRIMARY KEY,
  start_ms        INTEGER NOT NULL,
  end_ms          INTEGER,
  reason          TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS fallback_snapshots (
  snapshot_seq    INTEGER PRIMARY KEY,
  fallback_id     INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS upstream_terms (
  seq             INTEGER PRIMARY KEY,
  event_id        TEXT NOT NULL UNIQUE,
  created_at      INTEGER NOT NULL,
  effective_from  INTEGER NOT NULL,
  raw_event       TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS upstream_rates (
  day             INTEGER PRIMARY KEY,
  source          TEXT NOT NULL CHECK (source IN ('day','previous','tip')),
  from_day        INTEGER NOT NULL,
  blocks          INTEGER NOT NULL,
  first_height    INTEGER,
  last_height     INTEGER,
  subsidy_sats    INTEGER NOT NULL,
  fees_sats       INTEGER NOT NULL,
  reward_sats     INTEGER NOT NULL,
  bits            INTEGER NOT NULL,
  settled_ms      INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS upstream_days (
  day             INTEGER NOT NULL,
  npub            BLOB NOT NULL,
  terms_seq       INTEGER NOT NULL,
  work            TEXT NOT NULL,
  receipts        INTEGER NOT NULL,
  snapshot_seq    INTEGER,
  donation_bps    INTEGER NOT NULL,
  value_sats      INTEGER NOT NULL,
  gross_sats      INTEGER NOT NULL,
  donation_sats   INTEGER NOT NULL,
  fee_sats        INTEGER NOT NULL,
  net_sats        INTEGER NOT NULL,
  settled_ms      INTEGER NOT NULL,
  PRIMARY KEY (day, npub, terms_seq)
);
CREATE INDEX IF NOT EXISTS upstream_days_npub ON upstream_days (npub, day);
CREATE INDEX IF NOT EXISTS upstream_days_seq ON upstream_days (snapshot_seq)
  WHERE snapshot_seq IS NOT NULL;
CREATE TABLE IF NOT EXISTS upstream_payments (
  txid            BLOB NOT NULL,
  vout            INTEGER NOT NULL,
  sats            INTEGER NOT NULL,
  height          INTEGER NOT NULL,
  block_hash      BLOB NOT NULL,
  block_time      INTEGER NOT NULL,
  day             INTEGER NOT NULL,
  seen_ms         INTEGER NOT NULL,
  PRIMARY KEY (txid, vout)
);
-- `getblockstats`' subsidy and fees of each block the payment scan read, taken while the
-- node still held the block: a pruned node no longer has a day's blocks when the day is
-- settled. Rows go once no day left to settle can count their block.
CREATE TABLE IF NOT EXISTS block_rewards (
  height          INTEGER PRIMARY KEY,
  block_hash      BLOB NOT NULL,
  block_time      INTEGER NOT NULL,
  subsidy         INTEGER NOT NULL,
  totalfee        INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS split_auto (
  day             INTEGER PRIMARY KEY,
  from_day        INTEGER NOT NULL,
  terms_seq       INTEGER NOT NULL,
  share_interval_s INTEGER NOT NULL,
  target_blocks_per_month INTEGER NOT NULL,
  floor_bps       INTEGER NOT NULL,
  lo_height       INTEGER NOT NULL,
  hi_height       INTEGER NOT NULL,
  shares          INTEGER NOT NULL,
  left_out        INTEGER NOT NULL,
  first_height    INTEGER,
  first_time      INTEGER,
  last_height     INTEGER,
  last_time       INTEGER,
  mean_q64        TEXT,
  expected_milli  TEXT,
  f_bps           INTEGER NOT NULL,
  computed_ms     INTEGER NOT NULL
);
-- Schema 14 (amendment 53, B#6): arrangement 2 (miners' own pool accounts at the primary pool).
CREATE TABLE IF NOT EXISTS miner_accounts (
  npub            BLOB NOT NULL,
  account_id      BLOB NOT NULL,
  pool            TEXT NOT NULL,
  first_seen_ms   INTEGER NOT NULL,
  last_seen_ms    INTEGER NOT NULL,
  PRIMARY KEY (npub, account_id)
);
CREATE TABLE IF NOT EXISTS account_receipts (
  seq             INTEGER PRIMARY KEY,
  share_hash      BLOB NOT NULL UNIQUE,
  hub_npub        BLOB NOT NULL,
  npub            BLOB NOT NULL,
  account_id      BLOB NOT NULL,
  local_target    INTEGER NOT NULL,
  pool_target     INTEGER NOT NULL,
  sent            INTEGER NOT NULL,
  unix_ms         INTEGER NOT NULL,
  sig             BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS account_receipts_npub_seq ON account_receipts (npub, seq);
CREATE INDEX IF NOT EXISTS account_receipts_npub_time ON account_receipts (npub, unix_ms);
CREATE TABLE IF NOT EXISTS account_pool_shares (
  share_hash      BLOB PRIMARY KEY,
  account_id      BLOB NOT NULL,
  npub            BLOB NOT NULL,
  job_id          INTEGER NOT NULL,
  pool_job_id     INTEGER NOT NULL,
  channel_id      INTEGER NOT NULL,
  target          INTEGER NOT NULL,
  seq             INTEGER,
  verdict         TEXT NOT NULL CHECK (verdict IN
                    ('pending','submitted','accepted','rejected','unconfirmed','dropped')),
  code            TEXT,
  ack_seq         INTEGER,
  block           INTEGER NOT NULL DEFAULT 0,
  created_ms      INTEGER NOT NULL,
  updated_ms      INTEGER NOT NULL,
  pool            TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS account_pool_shares_npub_time ON account_pool_shares (npub, created_ms);
CREATE INDEX IF NOT EXISTS account_pool_shares_acct_time ON account_pool_shares (account_id, created_ms);
CREATE TABLE IF NOT EXISTS account_outages (
  id              INTEGER PRIMARY KEY,
  account_id      BLOB NOT NULL,
  start_ms        INTEGER NOT NULL,
  end_ms          INTEGER,
  reason          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS account_outages_acct_time ON account_outages (account_id, start_ms);
"#;

/// Counters kept in `hub_meta` that the reference schema has no column for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Meta {
    pub next_template_id: u64,
    pub next_receipt_seq: u64,
    pub next_account_receipt_seq: u64,
    pub next_job_id: u64,
    pub last_distribution_ms: u64,
}

/// What one accepted share writes, beside the ledger itself. The share, its
/// receipt and the ledger it credits are all on `worker.path`, its job's.
pub struct ShareWrite<'a> {
    pub worker: &'a WorkerId,
    pub job_id: u64,
    pub template_id: u64,
    pub version: u32,
    pub ntime: u32,
    pub nonce: u32,
    pub extranonce: &'a [u8],
    pub share_hash: Key32,
    pub local_target: u32,
    pub weight: u64,
    pub snapshot_seq: u32,
    pub meets_federation: bool,
    pub meets_bitcoin: bool,
    pub accepted_ms: u64,
}

/// Worker counters persisted alongside a share batch ([`Store::record_shares_batch`]).
pub struct WorkerSnapshot<'a> {
    pub worker: &'a WorkerId,
    pub last_share_ms: u64,
    pub accepted: u64,
    pub stale: u64,
    pub rejected: u64,
    pub best_share_diff: f64,
}

pub struct RouteTotals {
    pub pinned: bool,
    pub account: Option<Key32>,
    pub split: crate::split::Split,
    pub work: [u128; 2],
}

/// One accepted share inside [`Store::record_shares_batch`].
pub struct BatchShareWrite<'a> {
    pub route: Option<&'a RouteTotals>,
    pub share: ShareWrite<'a>,
    pub rescale: Option<&'a Rescale>,
    pub receipt: Option<&'a StoredReceipt>,
    pub account_receipt: Option<&'a StoredAccountReceipt>,
    pub account_pool_share: Option<&'a AccountPoolShareRow>,
    /// Implicit first-share address binding `(binding, binding_state, miner_row)`.
    pub address_binding: Option<(&'a Binding, &'a BindingState, &'a MinerRow)>,
    pub new_miner: Option<&'a MinerRow>,
    /// A block the share is, still to be given to `bitcoind` (ADR-0010).
    pub pending_block: Option<&'a PendingBlockRow>,
}

/// What a batch of shares moves of the FPPS exposure (B11), written with their receipts.
#[derive(Default)]
pub struct BatchExposure<'a> {
    /// Open upstream work, as it now stands: `(day, terms seq, miner, work)`.
    pub open_work: &'a [(u64, u32, Key32, u128)],
    pub luck: &'a [LuckRow],
    /// Work on pools' jobs, hours as they now stand: `(hour, work, pool shares expected)`.
    pub forwarding: &'a [(u64, u128, u128)],
}

/// Per-path final ledger state committed at the end of [`Store::record_shares_batch`].
pub struct BatchPathCommit<'a> {
    pub path: Path,
    pub ledger: &'a ScoreLedger,
    pub next_snapshot_seq: u32,
    /// True if any share on this path triggered a rescale (rewrite all scores).
    pub full_scores: bool,
    /// Distinct miners whose score changed on this path when `!full_scores`.
    pub touched_miners: &'a [Key32],
}

/// One group of `pool_shares` rows ([`Store::pool_share_counts`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolShareCount {
    /// Days since the Unix epoch, UTC, of the rows' `created_ms`.
    pub day: u64,
    pub verdict: PoolVerdict,
    pub code: Option<String>,
    /// Compact target.
    pub target: u32,
    pub count: u64,
    /// The pool's name; `None` on rows from before backup pools.
    pub pool: Option<String>,
}

/// The transaction a distribution is, written with it ([`Store::put_distribution`]) and sent
/// from where it is kept until a block has it.
#[derive(Debug, Clone, Copy)]
pub enum DistributionTx<'a> {
    /// Signed by `bitcoind`'s wallet: kept in `distributions.raw`, the distribution `built`
    /// until the hub has sent it.
    Bitcoind(&'a [u8]),
    /// Signed by the BDK wallet: kept in `wallet_txs`, which that wallet sends from.
    Wallet(&'a [u8]),
    /// Built by the BDK wallet for an external signer: the PSBT, kept in `wallet_psbts`, the
    /// distribution `psbt` until it comes back signed ([`Store::finish_psbt`]).
    Psbt(&'a [u8]),
}

/// What the hub knows of a transaction it signed for a payment, kept in `tx_candidates`
/// from which its fee bumps step up.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct CandidateMeta {
    pub feerate_sat_vb: Option<f64>,
    pub fee_sats: Option<u64>,
    /// The chain's height when it was signed.
    pub created_height: Option<u32>,
}

/// A transaction signed for a payment ([`Store::candidates`]): the first (`seq` 0), or a
/// fee bump.
#[derive(Debug, Clone, PartialEq)]
pub struct Candidate {
    pub txid: Key32,
    /// distribution, consolidation or sweep.
    pub kind: String,
    pub seq: u32,
    pub raw: Vec<u8>,
    pub meta: CandidateMeta,
}

/// A transaction waiting for the external signer ([`Store::pending_psbts`]).
#[derive(Debug, Clone, PartialEq)]
pub struct PendingPsbt {
    pub txid: Key32,
    /// distribution, consolidation, sweep or bump.
    pub kind: String,
    /// For a bump, the payment whose transaction it replaces; else its own txid.
    pub origin: Key32,
    pub psbt: Vec<u8>,
    pub meta: CandidateMeta,
    pub created_ms: u64,
}

/// A distribution of `bitcoind`'s wallet no block is known to have
/// ([`Store::unconfirmed_distributions`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnconfirmedDistribution {
    pub txid: Key32,
    pub created_ms: u64,
    /// Whether it has been sent: if not, it is `built`, recorded and to be sent.
    pub sent: bool,
    /// The signed transaction; `None` for one sent before the hub kept it (`sendmany`).
    pub raw: Option<Vec<u8>>,
}

/// A payment confirmed and not yet final ([`Store::watched_payments`]): `(origin, the txid its
/// rows are keyed by now, kind, confirmed height)`.
pub type WatchedPayment = (Key32, Key32, String, Option<u32>);

/// The credits that undo a payment, and the `(kind, txid)` of the PSBTs dropped with it.
pub type Recredited = (Vec<LedgerEntry>, Vec<(String, Key32)>);

/// A payout to a miner ([`Store::miner_payouts`]): `(txid, vout, sats, confirmed height)`.
pub type MinerPayout = (Key32, u32, u64, Option<u32>);

/// A block's `getblockstats` subsidy and fees, as the payment scan read them
/// (`block_rewards`), with its hash and header time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockReward {
    pub height: u32,
    pub hash: Key32,
    pub time: u32,
    pub subsidy: u64,
    pub totalfee: u64,
}

/// Milliseconds as SQLite's signed integer.
fn ms_i64(ms: u64) -> i64 {
    ms.min(i64::MAX as u64) as i64
}

/// Satoshis as SQLite's signed integer (no amount comes near the bound).
fn sats_i64(s: u64) -> i64 {
    s.min(i64::MAX as u64) as i64
}

/// Days since the epoch as SQLite's signed integer.
fn day_i64(d: u64) -> i64 {
    d.min(i64::MAX as u64) as i64
}

fn rate_source_str(s: RateSource) -> &'static str {
    match s {
        RateSource::Day => "day",
        RateSource::Previous => "previous",
        RateSource::Tip => "tip",
    }
}

fn rate_source_of(s: &str) -> rusqlite::Result<RateSource> {
    Ok(match s {
        "day" => RateSource::Day,
        "previous" => RateSource::Previous,
        "tip" => RateSource::Tip,
        other => {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                1,
                rusqlite::types::Type::Text,
                format!("unknown rate source {other}").into(),
            ))
        }
    })
}

/// Bytes on disk per table and index (from SQLite's `dbstat`, when compiled in).
#[derive(Debug, Clone, Default)]
pub struct SizeReport {
    pub total_bytes: u64,
    /// `(object, table it belongs to, bytes)`.
    pub by_object: Vec<(String, String, u64)>,
}

/// Result of one bounded step of [`Store::prune_old_referenced_snapshots`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotPruneStep {
    /// Snapshots deleted in this step.
    pub deleted: usize,
    /// Next `snapshot_seq` cursor for continuing the current sweep (`None` when complete).
    pub next_scan_seq: Option<u32>,
}

pub struct Store {
    conn: Connection,
    /// `[storage] synchronous` is `full`: every commit is already durable.
    synchronous_full: bool,
    keys: HubKeys,
    worker_ids: HashMap<WorkerId, i64>,
    dirty_workers: HashSet<WorkerId>,
    dirty_miners: HashSet<Key32>,
    /// Shares up to here that the prune has left are kept for their hub-shares, and go
    /// when those do: it need not read them again.
    shares_pruned_to: i64,
    /// `[wallet] witness_file`.
    witness_file: Option<std::path::PathBuf>,
    /// Opened to be read only: nothing is written, not even what loading it would tidy up.
    inspecting: bool,
}

/// The lowest `key` in `lo..=hi` for which `holds` is true, where it stays true above that.
/// `hi` is taken to hold. The rows it decides on are in key order, so a prune finds where to
/// stop in a few point reads, rather than walking every row it is about to delete, each time.
fn first_holding(
    mut lo: i64,
    mut hi: i64,
    mut holds: impl FnMut(i64) -> Result<bool>,
) -> Result<i64> {
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if holds(mid)? {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    Ok(lo)
}

/// A stored snapshot's header and the hub-share or block that references it.
pub type HeaderRow = (SnapshotHeader, Option<Key32>);

fn path_of(s: &str) -> rusqlite::Result<Path> {
    Path::parse(s).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            format!("unknown path {s}").into(),
        )
    })
}

/// Where a page of undecided hub-shares ends: `(created_ms, rowid)` of its last.
pub type UndecidedAt = (i64, i64);

/// Where a page of [`Store::prune_hub_shares`] ends: `(sent_ms, rowid)` of its last.
pub type HubShareAt = (i64, i64);

/// A page of [`Store::prune_hub_shares`] after `(?1, ?2)`: the rest of that millisecond, then
/// those after it. Two ranges, since SQLite seeks `(sent_ms, rowid) > (?1, ?2)` by `sent_ms`
/// alone.
const PRUNE_HUB_SHARES_PAGE: [&str; 2] = [
    "SELECT h.share_hash, h.sent_ms, h.rowid,
       EXISTS (SELECT 1 FROM node_submits n WHERE n.share_hash = h.share_hash)
     FROM hub_shares h
     WHERE h.block_hash IS NULL AND h.accepted IS NOT NULL
       AND h.sent_ms = ?1 AND h.rowid > ?2 AND h.sent_ms < ?3
     ORDER BY h.sent_ms, h.rowid LIMIT ?4",
    "SELECT h.share_hash, h.sent_ms, h.rowid,
       EXISTS (SELECT 1 FROM node_submits n WHERE n.share_hash = h.share_hash)
     FROM hub_shares h
     WHERE h.block_hash IS NULL AND h.accepted IS NOT NULL
       AND h.sent_ms > ?1 AND h.sent_ms < ?3
     ORDER BY h.sent_ms, h.rowid LIMIT ?4",
];

const ANY_UNDECIDED_BEFORE: &str = "SELECT EXISTS (SELECT 1 FROM node_submits
     WHERE state = 'undecided' AND created_ms < ?1 LIMIT 1)";

const HUB_SHARE_COLUMNS: &str =
    "share_hash, snapshot_seq, height, sent_ms, accepted, reason, block_hash";

fn hub_share_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<HubShareRow> {
    Ok(HubShareRow {
        share_hash: key(r.get(0)?)?,
        snapshot_seq: r.get(1)?,
        height: r.get(2)?,
        sent_ms: r.get::<_, i64>(3)? as u64,
        accepted: r.get(4)?,
        reason: r.get(5)?,
        block: r.get::<_, Option<Vec<u8>>>(6)?.is_some(),
    })
}

/// A hub-share's header, coinbase and merkle branch (`hub_share_proofs`).
pub type HubShareProof = ([u8; 80], Vec<u8>, Vec<Hash32>);

fn blob(k: &Key32) -> &[u8] {
    &k.0
}

fn key(b: Vec<u8>) -> rusqlite::Result<Key32> {
    let a: [u8; 32] = b.try_into().map_err(|v: Vec<u8>| {
        rusqlite::Error::FromSqlConversionFailure(
            v.len(),
            rusqlite::types::Type::Blob,
            "expected 32 bytes".into(),
        )
    })?;
    Ok(Key32(a))
}

fn sig64(b: Vec<u8>) -> rusqlite::Result<[u8; 64]> {
    b.try_into().map_err(|v: Vec<u8>| {
        rusqlite::Error::FromSqlConversionFailure(
            v.len(),
            rusqlite::types::Type::Blob,
            "expected 64 bytes".into(),
        )
    })
}

fn read_clock(s: Option<String>) -> rusqlite::Result<Option<hubledger::scoring::WorkClock>> {
    let Some(s) = s else { return Ok(None) };
    let clock: hubledger::scoring::WorkClock = serde_json::from_str(&s).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
    })?;
    if !clock.valid() {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(Some(clock))
}

fn u128_of(s: String) -> rusqlite::Result<u128> {
    s.parse().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
    })
}

fn kind_str(k: EntryKind) -> &'static str {
    match k {
        EntryKind::Credit => "credit",
        EntryKind::HubFee => "hub_fee",
        EntryKind::Donation => "donation",
        EntryKind::Payout => "payout",
        EntryKind::DustCarry => "dust_carry",
        EntryKind::EhashMint => "ehash_mint",
        EntryKind::EhashRedeem => "ehash_redeem",
    }
}

fn kind_of(s: &str) -> rusqlite::Result<EntryKind> {
    Ok(match s {
        "credit" => EntryKind::Credit,
        "hub_fee" => EntryKind::HubFee,
        "donation" => EntryKind::Donation,
        "payout" => EntryKind::Payout,
        "dust_carry" => EntryKind::DustCarry,
        "ehash_mint" => EntryKind::EhashMint,
        "ehash_redeem" => EntryKind::EhashRedeem,
        other => {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                format!("unknown ledger entry kind {other}").into(),
            ))
        }
    })
}

impl Store {
    /// Open (or create) the database. `None` keeps it in memory, for tests and devnets.
    pub fn open(path: Option<&str>, synchronous: &str, hub: Key32) -> Result<Self> {
        let conn = match path {
            Some(p) => Connection::open(p).with_context(|| format!("opening {p}"))?,
            None => Connection::open_in_memory()?,
        };
        // Before anything in it is touched: a database another build upgraded is left as it is.
        Self::schema_version(&conn)?;
        if path.is_some() {
            let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
            if !mode.eq_ignore_ascii_case("wal") {
                bail!("could not enable WAL journal (got {mode})");
            }
        }
        let sync = match synchronous {
            "full" => "FULL",
            "normal" => "NORMAL",
            other => bail!("storage.synchronous must be full or normal, not {other}"),
        };
        conn.execute_batch(&format!(
            "PRAGMA synchronous = {sync}; PRAGMA foreign_keys = OFF; PRAGMA busy_timeout = 5000;"
        ))?;
        conn.execute_batch(SCHEMA)?;
        conn.execute_batch(v16::SCHEMA_V16)?;
        conn.execute_batch(
            "DROP TRIGGER IF EXISTS record_receipt_prune;
             DROP TRIGGER IF EXISTS record_account_prune;",
        )?;
        // `receipts_upstream_work` covers what this one served.
        conn.execute_batch("DROP INDEX IF EXISTS receipts_upstream_time;")?;
        let version: Option<String> = conn
            .query_row(
                "SELECT value FROM hub_meta WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match version {
            None => {
                conn.execute(
                    "INSERT INTO hub_meta (key, value) VALUES ('schema_version', ?1)",
                    [SCHEMA_VERSION.to_string()],
                )?;
            }
            Some(v) if v == SCHEMA_VERSION.to_string() => {}
            // Version 2 adds address bindings (`raw_event` may be `null`), with
            // the tables unchanged. Version 3 adds `snapshots.version`; every
            // snapshot stored before it is version 1, the column's default.
            // Version 4 adds `standalone_blocks.path` (every older block is
            // federation, the default) and replaces the receipts index with
            // one by path; `load` adds the upstream ledger row. Version 5
            // adds `pool_shares` and `upstream_outages`, which `SCHEMA` has
            // just created; version 6 the upstream FPPS tables, also just
            // created, and `ledger_entries.period_day`; version 7
            // `split_auto`, just created too; version 8 `key_rotations`, likewise;
            // version 9 `distributions.raw`; version 10 `federation_fallbacks` and
            // `fallback_snapshots`, just created; version 11 `pool_shares.pool` and
            // `upstream_pool_periods`, just created (backup pools, TDR 06b). Raising
            // the version stops an older build from misreading it. Version 19's tables
            // (`node_submits`, `sv1_submits`) are just created too. One transaction,
            // so a crash cannot add a column and keep the version.
            Some(v)
                if [
                    "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14",
                    "15", "16", "17", "18",
                ]
                .contains(&v.as_str()) =>
            {
                let old: i64 = v.parse().unwrap_or(0);
                let tx = conn.unchecked_transaction()?;
                let has = |table: &str, column: &str| -> rusqlite::Result<bool> {
                    tx.query_row(
                        "SELECT COUNT(*) > 0 FROM pragma_table_info(?1) WHERE name = ?2",
                        params![table, column],
                        |r| r.get(0),
                    )
                };
                if !has("snapshots", "version")? {
                    tx.execute_batch(
                        "ALTER TABLE snapshots ADD COLUMN version INTEGER NOT NULL DEFAULT 1;",
                    )?;
                }
                if !has("standalone_blocks", "path")? {
                    tx.execute_batch(
                        "ALTER TABLE standalone_blocks ADD COLUMN path TEXT NOT NULL DEFAULT 'federation';",
                    )?;
                }
                if !has("ledger_entries", "period_day")? {
                    tx.execute_batch("ALTER TABLE ledger_entries ADD COLUMN period_day INTEGER;")?;
                }
                if !has("distributions", "raw")? {
                    tx.execute_batch("ALTER TABLE distributions ADD COLUMN raw BLOB;")?;
                }
                if !has("pool_shares", "pool")? {
                    tx.execute_batch("ALTER TABLE pool_shares ADD COLUMN pool TEXT;")?;
                }
                if !has("bindings", "payout_mode")? {
                    tx.execute_batch(
                        "ALTER TABLE bindings ADD COLUMN payout_mode TEXT NOT NULL DEFAULT 'A';",
                    )?;
                }
                tx.execute_batch("DROP INDEX IF EXISTS receipts_npub_seq;")?;
                // Schema 12: populate durable `account_balances` from all existing
                // `ledger_entries` (older builds never pruned them).
                if old < 12 {
                    tx.execute_batch(
                        "DELETE FROM account_balances;
                         INSERT INTO account_balances (npub, path, balance_sats)
                         SELECT npub, path, SUM(sats) FROM ledger_entries GROUP BY npub, path;",
                    )?;
                }
                // Schema 13: `distributions.status` may be `psbt`. SQLite cannot alter a
                // CHECK, so the table is rebuilt, its rows in their order.
                let sql: String = tx.query_row(
                    "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'distributions'",
                    [],
                    |r| r.get(0),
                )?;
                if !sql.contains("'psbt'") {
                    tx.execute_batch(
                        "ALTER TABLE distributions RENAME TO distributions_v12;
                         CREATE TABLE distributions (
                           txid            BLOB PRIMARY KEY,
                           created_ms      INTEGER NOT NULL,
                           broadcast_ms    INTEGER,
                           confirmed_height INTEGER,
                           fee_sats        INTEGER NOT NULL,
                           status          TEXT NOT NULL CHECK (status IN
                             ('built','broadcast','confirmed','replaced','psbt')),
                           raw             BLOB
                         );
                         INSERT INTO distributions
                           (txid, created_ms, broadcast_ms, confirmed_height, fee_sats, status, raw)
                         SELECT txid, created_ms, broadcast_ms, confirmed_height, fee_sats, status, raw
                           FROM distributions_v12 ORDER BY rowid;
                         DROP TABLE distributions_v12;",
                    )?;
                }
                // Schema 15: `ledger_entries.kind` may be `ehash_mint` or `ehash_redeem`.
                // Rebuilt as `distributions` was, every row under its own id, then its
                // indexes made again (they went with the old table).
                let sql: String = tx.query_row(
                    "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'ledger_entries'",
                    [],
                    |r| r.get(0),
                )?;
                if !sql.contains("'ehash_mint'") {
                    tx.execute_batch(
                        "ALTER TABLE ledger_entries RENAME TO ledger_entries_v14;
                         CREATE TABLE ledger_entries (
                           id              INTEGER PRIMARY KEY,
                           npub            BLOB NOT NULL,
                           path            TEXT NOT NULL,
                           kind            TEXT NOT NULL CHECK (kind IN ('credit','hub_fee',
                                             'donation','payout','dust_carry','ehash_mint',
                                             'ehash_redeem')),
                           sats            INTEGER NOT NULL,
                           block_hash      BLOB,
                           snapshot_seq    INTEGER,
                           txid            BLOB,
                           created_ms      INTEGER NOT NULL,
                           period_day      INTEGER
                         );
                         INSERT INTO ledger_entries (id, npub, path, kind, sats, block_hash,
                           snapshot_seq, txid, created_ms, period_day)
                         SELECT id, npub, path, kind, sats, block_hash, snapshot_seq, txid,
                           created_ms, period_day FROM ledger_entries_v14 ORDER BY id;
                         DROP TABLE ledger_entries_v14;
                         CREATE INDEX IF NOT EXISTS entries_npub ON ledger_entries (npub, created_ms);
                         CREATE INDEX IF NOT EXISTS entries_block ON ledger_entries (block_hash)
                           WHERE block_hash IS NOT NULL;",
                    )?;
                }
                // Every account above zero is so from now: mode B (which reads it) is new,
                // and every miner was mode A until now.
                if old < 15 {
                    tx.execute(
                        "INSERT OR IGNORE INTO account_positive_since (npub, since_ms)
                         SELECT npub, ?1 FROM account_balances GROUP BY npub
                         HAVING SUM(balance_sats) > 0",
                        [ms_i64(hubledger::util::now_ms())],
                    )?;
                }
                for table in ["ledger_state", "snapshots"] {
                    if !has(table, "work_clock")? {
                        tx.execute_batch(&format!(
                            "ALTER TABLE {table} ADD COLUMN work_clock TEXT;"
                        ))?;
                    }
                }
                // V18 keeps separate counters for each unsigned split. Only an
                // active signed binding uses the common, daily pinned scope.
                if !has("route_groups", "scope")? {
                    tx.execute_batch("ALTER TABLE route_groups RENAME TO route_groups_v17;
                        CREATE TABLE route_groups (
                            day INTEGER NOT NULL, miner BLOB NOT NULL, account BLOB NOT NULL,
                            split TEXT NOT NULL, fed TEXT NOT NULL, up TEXT NOT NULL,
                            scope TEXT NOT NULL, PRIMARY KEY(day,miner,account,scope)
                        );
                        INSERT INTO route_groups
                        SELECT g.*, CASE WHEN EXISTS (
                            SELECT 1 FROM binding_state bs JOIN bindings b ON b.event_id=bs.active_event
                            WHERE bs.npub=g.miner AND b.raw_event <> 'null'
                        ) THEN '' ELSE g.split END FROM route_groups_v17 g;
                        DROP TABLE route_groups_v17;")?;
                }
                if old < 16 {
                    v16::migrate(&tx)?;
                }
                // A hub-share an older build had no answer for: retention keeps it until it is
                // decided, so the share chain is to decide it. Version 18 wrote one as refused
                // before it was sent, for the answer to overwrite, and so again when the link was
                // lost (`node lost: ...`): the node may have taken it.
                if old < 19 {
                    tx.execute(
                        "UPDATE hub_shares SET accepted = NULL
                         WHERE accepted = 0 AND (reason = ?1 OR reason LIKE 'node lost: %')",
                        [V18_UNANSWERED],
                    )?;
                    tx.execute(
                        "INSERT OR IGNORE INTO node_submits (share_hash, node_job_id, extranonce2,
                           ntime, nonce, version, is_block, created_ms, state)
                         SELECT share_hash, '', x'', 0, 0, 0, block_hash IS NOT NULL, sent_ms,
                           'undecided'
                         FROM hub_shares WHERE accepted IS NULL",
                        [],
                    )?;
                    // An older build kept nothing to send a pool's share again by, and the
                    // session it was for ended with that hub. It may have reached the pool.
                    tx.execute(
                        "UPDATE pool_shares
                         SET verdict = 'unconfirmed', code = 'hub-restart',
                             updated_ms = MAX(updated_ms, ?1)
                         WHERE verdict IN ('pending', 'submitted')
                           AND share_hash NOT IN (SELECT share_hash FROM sv1_submits)",
                        [ms_i64(hubledger::util::now_ms())],
                    )?;
                }
                tx.execute(
                    "UPDATE hub_meta SET value = ?1 WHERE key = 'schema_version'",
                    [SCHEMA_VERSION.to_string()],
                )?;
                tx.commit()?;
            }
            Some(v) => bail!("database schema version {v}, this build reads {SCHEMA_VERSION}"),
        }
        // A version-19 file from a build before `sv1_submits` named accounts, or before
        // `node_submits` counted what was sent.
        for (table, column, kind) in [
            ("sv1_submits", "account_id", "TEXT NOT NULL DEFAULT ''"),
            ("sv1_submits", "epoch", "INTEGER NOT NULL DEFAULT 0"),
            ("node_submits", "sends", "INTEGER NOT NULL DEFAULT 0"),
        ] {
            let has: bool = conn.query_row(
                "SELECT COUNT(*) > 0 FROM pragma_table_info(?1) WHERE name = ?2",
                [table, column],
                |r| r.get(0),
            )?;
            if !has {
                conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {kind};"))?;
            }
        }
        let hub_hex: Option<String> = conn
            .query_row(
                "SELECT value FROM hub_meta WHERE key = 'hub_npub'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match hub_hex {
            None => {
                conn.execute(
                    "INSERT INTO hub_meta (key, value) VALUES ('hub_npub', ?1)",
                    [hub.hex()],
                )?;
            }
            Some(h) if h == hub.hex() => {}
            Some(h) => bail!(
                "database belongs to hub {h}, not {}. After a key rotation the hub runs on the new key",
                hub.hex()
            ),
        }
        let keys = Self::read_key_chain(&conn, &hub)?;
        let mut worker_ids = HashMap::new();
        {
            let mut st = conn.prepare("SELECT id, npub, name, path FROM workers")?;
            let rows = st.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    WorkerId {
                        npub: key(r.get(1)?)?,
                        name: r.get(2)?,
                        path: path_of(&r.get::<_, String>(3)?)?,
                    },
                ))
            })?;
            for row in rows {
                let (id, w) = row?;
                worker_ids.insert(w, id);
            }
        }
        // Any arrangement-2 pool shares still `pending` or `submitted` from a
        // previous process can never receive a pool verdict after restart.
        let restart_ms = ms_i64(hubledger::util::now_ms());
        Self::drop_unreleased(&conn, restart_ms)?;
        conn.execute(
            "UPDATE account_pool_shares
             SET verdict = 'unconfirmed', code = 'hub-restart',
                 updated_ms = MAX(updated_ms, ?1)
             WHERE verdict IN ('pending', 'submitted')",
            params![restart_ms],
        )?;
        // Nor can a block-level share of an SV1 session that ended with the process. It may
        // have reached the pool.
        conn.execute(
            "UPDATE pool_shares
             SET verdict = 'unconfirmed', code = 'hub-restart',
                 updated_ms = MAX(updated_ms, ?1)
             WHERE verdict IN ('pending', 'submitted')
               AND share_hash IN (SELECT share_hash FROM sv1_submits)",
            params![restart_ms],
        )?;
        conn.execute("DELETE FROM sv1_submits", [])?;
        Ok(Self {
            conn,
            synchronous_full: sync == "FULL",
            keys,
            worker_ids,
            dirty_workers: HashSet::new(),
            dirty_miners: HashSet::new(),
            shares_pruned_to: 0,
            witness_file: None,
            inspecting: false,
        })
    }

    /// The schema version of the database behind `conn`, `None` for a new one: an error for
    /// one this build does not read. It only reads.
    fn schema_version(conn: &Connection) -> Result<Option<i64>> {
        let kept: bool = conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'hub_meta')",
            [],
            |r| r.get(0),
        )?;
        if !kept {
            return Ok(None);
        }
        let version: Option<String> = conn
            .query_row(
                "SELECT value FROM hub_meta WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match version.as_deref().map(|v| (v, v.parse::<i64>())) {
            None => Ok(None),
            Some((_, Ok(n))) if (1..=SCHEMA_VERSION).contains(&n) => Ok(Some(n)),
            Some((v, _)) => {
                bail!("database schema version {v}, this build reads {SCHEMA_VERSION}")
            }
        }
    }

    /// The database at `path`, opened read-only to be looked at (`hb-hub reconcile
    /// --dry-run`): nothing in it is written, upgraded or created.
    pub fn open_inspect(path: &str, hub: Key32) -> Result<Self> {
        let conn = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| format!("opening {path}"))?;
        conn.execute_batch("PRAGMA query_only = 1; PRAGMA busy_timeout = 5000;")?;
        // One state of the database for all it reads: each statement on its own would see what a
        // running hub committed since the last, and hold a payment against another moment's rows.
        // The snapshot is taken by the first read, and held while the store is.
        conn.execute_batch("BEGIN DEFERRED")?;
        match Self::schema_version(&conn)? {
            Some(SCHEMA_VERSION) => {}
            Some(v) => bail!(
                "{path} has schema version {v}, which the hub upgrades to {SCHEMA_VERSION} when \
                 it next starts: a dry run changes nothing, so start the hub on it once first"
            ),
            None => bail!("{path} is not a hub's database"),
        }
        let owner: Option<String> = conn
            .query_row(
                "SELECT value FROM hub_meta WHERE key = 'hub_npub'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if owner.as_deref() != Some(hub.hex().as_str()) {
            bail!(
                "database belongs to hub {}, not {}",
                owner.unwrap_or_default(),
                hub.hex()
            );
        }
        let keys = Self::read_key_chain(&conn, &hub)?;
        Ok(Self {
            conn,
            synchronous_full: true,
            keys,
            worker_ids: HashMap::new(),
            dirty_workers: HashSet::new(),
            dirty_miners: HashSet::new(),
            shares_pruned_to: 0,
            witness_file: None,
            inspecting: true,
        })
    }

    /// A second connection to the hub's database at `path`, for reads only: the API
    /// reads what it lists through it, off the engine lock (WAL readers never wait on
    /// the writer). `hub` is the key the database runs on now. Each query sees what is committed
    /// by then: it holds no transaction, which would keep the WAL from being checkpointed.
    pub fn open_reader(path: &str, hub: Key32) -> Result<Self> {
        let conn = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| format!("opening {path}"))?;
        conn.execute_batch("PRAGMA query_only = 1; PRAGMA busy_timeout = 5000;")?;
        match Self::schema_version(&conn)? {
            Some(SCHEMA_VERSION) => {}
            Some(v) => bail!("{path} has schema version {v}, this build reads {SCHEMA_VERSION}"),
            None => bail!("{path} is not a hub's database"),
        }
        let keys = Self::read_key_chain(&conn, &hub)?;
        Ok(Self {
            conn,
            // It writes nothing, so nothing of its needs syncing.
            synchronous_full: false,
            keys,
            worker_ids: HashMap::new(),
            dirty_workers: HashSet::new(),
            dirty_miners: HashSet::new(),
            shares_pruned_to: 0,
            witness_file: None,
            inspecting: true,
        })
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    pub(crate) fn meta_get(&self, k: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM hub_meta WHERE key = ?1", [k], |r| {
                r.get(0)
            })
            .optional()?)
    }

    fn read_key_chain(conn: &Connection, hub: &Key32) -> Result<HubKeys> {
        let mut st = conn.prepare("SELECT rotation, confirmation FROM key_rotations ORDER BY n")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut pairs = Vec::new();
        for row in rows {
            let (a, b) = row?;
            pairs.push((serde_json::from_str(&a)?, serde_json::from_str(&b)?));
        }
        HubKeys::from_pairs(hub, &pairs).map_err(|e| anyhow!("key_rotations: {e}"))
    }

    /// The hub's keys, oldest first with what each signs.
    pub fn keys(&self) -> &HubKeys {
        &self.keys
    }

    /// When the last snapshot was taken, on any path.
    pub fn last_snapshot_ms(&self) -> Result<Option<u64>> {
        let ms: Option<i64> =
            self.conn
                .query_row("SELECT MAX(taken_at_ms) FROM snapshots", [], |r| r.get(0))?;
        Ok(ms.map(|m| m as u64))
    }

    /// The `(rotation, confirmation)` events, oldest first.
    pub fn key_rotations(&self) -> Result<Vec<(Event, Event)>> {
        let mut st = self
            .conn
            .prepare_cached("SELECT rotation, confirmation FROM key_rotations ORDER BY n")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (a, b) = row?;
            out.push((serde_json::from_str(&a)?, serde_json::from_str(&b)?));
        }
        Ok(out)
    }

    /// Hand the hub to `new` (kind 1382): from each path's next snapshot on, only
    /// `new` signs. The hub must be stopped; it restarts on the new key.
    pub fn rotate_key(
        &mut self,
        old: &SigningKey,
        new: &SigningKey,
        chain: &str,
        now_s: u64,
    ) -> Result<(Event, Event)> {
        if old.pubkey() != self.keys.current() {
            bail!("this database's hub signs with {}", self.keys.current());
        }
        if self.keys.contains(&new.pubkey()) {
            bail!("the new key has already been this hub's");
        }
        let next = |conn: &Connection, path: Path| -> Result<u32> {
            let saved: Option<u32> = conn
                .query_row(
                    "SELECT next_snapshot_seq FROM ledger_state WHERE path = ?1",
                    [path.as_str()],
                    |r| r.get(0),
                )
                .optional()?;
            let taken: Option<u32> = conn.query_row(
                "SELECT MAX(snapshot_seq) FROM snapshots WHERE path = ?1",
                [path.as_str()],
                |r| r.get(0),
            )?;
            Ok(saved.unwrap_or(0).max(taken.map_or(0, |t| t + 1)))
        };
        let effective = [
            next(&self.conn, Path::Federation)?,
            next(&self.conn, Path::Upstream)?,
        ];
        let rotation = keyrot::rotation_event(old, &new.pubkey(), effective, chain, now_s);
        let confirmation = keyrot::confirmation_event(new, &rotation, now_s);
        self.durably(|tx| {
            tx.execute(
                "INSERT INTO key_rotations (rotation, confirmation) VALUES (?1, ?2)",
                params![
                    serde_json::to_string(&rotation)?,
                    serde_json::to_string(&confirmation)?
                ],
            )?;
            Self::put_meta_tx(tx, "hub_npub", new.pubkey().hex())?;
            Ok(())
        })?;
        self.keys = Self::read_key_chain(&self.conn, &new.pubkey())?;
        Ok((rotation, confirmation))
    }

    /// How far a relay has got (`engine::relay`).
    pub fn relay_cursor(&self, url: &str) -> Result<crate::engine::RelayCursor> {
        match self.meta_get(&format!("relay_cursor:{url}"))? {
            Some(v) => serde_json::from_str(&v).context("hub_meta relay cursor"),
            None => Ok(Default::default()),
        }
    }

    pub fn put_relay_cursor(&mut self, url: &str, c: &crate::engine::RelayCursor) -> Result<()> {
        self.put_meta(&format!("relay_cursor:{url}"), serde_json::to_string(c)?)
    }

    /// The newest binding applied from the relay at `url`: a reconnect asks it only
    /// from about there. Before cursors were kept per relay there was one for all.
    pub fn relay_bindings_since(&self, url: &str) -> Result<u64> {
        match self.meta_u64(&format!("relay_bindings_since:{url}"))? {
            Some(t) => Ok(t),
            None => Ok(self.meta_u64("relay_bindings_since")?.unwrap_or(0)),
        }
    }

    pub fn put_relay_bindings_since(&mut self, url: &str, t: u64) -> Result<()> {
        let k = format!("relay_bindings_since:{url}");
        if self.meta_u64(&k)?.is_none_or(|was| t > was) {
            self.put_meta(&k, t.to_string())?;
        }
        Ok(())
    }

    /// The height below which the block watcher has settled every block paying the hub:
    /// where a restart resumes its scan, rather than at the hub's first hub-share, which
    /// a pruned node no longer holds the blocks for.
    pub fn fedwatch_scan_from(&self) -> Result<Option<u32>> {
        Ok(self.meta_u64("fedwatch_scan_from")?.map(|h| h as u32))
    }

    /// The newest block the block watcher read, `(height, hash)`: a restart that finds
    /// another block there reads again what a reorganisation may have changed.
    pub fn fedwatch_scanned(&self) -> Result<Option<(u32, Key32)>> {
        let Some(v) = self.meta_get("fedwatch_scanned")? else {
            return Ok(None);
        };
        let (h, hash) = v
            .split_once(' ')
            .context("hub_meta fedwatch_scanned: no hash")?;
        Ok(Some((
            h.parse().context("hub_meta fedwatch_scanned")?,
            Key32::from_hex(hash).context("hub_meta fedwatch_scanned")?,
        )))
    }

    /// The federated blocks that paid the hub and are not split between its miners yet:
    /// `(height, block hash, sats)`.
    pub fn fedwatch_undecided(&self) -> Result<Vec<(u32, Key32, u64)>> {
        match self.meta_get("fedwatch_undecided")? {
            Some(v) => serde_json::from_str(&v).context("hub_meta fedwatch_undecided"),
            None => Ok(Vec::new()),
        }
    }

    pub fn put_fedwatch_undecided(&mut self, blocks: &[(u32, Key32, u64)]) -> Result<()> {
        let v = serde_json::to_string(blocks)?;
        self.durably(|tx| Ok(Self::put_meta_tx(tx, "fedwatch_undecided", v)?))
    }

    /// [`Self::fedwatch_scan_from`] and [`Self::fedwatch_scanned`], in one transaction.
    pub fn put_fedwatch_position(
        &mut self,
        from: u32,
        scanned: Option<(u32, Key32)>,
    ) -> Result<()> {
        self.durably(|tx| {
            Self::put_meta_tx(tx, "fedwatch_scan_from", from.to_string())?;
            if let Some((h, hash)) = scanned {
                Self::put_meta_tx(tx, "fedwatch_scanned", format!("{h} {}", hash.hex()))?;
            }
            Ok(())
        })
    }

    /// Run `f` in a transaction that is on disk, power loss included, once this returns. A
    /// payment is written before it leaves, and must not be lost after it has: its balances
    /// would be owed again, and paid a second time. So is whatever is committed to where the hub
    /// cannot take it back (a snapshot whose root goes into a coinbase, its terms, its key), and
    /// each change of what is owed or of what the wallet did. With `synchronous = normal` a commit
    /// only reaches the WAL, synced at the next checkpoint; these few commits sync it, and
    /// not every share's.
    fn durably<T>(&mut self, f: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
        #[cfg(test)]
        DURABLE_COMMITS.with(|c| c.set(c.get() + 1));
        if !self.synchronous_full {
            self.conn.execute_batch("PRAGMA synchronous = FULL")?;
        }
        let r = (|| {
            let tx = self.conn.transaction()?;
            let v = f(&tx)?;
            tx.commit()?;
            Ok(v)
        })();
        if !self.synchronous_full {
            // What was written stays written: a setting not restored costs speed only.
            if let Err(e) = self.conn.execute_batch("PRAGMA synchronous = NORMAL") {
                tracing::warn!("restoring synchronous = normal: {e:#}");
            }
        }
        r
    }

    /// The connection's `synchronous` setting: 1 normal, 2 full.
    pub fn synchronous(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("PRAGMA synchronous", [], |r| r.get(0))?)
    }

    fn put_meta(&mut self, k: &str, v: String) -> Result<()> {
        self.conn.execute(
            "INSERT INTO hub_meta (key, value) VALUES (?1, ?2)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![k, v],
        )?;
        Ok(())
    }

    fn meta_u64(&self, k: &str) -> Result<Option<u64>> {
        match self.meta_get(k)? {
            Some(v) => Ok(Some(v.parse().with_context(|| format!("hub_meta {k}"))?)),
            None => Ok(None),
        }
    }

    fn put_meta_tx(tx: &Transaction<'_>, k: &str, v: String) -> rusqlite::Result<()> {
        tx.execute(
            "INSERT INTO hub_meta (key, value) VALUES (?1, ?2)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![k, v],
        )?;
        Ok(())
    }

    /// True when the database has never held a ledger (fresh install).
    pub fn is_empty(&self) -> Result<bool> {
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM ledger_state", [], |r| r.get(0))?;
        Ok(n == 0)
    }

    /// Write the initial ledger rows, one per path, for a fresh database.
    pub fn init(&mut self, state: &HubState) -> Result<()> {
        self.durably(|tx| {
            for path in PATHS {
                let pl = state.path(path);
                Self::write_ledger_state(tx, path, &pl.ledger, pl.next_snapshot_seq)?;
            }
            let l = &state.federation.ledger;
            Self::put_meta_tx(tx, "alpha_fp", l.alpha_fp.to_string())?;
            Self::put_meta_tx(
                tx,
                "rescale_log2_threshold",
                l.rescale_log2_threshold.to_string(),
            )?;
            Ok(())
        })
    }

    fn write_ledger_state(
        tx: &Transaction<'_>,
        path: Path,
        l: &ScoreLedger,
        next_snapshot_seq: u32,
    ) -> rusqlite::Result<()> {
        tx.execute(
            "INSERT INTO ledger_state (path, d_fp, scale_gen, total_stored, next_snapshot_seq,work_clock)
             VALUES (?1, ?2, ?3, ?4, ?5,?6)
             ON CONFLICT (path) DO UPDATE SET d_fp = excluded.d_fp, scale_gen = excluded.scale_gen,
               total_stored = excluded.total_stored, next_snapshot_seq = excluded.next_snapshot_seq, work_clock=excluded.work_clock",
            params![
                path.as_str(),
                l.d_fp.to_string(),
                l.scale_gen,
                l.total_stored.to_string(),
                next_snapshot_seq,l.clock.map(|c|serde_json::to_string(&c)).transpose().map_err(|e|rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?
            ],
        )?;
        Ok(())
    }

    fn write_score(
        tx: &Transaction<'_>,
        path: Path,
        npub: &Key32,
        score: u128,
    ) -> rusqlite::Result<()> {
        tx.prepare_cached(
            "INSERT INTO scores (npub, path, stored_score) VALUES (?1, ?2, ?3)
             ON CONFLICT (npub, path) DO UPDATE SET stored_score = excluded.stored_score",
        )?
        .execute(params![blob(npub), path.as_str(), score.to_string()])?;
        Ok(())
    }

    /// A worker's row id, its row made in `tx` if it has none. The caller
    /// keeps a new id in `worker_ids` once `tx` commits: a rolled back row's
    /// id would name no row.
    fn worker_id_in(
        tx: &Transaction<'_>,
        known: &HashMap<WorkerId, i64>,
        w: &WorkerId,
    ) -> rusqlite::Result<(i64, bool)> {
        if let Some(id) = known.get(w) {
            return Ok((*id, false));
        }
        tx.prepare_cached(
            "INSERT INTO workers (npub, name, path) VALUES (?1, ?2, ?3)
             ON CONFLICT (npub, name, path) DO NOTHING",
        )?
        .execute(params![blob(&w.npub), w.name, w.path.as_str()])?;
        let id: i64 = tx
            .prepare_cached("SELECT id FROM workers WHERE npub = ?1 AND name = ?2 AND path = ?3")?
            .query_row(params![blob(&w.npub), w.name, w.path.as_str()], |r| {
                r.get(0)
            })?;
        Ok((id, true))
    }

    /// A share with this hash recorded, or with a receipt: a share replayed
    /// onto a later job whose header is the same. Its engine job (if the share
    /// row is kept) and when it was accepted.
    pub fn known_share(&self, share_hash: &Key32) -> Result<Option<(Option<u64>, u64)>> {
        let share = self
            .conn
            .prepare_cached("SELECT job_id, accepted_ms FROM shares WHERE share_hash = ?1")?
            .query_row(params![blob(share_hash)], |r| {
                Ok((Some(r.get::<_, i64>(0)? as u64), r.get::<_, i64>(1)? as u64))
            })
            .optional()?;
        if share.is_some() {
            return Ok(share);
        }
        // A share pruned before its receipt still has the receipt, which names
        // no job.
        let rec = self
            .conn
            .prepare_cached("SELECT unix_ms FROM receipts WHERE share_hash = ?1")?
            .query_row(params![blob(share_hash)], |r| {
                Ok((None, r.get::<_, i64>(0)? as u64))
            })
            .optional()?;
        if rec.is_some() {
            return Ok(rec);
        }
        Ok(self
            .conn
            .prepare_cached("SELECT unix_ms FROM account_receipts WHERE share_hash = ?1")?
            .query_row(params![blob(share_hash)], |r| {
                Ok((None, r.get::<_, i64>(0)? as u64))
            })
            .optional()?)
    }

    /// Group-commit a batch of accepted shares (plus receipts, rescales, implicit
    /// first-share address bindings, scores, `ledger_state`, and worker counters) in a
    /// single `BEGIN IMMEDIATE ... COMMIT` SQLite transaction.
    pub fn record_shares_batch(
        &mut self,
        shares: &[BatchShareWrite<'_>],
        paths: &[BatchPathCommit<'_>],
        workers: &[WorkerSnapshot<'_>],
    ) -> Result<()> {
        self.record_shares_exposed(shares, paths, workers, BatchExposure::default(), &[])
    }

    /// [`Self::record_shares_batch`] with what the shares move of the FPPS exposure, and the
    /// blocks whose shares are credited nothing (`stale`). A batch with a block in it is on
    /// disk, power loss included, once this returns: the block's row and its share's credit
    /// are kept together or not at all.
    pub fn record_shares_exposed(
        &mut self,
        shares: &[BatchShareWrite<'_>],
        paths: &[BatchPathCommit<'_>],
        workers: &[WorkerSnapshot<'_>],
        exposure: BatchExposure<'_>,
        stale: &[PendingBlockRow],
    ) -> Result<()> {
        let full = !self.synchronous_full
            && (!stale.is_empty() || shares.iter().any(|s| s.pending_block.is_some()));
        if full {
            self.conn.execute_batch("PRAGMA synchronous = FULL")?;
        }
        let r = self.write_shares(shares, paths, workers, exposure, stale);
        if full {
            if let Err(e) = self.conn.execute_batch("PRAGMA synchronous = NORMAL") {
                tracing::warn!("restoring synchronous = normal: {e:#}");
            }
        }
        r
    }

    fn write_shares(
        &mut self,
        shares: &[BatchShareWrite<'_>],
        paths: &[BatchPathCommit<'_>],
        workers: &[WorkerSnapshot<'_>],
        exposure: BatchExposure<'_>,
        stale: &[PendingBlockRow],
    ) -> Result<()> {
        if shares.is_empty() && stale.is_empty() {
            return Ok(());
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut new_worker_ids: HashMap<WorkerId, i64> = HashMap::new();
        for b in stale {
            Self::write_pending_block(&tx, b)?;
        }
        for (day, seq, npub, work) in exposure.open_work {
            Self::write_open_work(&tx, *day, *seq, npub, *work)?;
        }
        for l in exposure.luck {
            Self::write_luck(&tx, l)?;
        }
        for (hour, credited, expected) in exposure.forwarding {
            Self::write_forwarding(&tx, *hour, *credited, *expected)?;
        }
        for item in shares {
            if let Some(b) = item.pending_block {
                Self::write_pending_block(&tx, b)?;
            }
            let s = &item.share;
            let day = s.accepted_ms / 86_400_000;
            if item.receipt.is_some() || item.account_receipt.is_some() {
                tx.prepare_cached("INSERT INTO receipt_counts(day,n) VALUES (?1,1) ON CONFLICT(day) DO UPDATE SET n=n+1")?.execute([day])?;
            }
            if let Some(route) = item.route {
                let account = route.account.as_ref().map_or(&[][..], |a| &a.0[..]);
                let split = route.split.label();
                let scope = if route.pinned { "" } else { split.as_str() };
                tx.prepare_cached("INSERT INTO route_groups(day,miner,account,split,fed,up,scope) VALUES (?1,?2,?3,?4,?5,?6,?7)
                    ON CONFLICT(day,miner,account,scope) DO UPDATE SET fed=excluded.fed,up=excluded.up")?
                    .execute(params![day,blob(&s.worker.npub),account,split,route.work[0].to_string(),route.work[1].to_string(),scope])?;
            }
            let path = s.worker.path;
            let npub = s.worker.npub;
            let worker_id = if let Some(&id) = self
                .worker_ids
                .get(s.worker)
                .or_else(|| new_worker_ids.get(s.worker))
            {
                id
            } else {
                let (id, _) = Self::worker_id_in(&tx, &self.worker_ids, s.worker)?;
                new_worker_ids.insert(s.worker.clone(), id);
                id
            };
            tx.prepare_cached(
                "INSERT INTO shares (worker_id, path, job_id, template_id, version, ntime, nonce,
                   extranonce2, share_hash, local_target, weight, snapshot_seq, meets_federation,
                   meets_bitcoin, accepted_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            )?
            .execute(params![
                worker_id,
                path.as_str(),
                s.job_id as i64,
                s.template_id as i64,
                s.version,
                s.ntime,
                s.nonce,
                s.extranonce,
                blob(&s.share_hash),
                s.local_target,
                s.weight as i64,
                s.snapshot_seq,
                s.meets_federation,
                s.meets_bitcoin,
                s.accepted_ms as i64,
            ])?;
            if let Some(sr) = item.receipt {
                let r = &sr.receipt;
                tx.prepare_cached(
                    "INSERT INTO receipts (seq, share_hash, npub, path, snapshot_seq, scale_gen,
                       local_target, d_fp_after, stored_score_after, total_stored_after, unix_ms, sig)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                )?
                .execute(params![
                    sr.seq as i64,
                    blob(&r.share_hash),
                    blob(&r.miner_npub),
                    r.path.as_str(),
                    r.snapshot_seq,
                    r.scale_gen,
                    r.local_target,
                    r.d_fp_after.to_string(),
                    r.stored_score_after.to_string(),
                    r.total_stored_after.to_string(),
                    r.unix_ms as i64,
                    &r.sig[..],
                ])?;
            }
            if let Some(sar) = item.account_receipt {
                let r = &sar.receipt;
                tx.prepare_cached(
                    "INSERT INTO account_receipts (seq, share_hash, hub_npub, npub, account_id,
                       local_target, pool_target, sent, unix_ms, sig)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                )?
                .execute(params![
                    sar.seq as i64,
                    blob(&r.share_hash),
                    blob(&r.hub_npub),
                    blob(&r.miner_npub),
                    blob(&r.account_id),
                    r.local_target,
                    r.pool_target,
                    i64::from(r.sent),
                    r.unix_ms as i64,
                    &r.sig[..],
                ])?;
            }
            if let Some(aps) = item.account_pool_share {
                Self::write_account_pool_share(&tx, aps)?;
            }
            if let Some(ev) = item.rescale {
                tx.execute(
                    "INSERT INTO rescales (path, scale_gen_new, scale_gen_old, factor_fp, at_snapshot_seq, sig)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        ev.path.as_str(),
                        ev.scale_gen_new,
                        ev.scale_gen_old,
                        ev.factor_fp.to_string(),
                        ev.at_snapshot_seq,
                        &ev.sig[..]
                    ],
                )?;
            }
            if let Some((b, st, miner)) = item.address_binding {
                tx.prepare_cached(
                    "INSERT OR REPLACE INTO bindings (event_id, npub, payout_script, donation_bps,
                       alias, created_ms, effective_block, raw_event, payout_mode)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                )?
                .execute(params![
                    hex::decode(&b.event_id)?,
                    blob(&npub),
                    b.payout_script,
                    b.donation_bps,
                    b.alias,
                    (b.created_at * 1000) as i64,
                    b.effective_block,
                    serde_json::to_string(&b.raw_event)?,
                    b.payout_mode.as_str(),
                ])?;
                Self::write_binding_state(&tx, &npub, st)?;
                Self::write_miner(&tx, &npub, miner)?;
            } else if let Some(m) = item.new_miner {
                Self::write_miner(&tx, &npub, m)?;
            }
        }
        for pc in paths {
            if pc.full_scores {
                for (npub, sc) in &pc.ledger.scores {
                    Self::write_score(&tx, pc.path, npub, sc.0)?;
                }
            } else {
                for npub in pc.touched_miners {
                    Self::write_score(&tx, pc.path, npub, pc.ledger.stored(npub))?;
                }
            }
            let n = tx
                .prepare_cached(
                    "UPDATE ledger_state SET d_fp = ?2, scale_gen = ?3, total_stored = ?4,
                       next_snapshot_seq = ?5,work_clock=?6 WHERE path = ?1",
                )?
                .execute(params![
                    pc.path.as_str(),
                    pc.ledger.d_fp.to_string(),
                    pc.ledger.scale_gen,
                    pc.ledger.total_stored.to_string(),
                    pc.next_snapshot_seq,
                    pc.ledger
                        .clock
                        .map(|c| serde_json::to_string(&c))
                        .transpose()?
                ])?;
            if n != 1 {
                bail!("no ledger_state row for path {}", pc.path.as_str());
            }
        }
        for ws in workers {
            let worker_id = if let Some(&id) = self
                .worker_ids
                .get(ws.worker)
                .or_else(|| new_worker_ids.get(ws.worker))
            {
                id
            } else {
                let (id, _) = Self::worker_id_in(&tx, &self.worker_ids, ws.worker)?;
                new_worker_ids.insert(ws.worker.clone(), id);
                id
            };
            tx.prepare_cached(
                "UPDATE workers SET last_share_ms = ?2, accepted = ?3, stale = ?4,
                   rejected = ?5, best_share_diff = ?6 WHERE id = ?1",
            )?
            .execute(params![
                worker_id,
                ws.last_share_ms as i64,
                ws.accepted as i64,
                ws.stale as i64,
                ws.rejected as i64,
                ws.best_share_diff,
            ])?;
        }
        tx.commit()?;
        for (wk, id) in new_worker_ids {
            self.worker_ids.insert(wk, id);
        }
        for item in shares {
            self.dirty_miners.insert(item.share.worker.npub);
            if workers.is_empty() {
                self.dirty_workers.insert(item.share.worker.clone());
            }
        }
        for ws in workers {
            self.dirty_workers.remove(ws.worker);
        }
        Ok(())
    }

    /// Single-share wrapper over [`Self::record_shares_batch`]. `receipt` is `None` only
    /// when the withhold-receipt cheat is on; `rescale` carries a rescale this
    /// share triggered (all scores are rewritten with it). `ledger` and
    /// `next_snapshot_seq` are the share's path's.
    pub fn record_share(
        &mut self,
        s: &ShareWrite<'_>,
        ledger: &ScoreLedger,
        next_snapshot_seq: u32,
        rescale: Option<&Rescale>,
        receipt: Option<&StoredReceipt>,
        new_miner: Option<&MinerRow>,
    ) -> Result<()> {
        let npub = s.worker.npub;
        let touched = [npub];
        let item = BatchShareWrite {
            route: None,
            share: ShareWrite {
                worker: s.worker,
                job_id: s.job_id,
                template_id: s.template_id,
                version: s.version,
                ntime: s.ntime,
                nonce: s.nonce,
                extranonce: s.extranonce,
                share_hash: s.share_hash,
                local_target: s.local_target,
                weight: s.weight,
                snapshot_seq: s.snapshot_seq,
                meets_federation: s.meets_federation,
                meets_bitcoin: s.meets_bitcoin,
                accepted_ms: s.accepted_ms,
            },
            rescale,
            receipt,
            account_receipt: None,
            account_pool_share: None,
            address_binding: None,
            new_miner,
            pending_block: None,
        };
        let path_commit = BatchPathCommit {
            path: s.worker.path,
            ledger,
            next_snapshot_seq,
            full_scores: rescale.is_some(),
            touched_miners: &touched,
        };
        self.record_shares_batch(&[item], &[path_commit], &[])
    }

    fn write_miner(tx: &Transaction<'_>, npub: &Key32, m: &MinerRow) -> rusqlite::Result<()> {
        tx.prepare_cached(
            "INSERT INTO miners (npub, alias, first_seen_ms, last_seen_ms) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (npub) DO UPDATE SET alias = excluded.alias,
               last_seen_ms = excluded.last_seen_ms",
        )?
        .execute(params![
            blob(npub),
            m.alias,
            m.first_seen_ms as i64,
            m.last_seen_ms as i64
        ])?;
        Ok(())
    }

    pub fn note_worker(&mut self, w: &WorkerId) {
        self.dirty_workers.insert(w.clone());
    }

    /// Write worker counters and miner last-seen times changed since the last flush,
    /// plus the counters in `hub_meta`, in one transaction. Runs on every
    /// template refresh.
    pub fn flush(&mut self, state: &HubState, meta: Meta) -> Result<()> {
        let workers: Vec<WorkerId> = self.dirty_workers.drain().collect();
        let tx = self.conn.transaction()?;
        let mut new_ids = Vec::new();
        for wk in &workers {
            if let Some(w) = state.workers.get(wk) {
                let (id, new) = Self::worker_id_in(&tx, &self.worker_ids, wk)?;
                if new {
                    new_ids.push((wk, id));
                }
                tx.prepare_cached(
                    "UPDATE workers SET last_share_ms = ?2, accepted = ?3, stale = ?4,
                       rejected = ?5, best_share_diff = ?6 WHERE id = ?1",
                )?
                .execute(params![
                    id,
                    w.last_share_ms as i64,
                    w.accepted as i64,
                    w.stale as i64,
                    w.rejected as i64,
                    w.best_share_diff
                ])?;
            }
        }
        for npub in self.dirty_miners.drain() {
            if let Some(m) = state.miners.get(&npub) {
                Self::write_miner(&tx, &npub, m)?;
            }
        }
        Self::write_meta(&tx, meta)?;
        tx.commit()?;
        for (wk, id) in new_ids {
            self.worker_ids.insert(wk.clone(), id);
        }
        Ok(())
    }

    fn write_meta(tx: &Transaction<'_>, m: Meta) -> rusqlite::Result<()> {
        Self::put_meta_tx(tx, "next_template_id", m.next_template_id.to_string())?;
        Self::put_meta_tx(tx, "next_receipt_seq", m.next_receipt_seq.to_string())?;
        Self::put_meta_tx(
            tx,
            "next_account_receipt_seq",
            m.next_account_receipt_seq.to_string(),
        )?;
        Self::put_meta_tx(tx, "next_job_id", m.next_job_id.to_string())?;
        Self::put_meta_tx(
            tx,
            "last_distribution_ms",
            m.last_distribution_ms.to_string(),
        )?;
        Ok(())
    }

    /// A new snapshot, committed before its job is issued.
    pub fn put_snapshot(
        &mut self,
        s: &StoredSnapshot,
        ledger: &ScoreLedger,
        next_snapshot_seq: u32,
        meta: Meta,
    ) -> Result<()> {
        let h = &s.header;
        self.durably(|tx| {
            tx.execute(
                "INSERT INTO snapshots (snapshot_seq, path, scale_gen, d_at_snapshot, total_stored,
                   leaf_count, tree_root, hub_ledger_root, donation_bps_committed, template_id,
                   taken_at_ms, leaves, referenced_by, version,work_clock)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,?15)",
                params![
                    h.snapshot_seq,
                    h.path.as_str(),
                    h.scale_gen,
                    h.d_at_snapshot.to_string(),
                    h.total_stored.to_string(),
                    h.leaf_count,
                    blob(&h.tree_root),
                    &h.hub_ledger_root()[..],
                    h.donation_bps_committed,
                    s.template_id as i64,
                    h.taken_at_ms as i64,
                    leaves_to_bytes(&s.leaves),
                    s.referenced_by.as_ref().map(|k| k.0.to_vec()),
                    h.version,
                    h.clock.map(|c| serde_json::to_string(&c)).transpose()?,
                ],
            )?;
            Self::write_ledger_state(tx, h.path, ledger, next_snapshot_seq)?;
            Self::write_meta(tx, meta)?;
            Ok(())
        })
    }

    /// Mark a snapshot as referenced by a hub-share or block, which keeps it
    /// from retention.
    pub fn set_snapshot_referenced(&mut self, path: Path, seq: u32, by: &Key32) -> Result<()> {
        self.durably(|tx| {
            tx.execute(
                "UPDATE snapshots SET referenced_by = ?3 WHERE snapshot_seq = ?1 AND path = ?2",
                params![seq, path.as_str(), blob(by)],
            )?;
            Ok(())
        })
    }

    pub fn has_snapshot(&self, path: Path, seq: u32) -> Result<bool> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT EXISTS (SELECT 1 FROM snapshots WHERE snapshot_seq = ?1 AND path = ?2)",
            )?
            .query_row(params![seq, path.as_str()], |r| r.get(0))?)
    }

    pub fn snapshot(&self, path: Path, seq: u32) -> Result<Option<StoredSnapshot>> {
        let hub = self.keys.key_at(path, seq);
        let row = self
            .conn
            .query_row(
                "SELECT scale_gen, d_at_snapshot, total_stored, leaf_count, tree_root,
                   donation_bps_committed, template_id, taken_at_ms, leaves, referenced_by,
                   version,work_clock
                 FROM snapshots WHERE snapshot_seq = ?1 AND path = ?2",
                params![seq, path.as_str()],
                |r| {
                    Ok((
                        SnapshotHeader {
                            clock: read_clock(r.get(11)?)?,
                            hub_npub: hub,
                            path,
                            snapshot_seq: seq,
                            scale_gen: r.get(0)?,
                            d_at_snapshot: u128_of(r.get(1)?)?,
                            total_stored: u128_of(r.get(2)?)?,
                            leaf_count: r.get(3)?,
                            tree_root: key(r.get(4)?)?,
                            donation_bps_committed: r.get(5)?,
                            taken_at_ms: r.get::<_, i64>(7)? as u64,
                            version: r.get(10)?,
                        },
                        r.get::<_, i64>(6)? as u64,
                        r.get::<_, Vec<u8>>(8)?,
                        r.get::<_, Option<Vec<u8>>>(9)?,
                    ))
                },
            )
            .optional()?;
        let Some((header, template_id, leaves, referenced_by)) = row else {
            return Ok(None);
        };
        Ok(Some(StoredSnapshot {
            leaves: leaves_from_bytes(&leaves, header.version)
                .map_err(|e| anyhow::anyhow!("snapshot {seq} leaves: {e:?}"))?,
            header,
            template_id,
            referenced_by: referenced_by.map(key).transpose()?,
        }))
    }

    /// Headers of the snapshots kept on `path` with `snapshot_seq > after`,
    /// oldest first, up to `limit`, each with what references it.
    pub fn snapshot_headers(&self, path: Path, after: u32, limit: usize) -> Result<Vec<HeaderRow>> {
        let keys = &self.keys;
        let mut st = self.conn.prepare_cached(
            "SELECT snapshot_seq, scale_gen, d_at_snapshot, total_stored, leaf_count, tree_root,
               donation_bps_committed, taken_at_ms, referenced_by, version,work_clock
             FROM snapshots WHERE path = ?1 AND snapshot_seq > ?2
             ORDER BY snapshot_seq LIMIT ?3",
        )?;
        let rows = st.query_map(params![path.as_str(), after, limit as i64], |r| {
            Ok((
                SnapshotHeader {
                    clock: read_clock(r.get(10)?)?,
                    hub_npub: keys.key_at(path, r.get(0)?),
                    path,
                    snapshot_seq: r.get(0)?,
                    scale_gen: r.get(1)?,
                    d_at_snapshot: u128_of(r.get(2)?)?,
                    total_stored: u128_of(r.get(3)?)?,
                    leaf_count: r.get(4)?,
                    tree_root: key(r.get(5)?)?,
                    donation_bps_committed: r.get(6)?,
                    taken_at_ms: r.get::<_, i64>(7)? as u64,
                    version: r.get(9)?,
                },
                r.get::<_, Option<Vec<u8>>>(8)?.map(key).transpose()?,
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Insert or update a `pool_shares` row (TDR 06 §5.2).
    pub fn put_pool_share(&mut self, r: &PoolShareRow) -> Result<()> {
        Ok(Self::write_pool_share(&self.conn, r)?)
    }

    /// A block-level share queued for the SV1 pool of `session`: its `pool_shares` row and
    /// what was sent, on disk before the miner is answered.
    pub fn put_sv1_block(
        &mut self,
        r: &PoolShareRow,
        session: u64,
        s: &sv1_link::Sv1Share,
    ) -> Result<()> {
        self.durably(|tx| {
            Self::write_pool_share(tx, r)?;
            Self::write_sv1_submit(tx, &r.share_hash, None, session, s, r.created_ms)
        })
    }

    /// A block-level share queued for a miner's own SV1 account, on disk before the miner is
    /// answered. Its `account_pool_shares` row comes with its receipt, or not at all.
    pub fn put_account_sv1_block(
        &mut self,
        share_hash: &Key32,
        (account_id, epoch): (&Key32, u64),
        session: u64,
        s: &sv1_link::Sv1Share,
        at_ms: u64,
    ) -> Result<()> {
        self.durably(|tx| {
            let account = Some((account_id, epoch));
            Self::write_sv1_submit(tx, share_hash, account, session, s, at_ms)
        })
    }

    /// Nothing more is to be sent of these blocks of [`Self::put_account_sv1_block`].
    pub fn finish_account_sv1_blocks(&mut self, blocks: &[Key32]) -> Result<()> {
        let tx = self.conn.transaction()?;
        for b in blocks {
            tx.execute(
                "DELETE FROM sv1_submits WHERE share_hash = ?1",
                params![blob(b)],
            )?;
        }
        Ok(tx.commit()?)
    }

    fn write_sv1_submit(
        tx: &Transaction<'_>,
        share_hash: &Key32,
        account: Option<(&Key32, u64)>,
        session: u64,
        s: &sv1_link::Sv1Share,
        at_ms: u64,
    ) -> Result<()> {
        let mut extranonce2 = [s.miner_en1, s.miner_en2].concat();
        extranonce2.resize(8 + s.en2_pad_len, 0);
        tx.execute(
            "INSERT OR REPLACE INTO sv1_submits (share_hash, session, pool_job_id,
               extranonce2, ntime, nonce, version_bits, created_ms, account_id, epoch)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                blob(share_hash),
                session as i64,
                s.pool_job_id,
                extranonce2,
                s.ntime,
                s.nonce,
                s.version ^ s.job_version,
                ms_i64(at_ms),
                account.map(|a| a.0.hex()).unwrap_or_default(),
                account.map_or(0, |a| a.1) as i64,
            ],
        )?;
        Ok(())
    }

    /// The last verdict on a share of [`Self::put_sv1_block`].
    pub fn finish_sv1_block(&mut self, r: &PoolShareRow) -> Result<()> {
        let tx = self.conn.transaction()?;
        Self::write_pool_share(&tx, r)?;
        tx.execute(
            "DELETE FROM sv1_submits WHERE share_hash = ?1",
            params![blob(&r.share_hash)],
        )?;
        Ok(tx.commit()?)
    }

    fn write_pool_share(conn: &Connection, r: &PoolShareRow) -> rusqlite::Result<()> {
        conn.execute(
            "INSERT INTO pool_shares (share_hash, job_id, pool_job_id, channel_id, target, seq,
               verdict, code, ack_seq, block, created_ms, updated_ms, pool)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT (share_hash) DO UPDATE SET seq = excluded.seq,
               verdict = excluded.verdict, code = excluded.code, ack_seq = excluded.ack_seq,
               updated_ms = excluded.updated_ms",
            params![
                blob(&r.share_hash),
                r.job_id as i64,
                r.pool_job_id,
                r.channel_id,
                r.target,
                r.seq,
                r.verdict.as_str(),
                r.code,
                r.ack_seq,
                r.block,
                r.created_ms as i64,
                r.updated_ms as i64,
                r.pool,
            ],
        )?;
        Ok(())
    }

    /// `pool_shares` rows created in `[from_ms, to_ms)`, oldest first, at
    /// most `limit`.
    pub fn pool_shares(&self, from_ms: u64, to_ms: u64, limit: usize) -> Result<Vec<PoolShareRow>> {
        let mut st = self.conn.prepare(
            "SELECT share_hash, job_id, pool_job_id, channel_id, target, seq, verdict, code,
                    ack_seq, block, created_ms, updated_ms, pool
             FROM pool_shares WHERE created_ms >= ?1 AND created_ms < ?2
             ORDER BY created_ms, rowid LIMIT ?3",
        )?;
        let rows = st.query_map(params![ms_i64(from_ms), ms_i64(to_ms), limit as i64], |r| {
            let verdict: String = r.get(6)?;
            Ok(PoolShareRow {
                share_hash: key(r.get(0)?)?,
                job_id: r.get::<_, i64>(1)? as u64,
                pool_job_id: r.get(2)?,
                channel_id: r.get(3)?,
                target: r.get(4)?,
                seq: r.get(5)?,
                verdict: PoolVerdict::parse(&verdict).ok_or_else(|| {
                    rusqlite::Error::FromSqlConversionFailure(
                        6,
                        rusqlite::types::Type::Text,
                        format!("unknown pool share verdict {verdict}").into(),
                    )
                })?,
                code: r.get(7)?,
                ack_seq: r.get(8)?,
                block: r.get(9)?,
                created_ms: r.get::<_, i64>(10)? as u64,
                updated_ms: r.get::<_, i64>(11)? as u64,
                pool: r.get(12)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// `(day, verdict, code, target, count)`: how many `pool_shares` rows
    /// created in `[from_ms, to_ms)` have that verdict, code and target, per
    /// UTC day (days since the epoch), merging both live `pool_shares` rows and
    /// finalized day rollups in `pool_share_day_counts`.
    pub fn pool_share_counts(&self, from_ms: u64, to_ms: u64) -> Result<Vec<PoolShareCount>> {
        if from_ms >= to_ms {
            return Ok(Vec::new());
        }
        type PoolCountKey = (u64, u8, Option<String>, u32, Option<String>);
        let mut merged: BTreeMap<PoolCountKey, u64> = BTreeMap::new();
        let verdict_ord = |v: PoolVerdict| -> u8 {
            PoolVerdict::ALL.iter().position(|x| *x == v).unwrap_or(0) as u8
        };
        {
            let mut st = self.conn.prepare(
                "SELECT created_ms / ?3 AS day, verdict, code, target, COUNT(*), pool
                 FROM pool_shares WHERE created_ms >= ?1 AND created_ms < ?2
                 GROUP BY day, verdict, code, target, pool ORDER BY day",
            )?;
            let rows = st.query_map(params![ms_i64(from_ms), ms_i64(to_ms), DAY_MS], |r| {
                let verdict: String = r.get(1)?;
                Ok(PoolShareCount {
                    day: r.get::<_, i64>(0)? as u64,
                    verdict: PoolVerdict::parse(&verdict).unwrap_or(PoolVerdict::Pending),
                    code: r.get(2)?,
                    target: r.get(3)?,
                    count: r.get::<_, i64>(4)? as u64,
                    pool: r.get(5)?,
                })
            })?;
            for row in rows {
                let c = row?;
                *merged
                    .entry((c.day, verdict_ord(c.verdict), c.code, c.target, c.pool))
                    .or_default() += c.count;
            }
        }
        let day_ms = DAY_MS as u64;
        let first_full_day = from_ms.div_ceil(day_ms);
        let end_full_day = to_ms / day_ms;
        if first_full_day < end_full_day {
            let mut st = self.conn.prepare(
                "SELECT day, verdict, code, target, count, pool
                 FROM pool_share_day_counts WHERE day >= ?1 AND day < ?2 ORDER BY day",
            )?;
            let rows = st.query_map(
                params![day_i64(first_full_day), day_i64(end_full_day)],
                |r| {
                    let verdict: String = r.get(1)?;
                    let code: String = r.get(2)?;
                    let pool: String = r.get(5)?;
                    Ok(PoolShareCount {
                        day: r.get::<_, i64>(0)? as u64,
                        verdict: PoolVerdict::parse(&verdict).unwrap_or(PoolVerdict::Pending),
                        code: (!code.is_empty()).then_some(code),
                        target: r.get(3)?,
                        count: r.get::<_, i64>(4)? as u64,
                        pool: (!pool.is_empty()).then_some(pool),
                    })
                },
            )?;
            for row in rows {
                let c = row?;
                *merged
                    .entry((c.day, verdict_ord(c.verdict), c.code, c.target, c.pool))
                    .or_default() += c.count;
            }
        }
        Ok(merged
            .into_iter()
            .map(|((day, vo, code, target, pool), count)| PoolShareCount {
                day,
                verdict: PoolVerdict::ALL[vo as usize],
                code,
                target,
                count,
                pool,
            })
            .collect())
    }

    /// Open an outage; returns its id.
    pub fn open_outage(&mut self, start_ms: u64, reason: &str) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO upstream_outages (start_ms, reason) VALUES (?1, ?2)",
            params![ms_i64(start_ms), reason],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// The outage reached its federation routing phase at `routed_ms`.
    pub fn set_outage_routed(&mut self, id: i64, routed_ms: u64) -> Result<()> {
        self.conn.execute(
            "UPDATE upstream_outages SET routed_ms = ?2 WHERE id = ?1",
            params![id, ms_i64(routed_ms)],
        )?;
        Ok(())
    }

    /// Close one outage, or (`id = None`) every open one, as of `end_ms`.
    pub fn close_outage(&mut self, id: Option<i64>, end_ms: u64) -> Result<usize> {
        Ok(match id {
            Some(id) => self.conn.execute(
                "UPDATE upstream_outages SET end_ms = ?2 WHERE id = ?1 AND end_ms IS NULL",
                params![id, ms_i64(end_ms)],
            )?,
            None => self.conn.execute(
                "UPDATE upstream_outages SET end_ms = ?1 WHERE end_ms IS NULL",
                params![ms_i64(end_ms)],
            )?,
        })
    }

    /// Open a pool period (TDR 06b §4.8): the hub mines for `pool` from
    /// `start_ms`. Returns its id.
    pub fn open_pool_period(&mut self, pool: &str, start_ms: u64) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO upstream_pool_periods (pool, start_ms) VALUES (?1, ?2)",
            params![pool, ms_i64(start_ms)],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Close one pool period, or (`id = None`) every open one, as of
    /// `end_ms`, for `reason`.
    pub fn close_pool_period(
        &mut self,
        id: Option<i64>,
        end_ms: u64,
        reason: &str,
    ) -> Result<usize> {
        Ok(match id {
            Some(id) => self.conn.execute(
                "UPDATE upstream_pool_periods SET end_ms = ?2, end_reason = ?3
                 WHERE id = ?1 AND end_ms IS NULL",
                params![id, ms_i64(end_ms), reason],
            )?,
            None => self.conn.execute(
                "UPDATE upstream_pool_periods SET end_ms = ?1, end_reason = ?2
                 WHERE end_ms IS NULL",
                params![ms_i64(end_ms), reason],
            )?,
        })
    }

    /// Pool periods that overlap `[from_ms, to_ms)`, oldest first.
    pub fn pool_periods(&self, from_ms: u64, to_ms: u64) -> Result<Vec<PoolPeriodRow>> {
        let mut st = self.conn.prepare(
            "SELECT id, pool, start_ms, end_ms, end_reason FROM upstream_pool_periods
             WHERE start_ms < ?2 AND (end_ms IS NULL OR end_ms >= ?1) ORDER BY start_ms, id",
        )?;
        let rows = st.query_map(params![ms_i64(from_ms), ms_i64(to_ms)], |r| {
            Ok(PoolPeriodRow {
                id: r.get(0)?,
                pool: r.get(1)?,
                start_ms: r.get::<_, i64>(2)? as u64,
                end_ms: r.get::<_, Option<i64>>(3)?.map(|v| v as u64),
                end_reason: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Outages that overlap `[from_ms, to_ms)`, oldest first.
    pub fn outages(&self, from_ms: u64, to_ms: u64) -> Result<Vec<OutageRow>> {
        let mut st = self.conn.prepare(
            "SELECT id, start_ms, end_ms, routed_ms, reason FROM upstream_outages
             WHERE start_ms < ?2 AND (end_ms IS NULL OR end_ms >= ?1) ORDER BY start_ms, id",
        )?;
        let rows = st.query_map(params![ms_i64(from_ms), ms_i64(to_ms)], |r| {
            Ok(OutageRow {
                id: r.get(0)?,
                start_ms: r.get::<_, i64>(1)? as u64,
                end_ms: r.get::<_, Option<i64>>(2)?.map(|v| v as u64),
                routed_ms: r.get::<_, Option<i64>>(3)?.map(|v| v as u64),
                reason: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // ---- arrangement 2: miner pool accounts (schema 14, amendment 53) ----

    /// Record or update a `(npub, account_id)` association (no raw `pool_user` stored).
    pub fn touch_miner_account(
        &mut self,
        npub: &Key32,
        account_id: &Key32,
        pool: &str,
        now_ms: u64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO miner_accounts (npub, account_id, pool, first_seen_ms, last_seen_ms)
             VALUES (?1, ?2, ?3, ?4, ?4)
             ON CONFLICT (npub, account_id) DO UPDATE SET
               pool = excluded.pool,
               last_seen_ms = MAX(last_seen_ms, excluded.last_seen_ms)",
            params![blob(npub), blob(account_id), pool, ms_i64(now_ms)],
        )?;
        Ok(())
    }

    /// All miner accounts associated with `npub`.
    pub fn miner_accounts(&self, npub: &Key32) -> Result<Vec<MinerAccountRow>> {
        let mut st = self.conn.prepare(
            "SELECT npub, account_id, pool, first_seen_ms, last_seen_ms
             FROM miner_accounts WHERE npub = ?1 ORDER BY first_seen_ms, account_id",
        )?;
        let rows = st.query_map(params![blob(npub)], |r| {
            Ok(MinerAccountRow {
                npub: key(r.get(0)?)?,
                account_id: key(r.get(1)?)?,
                pool: r.get(2)?,
                first_seen_ms: r.get::<_, i64>(3)? as u64,
                last_seen_ms: r.get::<_, i64>(4)? as u64,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Whether `npub` has any stored arrangement-2 data (accounts, receipts, or pool shares).
    pub fn has_any_account_data(&self, npub: &Key32) -> Result<bool> {
        let found: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM miner_accounts WHERE npub = ?1)
                 OR EXISTS(SELECT 1 FROM account_receipts WHERE npub = ?1)
                 OR EXISTS(SELECT 1 FROM account_pool_shares WHERE npub = ?1)",
            params![blob(npub)],
            |r| r.get(0),
        )?;
        Ok(found)
    }

    /// Paged `account_receipts` for `npub` with `seq > after`, ascending.
    pub fn account_receipts(
        &self,
        npub: &Key32,
        after: u64,
        limit: usize,
    ) -> Result<(Vec<StoredAccountReceipt>, Option<u64>)> {
        let cap = limit.clamp(1, 10_000);
        let mut st = self.conn.prepare(
            "SELECT seq, share_hash, hub_npub, npub, account_id, local_target, pool_target,
                    sent, unix_ms, sig
             FROM account_receipts
             WHERE npub = ?1 AND seq > ?2
             ORDER BY seq ASC
             LIMIT ?3",
        )?;
        let rows = st.query_map(params![blob(npub), after as i64, (cap + 1) as i64], |r| {
            let sig_vec: Vec<u8> = r.get(9)?;
            let sig: [u8; 64] = sig_vec.try_into().map_err(|_| {
                rusqlite::Error::FromSqlConversionFailure(
                    9,
                    rusqlite::types::Type::Blob,
                    "bad 64-byte signature".into(),
                )
            })?;
            Ok(StoredAccountReceipt {
                seq: r.get::<_, i64>(0)? as u64,
                receipt: AccountReceipt {
                    version: hubledger::account::ACCOUNT_RECEIPT_V1,
                    hub_npub: key(r.get(2)?)?,
                    miner_npub: key(r.get(3)?)?,
                    share_hash: key(r.get(1)?)?,
                    local_target: r.get(5)?,
                    account_id: key(r.get(4)?)?,
                    pool_target: r.get(6)?,
                    sent: r.get::<_, i64>(7)? != 0,
                    unix_ms: r.get::<_, i64>(8)? as u64,
                    sig,
                },
            })
        })?;
        let mut out: Vec<StoredAccountReceipt> = rows.collect::<rusqlite::Result<_>>()?;
        let next = if out.len() > cap {
            out.truncate(cap);
            out.last().map(|r| r.seq)
        } else {
            None
        };
        Ok((out, next))
    }

    /// `(day, account_id, local_target, count)` for `npub`'s `account_receipts`
    /// in `[from_ms, to_ms)`, grouped so callers can sum exact `u128` work.
    pub fn account_receipt_work_by_day(
        &self,
        npub: &Key32,
        from_ms: u64,
        to_ms: u64,
    ) -> Result<Vec<(u64, Key32, u32, u64)>> {
        if from_ms >= to_ms {
            return Ok(Vec::new());
        }
        let mut st = self.conn.prepare(
            "SELECT unix_ms / ?4 AS day, account_id, local_target, COUNT(*)
             FROM account_receipts
             WHERE npub = ?1 AND unix_ms >= ?2 AND unix_ms < ?3
             GROUP BY day, account_id, local_target
             ORDER BY day",
        )?;
        let rows = st.query_map(
            params![blob(npub), ms_i64(from_ms), ms_i64(to_ms), DAY_MS],
            |r| {
                Ok((
                    r.get::<_, i64>(0)? as u64,
                    key(r.get(1)?)?,
                    r.get(2)?,
                    r.get::<_, i64>(3)? as u64,
                ))
            },
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The row of a share sent to a miner's own pool account, with its receipt.
    pub(crate) fn write_account_pool_share(
        conn: &Connection,
        r: &AccountPoolShareRow,
    ) -> rusqlite::Result<()> {
        conn.prepare_cached(
            "INSERT INTO account_pool_shares (share_hash, account_id, npub, job_id, pool_job_id,
               channel_id, target, seq, verdict, code, ack_seq, block, created_ms, updated_ms, pool)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
             ON CONFLICT (share_hash) DO UPDATE SET seq = excluded.seq,
               verdict = excluded.verdict, code = excluded.code, ack_seq = excluded.ack_seq,
               updated_ms = excluded.updated_ms",
        )?
        .execute(params![
            blob(&r.share_hash),
            blob(&r.account_id),
            blob(&r.npub),
            r.job_id as i64,
            r.pool_job_id,
            r.channel_id,
            r.target,
            r.seq,
            r.verdict.as_str(),
            r.code,
            r.ack_seq,
            r.block,
            ms_i64(r.created_ms),
            ms_i64(r.updated_ms),
            r.pool,
        ])?;
        Ok(())
    }

    /// [`Self::set_account_pool_verdicts`] of one share.
    pub fn set_account_pool_verdict(&mut self, r: &AccountPoolShareRow) -> Result<()> {
        self.set_account_pool_verdicts(std::slice::from_ref(r))
    }

    /// What became of these shares at their pools, in one transaction. It adds no row: one comes
    /// with its receipt ([`Self::record_shares_batch`]) or not at all, and a verdict on a share
    /// whose receipt was not committed is for nobody (rule 11's reverse check).
    pub fn set_account_pool_verdicts(&mut self, rows: &[AccountPoolShareRow]) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        {
            let mut st = tx.prepare_cached(
                "UPDATE account_pool_shares SET seq = ?2, verdict = ?3, code = ?4, ack_seq = ?5,
                   updated_ms = ?6 WHERE share_hash = ?1",
            )?;
            for r in rows {
                st.execute(params![
                    blob(&r.share_hash),
                    r.seq,
                    r.verdict.as_str(),
                    r.code,
                    r.ack_seq,
                    ms_i64(r.updated_ms),
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Per-day aggregates of `account_pool_shares` for `npub` in `[from_ms, to_ms)`,
    /// grouped by `(day, account_id, pool, verdict, target)` so callers can compute
    /// exact `u128` accepted pool work without loading unbounded per-share rows.
    #[allow(clippy::type_complexity)]
    pub fn account_pool_share_summary_by_day(
        &self,
        npub: &Key32,
        from_ms: u64,
        to_ms: u64,
    ) -> Result<Vec<(u64, Key32, String, PoolVerdict, u32, u64)>> {
        if from_ms >= to_ms {
            return Ok(Vec::new());
        }
        let mut st = self.conn.prepare(
            "SELECT created_ms / ?4 AS day, account_id, pool, verdict, target, COUNT(*)
             FROM account_pool_shares
             WHERE npub = ?1 AND created_ms >= ?2 AND created_ms < ?3
             GROUP BY day, account_id, pool, verdict, target
             ORDER BY day",
        )?;
        let rows = st.query_map(
            params![blob(npub), ms_i64(from_ms), ms_i64(to_ms), DAY_MS],
            |r| {
                let verdict: String = r.get(3)?;
                let pv = PoolVerdict::parse(&verdict).ok_or_else(|| {
                    rusqlite::Error::FromSqlConversionFailure(
                        3,
                        rusqlite::types::Type::Text,
                        format!("unknown account pool share verdict {verdict}").into(),
                    )
                })?;
                Ok((
                    r.get::<_, i64>(0)? as u64,
                    key(r.get(1)?)?,
                    r.get(2)?,
                    pv,
                    r.get(4)?,
                    r.get::<_, i64>(5)? as u64,
                ))
            },
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Paged `account_pool_shares` for `npub` with `rowid > after` and
    /// `created_ms` in `[from_ms, to_ms)`, ascending by `rowid`.
    #[allow(clippy::type_complexity)]
    pub fn account_pool_shares_paged(
        &self,
        npub: &Key32,
        after: u64,
        from_ms: u64,
        to_ms: u64,
        limit: usize,
    ) -> Result<(Vec<(u64, AccountPoolShareRow)>, Option<u64>)> {
        if from_ms >= to_ms {
            return Ok((Vec::new(), None));
        }
        let cap = limit.clamp(1, 10_000);
        let mut st = self.conn.prepare(
            "SELECT rowid, share_hash, account_id, npub, job_id, pool_job_id, channel_id, target,
                    seq, verdict, code, ack_seq, block, created_ms, updated_ms, pool
             FROM account_pool_shares
             WHERE npub = ?1 AND rowid > ?2 AND created_ms >= ?3 AND created_ms < ?4
             ORDER BY rowid ASC
             LIMIT ?5",
        )?;
        let rows = st.query_map(
            params![
                blob(npub),
                after as i64,
                ms_i64(from_ms),
                ms_i64(to_ms),
                (cap + 1) as i64,
            ],
            |r| {
                let verdict: String = r.get(9)?;
                Ok((
                    r.get::<_, i64>(0)? as u64,
                    AccountPoolShareRow {
                        share_hash: key(r.get(1)?)?,
                        account_id: key(r.get(2)?)?,
                        npub: key(r.get(3)?)?,
                        job_id: r.get::<_, i64>(4)? as u64,
                        pool_job_id: r.get(5)?,
                        channel_id: r.get(6)?,
                        target: r.get(7)?,
                        seq: r.get(8)?,
                        verdict: PoolVerdict::parse(&verdict).ok_or_else(|| {
                            rusqlite::Error::FromSqlConversionFailure(
                                9,
                                rusqlite::types::Type::Text,
                                format!("unknown account pool share verdict {verdict}").into(),
                            )
                        })?,
                        code: r.get(10)?,
                        ack_seq: r.get(11)?,
                        block: r.get(12)?,
                        created_ms: r.get::<_, i64>(13)? as u64,
                        updated_ms: r.get::<_, i64>(14)? as u64,
                        pool: r.get(15)?,
                    },
                ))
            },
        )?;
        let mut out: Vec<(u64, AccountPoolShareRow)> = rows.collect::<rusqlite::Result<_>>()?;
        let next = if out.len() > cap {
            out.truncate(cap);
            out.last().map(|(seq, _)| *seq)
        } else {
            None
        };
        Ok((out, next))
    }

    /// Prune up to `batch` `account_receipts` rows strictly older than `before_ms`.
    pub fn prune_account_receipts(&mut self, before_ms: u64, batch: usize) -> Result<usize> {
        if before_ms == 0 || batch == 0 {
            return Ok(0);
        }
        Ok(self.conn.execute(
            "DELETE FROM account_receipts WHERE seq IN (
               SELECT seq FROM account_receipts WHERE unix_ms < ?1 ORDER BY seq LIMIT ?2)",
            params![ms_i64(before_ms), batch as i64],
        )?)
    }

    /// Prune up to `batch` finalized `account_pool_shares` rows strictly older than `before_ms`.
    pub fn prune_account_pool_shares(&mut self, before_ms: u64, batch: usize) -> Result<usize> {
        if before_ms == 0 || batch == 0 {
            return Ok(0);
        }
        Ok(self.conn.execute(
            "DELETE FROM account_pool_shares WHERE rowid IN (
               SELECT rowid FROM account_pool_shares
               WHERE created_ms < ?1 AND verdict NOT IN ('pending', 'submitted')
               ORDER BY created_ms, rowid LIMIT ?2)",
            params![ms_i64(before_ms), batch as i64],
        )?)
    }

    /// Prune up to `batch` closed `account_outages` rows whose `end_ms < before_ms`.
    pub fn prune_account_outages(&mut self, before_ms: u64, batch: usize) -> Result<usize> {
        if before_ms == 0 || batch == 0 {
            return Ok(0);
        }
        Ok(self.conn.execute(
            "DELETE FROM account_outages WHERE id IN (
               SELECT id FROM account_outages
               WHERE end_ms IS NOT NULL AND end_ms < ?1
               ORDER BY end_ms LIMIT ?2)",
            params![ms_i64(before_ms), batch as i64],
        )?)
    }

    /// Prune up to `batch` idle `miner_accounts` rows older than `before_ms` that have
    /// no remaining receipts, pool shares, or outages.
    pub fn prune_idle_miner_accounts(&mut self, before_ms: u64, batch: usize) -> Result<usize> {
        if before_ms == 0 || batch == 0 {
            return Ok(0);
        }
        Ok(self.conn.execute(
            "DELETE FROM miner_accounts WHERE rowid IN (
               SELECT m.rowid FROM miner_accounts m
               WHERE m.last_seen_ms < ?1
                 AND NOT EXISTS (
                   SELECT 1 FROM account_receipts r
                   WHERE r.npub = m.npub AND r.account_id = m.account_id
                 )
                 AND NOT EXISTS (
                   SELECT 1 FROM account_pool_shares p
                   WHERE p.npub = m.npub AND p.account_id = m.account_id
                 )
                 AND NOT EXISTS (
                   SELECT 1 FROM account_outages o
                   WHERE o.account_id = m.account_id
                 )
               ORDER BY m.last_seen_ms LIMIT ?2)",
            params![ms_i64(before_ms), batch as i64],
        )?)
    }

    /// All `account_pool_shares` rows for `npub` created in `[from_ms, to_ms)`, oldest first.
    pub fn account_pool_shares(
        &self,
        npub: &Key32,
        from_ms: u64,
        to_ms: u64,
    ) -> Result<Vec<AccountPoolShareRow>> {
        if from_ms >= to_ms {
            return Ok(Vec::new());
        }
        let mut st = self.conn.prepare(
            "SELECT share_hash, account_id, npub, job_id, pool_job_id, channel_id, target, seq,
                    verdict, code, ack_seq, block, created_ms, updated_ms, pool
             FROM account_pool_shares
             WHERE npub = ?1 AND created_ms >= ?2 AND created_ms < ?3
             ORDER BY created_ms, rowid",
        )?;
        let rows = st.query_map(params![blob(npub), ms_i64(from_ms), ms_i64(to_ms)], |r| {
            let verdict: String = r.get(8)?;
            Ok(AccountPoolShareRow {
                share_hash: key(r.get(0)?)?,
                account_id: key(r.get(1)?)?,
                npub: key(r.get(2)?)?,
                job_id: r.get::<_, i64>(3)? as u64,
                pool_job_id: r.get(4)?,
                channel_id: r.get(5)?,
                target: r.get(6)?,
                seq: r.get(7)?,
                verdict: PoolVerdict::parse(&verdict).ok_or_else(|| {
                    rusqlite::Error::FromSqlConversionFailure(
                        8,
                        rusqlite::types::Type::Text,
                        format!("unknown account pool share verdict {verdict}").into(),
                    )
                })?,
                code: r.get(9)?,
                ack_seq: r.get(10)?,
                block: r.get(11)?,
                created_ms: r.get::<_, i64>(12)? as u64,
                updated_ms: r.get::<_, i64>(13)? as u64,
                pool: r.get(14)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Open an account outage; returns its id.
    pub fn open_account_outage(
        &mut self,
        account_id: &Key32,
        start_ms: u64,
        reason: &str,
    ) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO account_outages (account_id, start_ms, reason) VALUES (?1, ?2, ?3)",
            params![blob(account_id), ms_i64(start_ms), reason],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Close one account outage, or (`id = None`) every open one, as of `end_ms`.
    pub fn close_account_outage(&mut self, id: Option<i64>, end_ms: u64) -> Result<usize> {
        Ok(match id {
            Some(id) => self.conn.execute(
                "UPDATE account_outages SET end_ms = ?2 WHERE id = ?1 AND end_ms IS NULL",
                params![id, ms_i64(end_ms)],
            )?,
            None => self.conn.execute(
                "UPDATE account_outages SET end_ms = ?1 WHERE end_ms IS NULL",
                params![ms_i64(end_ms)],
            )?,
        })
    }

    /// Account outages for `account_id` that overlap `[from_ms, to_ms)`, oldest first.
    pub fn account_outages(
        &self,
        account_id: &Key32,
        from_ms: u64,
        to_ms: u64,
    ) -> Result<Vec<AccountOutageRow>> {
        if from_ms >= to_ms {
            return Ok(Vec::new());
        }
        let mut st = self.conn.prepare(
            "SELECT id, account_id, start_ms, end_ms, reason FROM account_outages
             WHERE account_id = ?1 AND start_ms < ?3 AND (end_ms IS NULL OR end_ms >= ?2)
             ORDER BY start_ms, id",
        )?;
        let rows = st.query_map(
            params![blob(account_id), ms_i64(from_ms), ms_i64(to_ms)],
            |r| {
                Ok(AccountOutageRow {
                    id: r.get(0)?,
                    account_id: key(r.get(1)?)?,
                    start_ms: r.get::<_, i64>(2)? as u64,
                    end_ms: r.get::<_, Option<i64>>(3)?.map(|v| v as u64),
                    reason: r.get(4)?,
                })
            },
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Account outages for any of `ids` overlapping `[from_ms, to_ms)`, oldest first.
    pub fn account_outages_for_ids(
        &self,
        ids: &[Key32],
        from_ms: u64,
        to_ms: u64,
    ) -> Result<Vec<AccountOutageRow>> {
        let mut out = Vec::new();
        for id in ids {
            out.extend(self.account_outages(id, from_ms, to_ms)?);
        }
        out.sort_by_key(|o| (o.start_ms, o.id));
        Ok(out)
    }

    // ---- federation fallbacks (schema 10) ----

    /// Open a fallback: the hub mines standalone, its node or sidecar gone. Returns its id.
    pub fn open_fallback(&mut self, start_ms: u64, reason: &str) -> Result<i64> {
        self.durably(|tx| {
            tx.execute(
                "INSERT INTO federation_fallbacks (start_ms, reason) VALUES (?1, ?2)",
                params![ms_i64(start_ms), reason],
            )?;
            Ok(tx.last_insert_rowid())
        })
    }

    /// A standalone job of fallback `id` pays snapshot `seq`.
    pub fn add_fallback_snapshot(&mut self, id: i64, seq: u32) -> Result<()> {
        self.durably(|tx| {
            tx.execute(
                "INSERT OR IGNORE INTO fallback_snapshots (snapshot_seq, fallback_id) VALUES (?1, ?2)",
                params![seq, id],
            )?;
            Ok(())
        })
    }

    /// Close one fallback, or (`id = None`) every open one, as of `end_ms`.
    pub fn close_fallback(&mut self, id: Option<i64>, end_ms: u64) -> Result<()> {
        self.durably(|tx| {
            match id {
                Some(id) => tx.execute(
                    "UPDATE federation_fallbacks SET end_ms = ?2 WHERE id = ?1 AND end_ms IS NULL",
                    params![id, ms_i64(end_ms)],
                )?,
                None => tx.execute(
                    "UPDATE federation_fallbacks SET end_ms = ?1 WHERE end_ms IS NULL",
                    params![ms_i64(end_ms)],
                )?,
            };
            Ok(())
        })
    }

    /// Every fallback, oldest first, with the snapshots its standalone jobs paid.
    pub fn fallbacks(&self) -> Result<Vec<FallbackRow>> {
        let mut st = self
            .conn
            .prepare("SELECT id, start_ms, end_ms, reason FROM federation_fallbacks ORDER BY id")?;
        let mut rows: Vec<FallbackRow> = st
            .query_map([], |r| {
                Ok(FallbackRow {
                    id: r.get(0)?,
                    start_ms: r.get::<_, i64>(1)? as u64,
                    end_ms: r.get::<_, Option<i64>>(2)?.map(|v| v as u64),
                    reason: r.get(3)?,
                    snapshots: Vec::new(),
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        let mut st = self.conn.prepare(
            "SELECT fallback_id, snapshot_seq FROM fallback_snapshots ORDER BY snapshot_seq",
        )?;
        let seqs = st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, u32>(1)?)))?;
        let at: HashMap<i64, usize> = rows.iter().enumerate().map(|(i, f)| (f.id, i)).collect();
        for s in seqs {
            let (id, seq) = s?;
            if let Some(&i) = at.get(&id) {
                rows[i].snapshots.push(seq);
            }
        }
        Ok(rows)
    }

    // ---- split=auto (TDR 06 §5.4, schema 7) ----

    /// Store a day's `split=auto` value; a day is computed once.
    pub fn put_split_auto(&mut self, r: &AutoDayRow) -> Result<()> {
        let a = &r.auto;
        self.durably(|tx| {
            tx.execute(
                "INSERT INTO split_auto (day, from_day, terms_seq, share_interval_s,
                   target_blocks_per_month, floor_bps, lo_height, hi_height, shares, first_height,
                   first_time, last_height, last_time, mean_q64, expected_milli, f_bps, computed_ms,
                   left_out)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
                params![
                    day_i64(a.day),
                    day_i64(a.from_day),
                    r.terms_seq,
                    a.params.share_interval_s,
                    a.params.target_blocks_per_month,
                    a.params.floor_bps,
                    a.lo,
                    a.hi,
                    a.shares,
                    a.first.map(|f| f.height),
                    a.first.map(|f| f.time),
                    a.last.map(|f| f.height),
                    a.last.map(|f| f.time),
                    a.mean_q64,
                    a.expected_milli.map(|e| e.to_string()),
                    a.f_bps,
                    ms_i64(r.computed_ms),
                    a.left_out,
                ],
            )?;
            Ok(())
        })
    }

    const AUTO_COLUMNS: &'static str = "day, from_day, terms_seq, share_interval_s,
        target_blocks_per_month, floor_bps, lo_height, hi_height, shares, first_height,
        first_time, last_height, last_time, mean_q64, expected_milli, f_bps, computed_ms,
        left_out";

    fn auto_row(r: &rusqlite::Row) -> rusqlite::Result<AutoDayRow> {
        use hubledger::split_auto::{AutoDay, AutoParams, ShareRef, ALL_BPS};
        let at = |h: Option<u32>, t: Option<u32>| match (h, t) {
            (Some(height), Some(time)) => Some(ShareRef { height, time }),
            _ => None,
        };
        let f_bps: u16 = r.get(15)?;
        let expected: Option<String> = r.get(14)?;
        Ok(AutoDayRow {
            auto: AutoDay {
                day: r.get::<_, i64>(0)? as u64,
                from_day: r.get::<_, i64>(1)? as u64,
                params: AutoParams {
                    share_interval_s: r.get(3)?,
                    target_blocks_per_month: r.get(4)?,
                    floor_bps: r.get(5)?,
                },
                lo: r.get(6)?,
                hi: r.get(7)?,
                shares: r.get(8)?,
                left_out: r.get(17)?,
                first: at(r.get(9)?, r.get(10)?),
                last: at(r.get(11)?, r.get(12)?),
                mean_q64: r.get(13)?,
                expected_milli: expected.and_then(|e| e.parse().ok()),
                f_bps,
                upstream_bps: ALL_BPS - f_bps.min(ALL_BPS),
            },
            terms_seq: r.get(2)?,
            computed_ms: r.get::<_, i64>(16)? as u64,
        })
    }

    /// The `split=auto` days in `[from_day, to_day]`, oldest first.
    pub fn split_auto_days(&self, from_day: u64, to_day: u64) -> Result<Vec<AutoDayRow>> {
        let mut st = self.conn.prepare(&format!(
            "SELECT {} FROM split_auto WHERE day >= ?1 AND day <= ?2 ORDER BY day",
            Self::AUTO_COLUMNS
        ))?;
        let rows = st.query_map(params![day_i64(from_day), day_i64(to_day)], Self::auto_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The newest `split=auto` day.
    pub fn split_auto_latest(&self) -> Result<Option<AutoDayRow>> {
        Ok(self
            .conn
            .query_row(
                &format!(
                    "SELECT {} FROM split_auto ORDER BY day DESC LIMIT 1",
                    Self::AUTO_COLUMNS
                ),
                [],
                Self::auto_row,
            )
            .optional()?)
    }

    // ---- the upstream path's FPPS accounting (TDR 06 §5.5 to §5.7, schema 6) ----

    /// Add a terms version (its kind-1383 event) to the chain.
    pub fn put_terms(&mut self, seq: u32, effective_from: u64, ev: &Event) -> Result<()> {
        self.durably(|tx| {
            tx.execute(
                "INSERT INTO upstream_terms (seq, event_id, created_at, effective_from, raw_event)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    seq,
                    ev.id,
                    ev.created_at as i64,
                    effective_from as i64,
                    serde_json::to_string(ev)?
                ],
            )?;
            Ok(())
        })
    }

    /// The terms chain's events, oldest first.
    pub fn terms(&self) -> Result<Vec<Event>> {
        let mut st = self
            .conn
            .prepare("SELECT raw_event FROM upstream_terms ORDER BY seq")?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?).context("upstream_terms.raw_event")?);
        }
        Ok(out)
    }

    /// Every upstream receipt signed in `[from_ms, to_ms)`: `(miner,
    /// unix_ms, local_target)`, in issue order.
    pub fn upstream_receipts(&self, from_ms: u64, to_ms: u64) -> Result<Vec<(Key32, u64, u32)>> {
        let mut st = self.conn.prepare(
            "SELECT npub, unix_ms, local_target FROM receipts
             WHERE path = 'upstream' AND unix_ms >= ?1 AND unix_ms < ?2 ORDER BY seq",
        )?;
        let rows = st.query_map(params![ms_i64(from_ms), ms_i64(to_ms)], |r| {
            Ok((key(r.get(0)?)?, r.get::<_, i64>(1)? as u64, r.get(2)?))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The upstream work signed in `[from_ms, to_ms)`, summed for a
    /// settlement: `(miner, local_target, receipts)`. From the covering index
    /// `receipts_upstream_work` alone, so the engine lock is held for the
    /// day's index entries only.
    pub fn upstream_work(&self, from_ms: u64, to_ms: u64) -> Result<Vec<(Key32, u32, u64)>> {
        let mut st = self.conn.prepare_cached(
            "SELECT npub, local_target, COUNT(*) FROM receipts
             WHERE path = 'upstream' AND unix_ms >= ?1 AND unix_ms < ?2
             GROUP BY npub, local_target ORDER BY npub, local_target",
        )?;
        let rows = st.query_map(params![ms_i64(from_ms), ms_i64(to_ms)], |r| {
            Ok((key(r.get(0)?)?, r.get(1)?, r.get::<_, i64>(2)? as u64))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The newest snapshot on `path` taken before `before_ms`: on the
    /// upstream path, the one current at a day's close.
    pub fn snapshot_before(&self, path: Path, before_ms: u64) -> Result<Option<u32>> {
        Ok(self.conn.query_row(
            "SELECT MAX(snapshot_seq) FROM snapshots WHERE path = ?1 AND taken_at_ms < ?2",
            params![path.as_str(), ms_i64(before_ms)],
            |r| r.get(0),
        )?)
    }

    /// Settle a UTC day: its rate, the miners' obligations, the ledger entries
    /// that credit them and the payout scripts they commit, in one transaction.
    pub fn settle_upstream_day(
        &mut self,
        rate: &DayRate,
        rows: &[UpstreamDayRow],
        entries: &[LedgerEntry],
        scripts: &[(Key32, Vec<u8>)],
        settled_ms: u64,
    ) -> Result<()> {
        self.durably(|tx| {
            tx.execute(
                "INSERT INTO upstream_rates (day, source, from_day, blocks, first_height, last_height,
                   subsidy_sats, fees_sats, reward_sats, bits, settled_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    rate.day as i64,
                    rate_source_str(rate.source),
                    rate.from_day as i64,
                    rate.blocks,
                    rate.first_height,
                    rate.last_height,
                    sats_i64(rate.subsidy_sats),
                    sats_i64(rate.fees_sats),
                    sats_i64(rate.reward_sats),
                    rate.bits,
                    ms_i64(settled_ms),
                ],
            )?;
            for r in rows {
                tx.execute(
                    "INSERT INTO upstream_days (day, npub, terms_seq, work, receipts, snapshot_seq,
                       donation_bps, value_sats, gross_sats, donation_sats, fee_sats, net_sats,
                       settled_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                    params![
                        r.day as i64,
                        blob(&r.npub),
                        r.terms_seq,
                        r.work.to_string(),
                        r.receipts,
                        r.snapshot_seq,
                        r.donation_bps,
                        sats_i64(r.value_sats),
                        sats_i64(r.gross_sats),
                        sats_i64(r.donation_sats),
                        sats_i64(r.fee_sats),
                        sats_i64(r.net_sats),
                        ms_i64(r.settled_ms),
                    ],
                )?;
            }
            Self::write_entries(tx, entries)?;
            // What was open of the day is owed now, or was nothing.
            tx.execute(
                "DELETE FROM upstream_open_work WHERE day <= ?1",
                [day_i64(rate.day)],
            )?;
            for (npub, script) in scripts {
                tx.execute(
                    "INSERT INTO pay_scripts (npub, script) VALUES (?1, ?2)
                     ON CONFLICT (npub) DO UPDATE SET script = excluded.script",
                    params![blob(npub), script],
                )?;
            }
            Ok(())
        })
    }

    /// The settled days' rates in `[from_day, to_day]`, oldest first, each
    /// with when it was settled.
    pub fn upstream_rates(&self, from_day: u64, to_day: u64) -> Result<Vec<(DayRate, u64)>> {
        let mut st = self.conn.prepare(
            "SELECT day, source, from_day, blocks, first_height, last_height, subsidy_sats,
               fees_sats, reward_sats, bits, settled_ms
             FROM upstream_rates WHERE day >= ?1 AND day <= ?2 ORDER BY day",
        )?;
        let rows = st.query_map(params![day_i64(from_day), day_i64(to_day)], |r| {
            Ok((
                DayRate {
                    day: r.get::<_, i64>(0)? as u64,
                    source: rate_source_of(&r.get::<_, String>(1)?)?,
                    from_day: r.get::<_, i64>(2)? as u64,
                    blocks: r.get(3)?,
                    first_height: r.get(4)?,
                    last_height: r.get(5)?,
                    subsidy_sats: r.get::<_, i64>(6)? as u64,
                    fees_sats: r.get::<_, i64>(7)? as u64,
                    reward_sats: r.get::<_, i64>(8)? as u64,
                    bits: r.get(9)?,
                },
                r.get::<_, i64>(10)? as u64,
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The newest settled day.
    pub fn last_settled_day(&self) -> Result<Option<u64>> {
        let d: Option<i64> =
            self.conn
                .query_row("SELECT MAX(day) FROM upstream_rates", [], |r| r.get(0))?;
        Ok(d.map(|d| d as u64))
    }

    /// `upstream_days` rows in `[from_day, to_day]`, of one miner or all,
    /// ordered by day, miner and terms version.
    pub fn upstream_days(
        &self,
        npub: Option<&Key32>,
        from_day: u64,
        to_day: u64,
    ) -> Result<Vec<UpstreamDayRow>> {
        let mut st = self.conn.prepare(
            "SELECT day, npub, terms_seq, work, receipts, snapshot_seq, donation_bps, value_sats,
               gross_sats, donation_sats, fee_sats, net_sats, settled_ms
             FROM upstream_days WHERE day >= ?1 AND day <= ?2 AND (?3 IS NULL OR npub = ?3)
             ORDER BY day, npub, terms_seq",
        )?;
        let rows = st.query_map(
            params![
                day_i64(from_day),
                day_i64(to_day),
                npub.map(|k| k.0.to_vec())
            ],
            |r| {
                Ok(UpstreamDayRow {
                    day: r.get::<_, i64>(0)? as u64,
                    npub: key(r.get(1)?)?,
                    terms_seq: r.get(2)?,
                    work: u128_of(r.get(3)?)?,
                    receipts: r.get(4)?,
                    snapshot_seq: r.get(5)?,
                    donation_bps: r.get(6)?,
                    value_sats: r.get::<_, i64>(7)? as u64,
                    gross_sats: r.get::<_, i64>(8)? as u64,
                    donation_sats: r.get::<_, i64>(9)? as u64,
                    fee_sats: r.get::<_, i64>(10)? as u64,
                    net_sats: r.get::<_, i64>(11)? as u64,
                    settled_ms: r.get::<_, i64>(12)? as u64,
                })
            },
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The chain scan for the pool's payments: the next height to scan and
    /// the hash of the block below it. `None` before the first scan.
    pub fn upstream_scan(&self) -> Result<Option<(u32, Option<Key32>)>> {
        let Some(h) = self.meta_u64("upstream_scan_height")? else {
            return Ok(None);
        };
        let hash = match self.meta_get("upstream_scan_hash")? {
            Some(x) if !x.is_empty() => Some(Key32::from_hex(&x).context("upstream_scan_hash")?),
            _ => None,
        };
        Ok(Some((h as u32, hash)))
    }

    /// Record the payments found in scanned blocks, the blocks' rewards, and the scan's
    /// new position, in one transaction.
    pub fn put_upstream_payments(
        &mut self,
        rows: &[UpstreamPaymentRow],
        rewards: &[BlockReward],
        next_height: u32,
        last_hash: Option<&Key32>,
    ) -> Result<()> {
        self.durably(|tx| {
            for b in rewards {
                tx.execute(
                    "INSERT OR REPLACE INTO block_rewards (height, block_hash, block_time, subsidy,
                       totalfee) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        b.height,
                        blob(&b.hash),
                        b.time,
                        sats_i64(b.subsidy),
                        sats_i64(b.totalfee)
                    ],
                )?;
            }
            for p in rows {
                tx.execute(
                    "INSERT OR REPLACE INTO upstream_payments (txid, vout, sats, height, block_hash,
                       block_time, day, seen_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        blob(&p.txid),
                        p.vout,
                        sats_i64(p.sats),
                        p.height,
                        blob(&p.block_hash),
                        p.block_time,
                        day_i64(p.day),
                        ms_i64(p.seen_ms),
                    ],
                )?;
            }
            Self::put_meta_tx(tx, "upstream_scan_height", next_height.to_string())?;
            Self::put_meta_tx(
                tx,
                "upstream_scan_hash",
                last_hash.map(|h| h.hex()).unwrap_or_default(),
            )?;
            Ok(())
        })
    }

    /// A reorg: forget the payments at `from_height` and above, and scan
    /// again from there. `below` is the block under it, if the chain is known to have it.
    pub fn rewind_upstream_payments(
        &mut self,
        from_height: u32,
        below: Option<&Key32>,
    ) -> Result<usize> {
        self.durably(|tx| {
            let n = tx.execute(
                "DELETE FROM upstream_payments WHERE height >= ?1",
                [from_height],
            )?;
            tx.execute(
                "DELETE FROM block_rewards WHERE height >= ?1",
                [from_height],
            )?;
            Self::put_meta_tx(tx, "upstream_scan_height", from_height.to_string())?;
            let below = below.map(|h| h.hex()).unwrap_or_default();
            Self::put_meta_tx(tx, "upstream_scan_hash", below)?;
            Ok(n)
        })
    }

    /// The pool's payments in blocks of UTC days `[from_day, to_day]`.
    pub fn upstream_payments(&self, from_day: u64, to_day: u64) -> Result<Vec<UpstreamPaymentRow>> {
        let mut st = self.conn.prepare(
            "SELECT txid, vout, sats, height, block_hash, block_time, day, seen_ms
             FROM upstream_payments WHERE day >= ?1 AND day <= ?2 ORDER BY height, txid, vout",
        )?;
        let rows = st.query_map(params![day_i64(from_day), day_i64(to_day)], |r| {
            Ok(UpstreamPaymentRow {
                txid: key(r.get(0)?)?,
                vout: r.get(1)?,
                sats: r.get::<_, i64>(2)? as u64,
                height: r.get(3)?,
                block_hash: key(r.get(4)?)?,
                block_time: r.get(5)?,
                day: r.get::<_, i64>(6)? as u64,
                seen_ms: r.get::<_, i64>(7)? as u64,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// What the pool paid in blocks of days after `after_day` (every day for `None`): the
    /// days not settled yet, whose obligations the ledger does not hold.
    pub fn upstream_payments_sats_after(&self, after_day: Option<u64>) -> Result<u64> {
        let from = after_day.map_or(0, |d| day_i64(d) + 1);
        let s: i64 = self.conn.query_row(
            "SELECT IFNULL(SUM(sats), 0) FROM upstream_payments WHERE day >= ?1",
            [from],
            |r| r.get(0),
        )?;
        Ok(s.max(0) as u64)
    }

    /// The rewards recorded for blocks whose header time is in `[from_s, to_s)`.
    pub fn block_rewards(&self, from_s: u64, to_s: u64) -> Result<Vec<BlockReward>> {
        let mut q = self.conn.prepare_cached(
            "SELECT height, block_hash, block_time, subsidy, totalfee FROM block_rewards
             WHERE block_time >= ?1 AND block_time < ?2 ORDER BY height",
        )?;
        let clamp = |s: u64| s.min(i64::MAX as u64) as i64;
        let rows = q.query_map(params![clamp(from_s), clamp(to_s)], |r| {
            Ok(BlockReward {
                height: r.get(0)?,
                hash: key(r.get(1)?)?,
                time: r.get(2)?,
                subsidy: r.get::<_, i64>(3)? as u64,
                totalfee: r.get::<_, i64>(4)? as u64,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// `(height, hash)` of the newest blocks the payment scan recorded anything of, newest first:
    /// two weeks of them at most.
    pub fn scanned_blocks(&self) -> Result<Vec<(u32, Key32)>> {
        let mut q = self.conn.prepare_cached(
            "SELECT height, block_hash FROM block_rewards
             UNION SELECT height, block_hash FROM upstream_payments
             ORDER BY height DESC LIMIT 2016",
        )?;
        let rows = q.query_map([], |r| Ok((r.get(0)?, key(r.get(1)?)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Forget the rewards of blocks dated before `before_s`.
    pub fn prune_block_rewards(&mut self, before_s: u64) -> Result<usize> {
        Ok(self.conn.execute(
            "DELETE FROM block_rewards WHERE block_time < ?1",
            [before_s.min(i64::MAX as u64) as i64],
        )?)
    }

    /// The obligations of the settled days in `[from_day, to_day]`, summed over miners and
    /// terms versions: `(day, [value, gross, donation, fee, net, rows])`.
    pub fn upstream_day_totals(&self, from_day: u64, to_day: u64) -> Result<Vec<(u64, [u64; 6])>> {
        let mut q = self.conn.prepare_cached(
            "SELECT day, SUM(value_sats), SUM(gross_sats), SUM(donation_sats), SUM(fee_sats),
               SUM(net_sats), COUNT(*)
             FROM upstream_days WHERE day >= ?1 AND day <= ?2 GROUP BY day ORDER BY day",
        )?;
        let rows = q.query_map(params![day_i64(from_day), day_i64(to_day)], |r| {
            let mut t = [0u64; 6];
            for (i, v) in t.iter_mut().enumerate() {
                *v = r.get::<_, i64>(i + 1)?.max(0) as u64;
            }
            Ok((r.get::<_, i64>(0)? as u64, t))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The oldest `pool_shares` row's time, or the start of the oldest rolled-up day.
    pub fn first_pool_share_ms(&self) -> Result<Option<u64>> {
        let raw: Option<i64> =
            self.conn
                .query_row("SELECT MIN(created_ms) FROM pool_shares", [], |r| r.get(0))?;
        let rolled: Option<i64> =
            self.conn
                .query_row("SELECT MIN(day) FROM pool_share_day_counts", [], |r| {
                    r.get(0)
                })?;
        let rolled_ms = rolled.map(|d| (d as u64).saturating_mul(DAY_MS as u64));
        Ok(match (raw.map(|m| m as u64), rolled_ms) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        })
    }

    /// Delete up to `batch` upstream receipts signed before `before_ms`.
    /// The engine passes a settled day's start, `receipts_days_after_maturity`
    /// days after the day was settled.
    pub fn prune_upstream_receipts(&mut self, before_ms: u64, batch: usize) -> Result<usize> {
        Ok(self.conn.execute(
            "DELETE FROM receipts WHERE seq IN (
               SELECT seq FROM receipts WHERE path = 'upstream' AND unix_ms < ?1
               ORDER BY seq LIMIT ?2)",
            params![ms_i64(before_ms), batch as i64],
        )?)
    }

    pub fn put_hub_share(&mut self, r: &HubShareRow) -> Result<()> {
        Ok(Self::write_hub_share(&self.conn, r)?)
    }

    /// A hub-share about to be sent to the node, undecided, with what sending it again takes.
    /// One that is a block is on disk, power loss included, once this returns.
    pub fn put_node_submit(&mut self, r: &HubShareRow, s: &NodeSubmit) -> Result<()> {
        let write = |tx: &Transaction<'_>| -> Result<()> {
            Self::write_hub_share(tx, r)?;
            tx.prepare_cached(
                "INSERT OR REPLACE INTO node_submits (share_hash, node_job_id, extranonce2,
                   ntime, nonce, version, is_block, created_ms, state)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'queued')",
            )?
            .execute(params![
                blob(&s.share_hash),
                s.job_id,
                s.extranonce2,
                s.ntime,
                s.nonce,
                s.version,
                s.is_block,
                ms_i64(s.created_ms),
            ])?;
            Ok(())
        };
        if s.is_block {
            return self.durably(write);
        }
        let tx = self.conn.transaction()?;
        write(&tx)?;
        Ok(tx.commit()?)
    }

    /// These hub-shares were sent to the node, once more each. In one transaction.
    pub fn node_submits_sent(&mut self, sent: &[Key32]) -> Result<()> {
        let tx = self.conn.transaction()?;
        for hash in sent {
            tx.prepare_cached("UPDATE node_submits SET sends = sends + 1 WHERE share_hash = ?1")?
                .execute(params![blob(hash)])?;
        }
        Ok(tx.commit()?)
    }

    /// What the node, or the share chain, said of these hub-shares, in one transaction. None is
    /// sent again; one with no verdict (`accepted` is `None`) is kept, undecided, until the
    /// share chain decides it.
    pub fn settle_node_submits(&mut self, rows: &[HubShareRow]) -> Result<()> {
        let tx = self.conn.transaction()?;
        for r in rows {
            Self::write_hub_share(&tx, r)?;
            tx.prepare_cached(match r.accepted {
                None => "UPDATE node_submits SET state = 'undecided' WHERE share_hash = ?1",
                Some(_) => "DELETE FROM node_submits WHERE share_hash = ?1",
            })?
            .execute(params![blob(&r.share_hash)])?;
        }
        Ok(tx.commit()?)
    }

    /// The hub-shares the node has not answered for, oldest first, each with how often it was sent.
    pub fn queued_node_submits(&self) -> Result<Vec<(HubShareRow, NodeSubmit, u32)>> {
        let submits: Vec<(NodeSubmit, u32)> = {
            let mut q = self.conn.prepare(
                "SELECT share_hash, node_job_id, extranonce2, ntime, nonce, version, is_block,
                        created_ms, sends
                 FROM node_submits WHERE state = 'queued' ORDER BY created_ms, rowid",
            )?;
            let rows = q.query_map([], |r| {
                let submit = NodeSubmit {
                    share_hash: key(r.get(0)?)?,
                    job_id: r.get(1)?,
                    extranonce2: r.get(2)?,
                    ntime: r.get(3)?,
                    nonce: r.get(4)?,
                    version: r.get(5)?,
                    is_block: r.get(6)?,
                    created_ms: r.get::<_, i64>(7)? as u64,
                };
                Ok((submit, r.get(8)?))
            })?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        let mut out = Vec::with_capacity(submits.len());
        for (s, sends) in submits {
            if let Some(row) = self.hub_share(&s.share_hash)? {
                out.push((row, s, sends));
            }
        }
        Ok(out)
    }

    /// Up to `limit` hub-shares the node has, or may have, and the share chain is yet to
    /// decide, oldest first from after `after`; and where the next page starts, `None` once
    /// this is the last.
    pub fn undecided_hub_shares(
        &self,
        after: Option<UndecidedAt>,
        limit: usize,
    ) -> Result<(Vec<HubShareRow>, Option<UndecidedAt>)> {
        let (ms, rowid) = after.unwrap_or((i64::MIN, i64::MIN));
        let page: Vec<(Key32, UndecidedAt)> = {
            let mut q = self.conn.prepare_cached(
                "SELECT share_hash, created_ms, rowid FROM node_submits
                 WHERE state = 'undecided' AND (created_ms, rowid) > (?1, ?2)
                 ORDER BY created_ms, rowid LIMIT ?3",
            )?;
            let rows = q.query_map(params![ms, rowid, limit as i64], |r| {
                Ok((key(r.get(0)?)?, (r.get(1)?, r.get(2)?)))
            })?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        let next = page.last().filter(|_| page.len() == limit).map(|p| p.1);
        let mut out = Vec::with_capacity(page.len());
        for (hash, _) in page {
            out.extend(self.hub_share(&hash)?);
        }
        Ok((out, next))
    }

    fn write_hub_share(conn: &Connection, r: &HubShareRow) -> rusqlite::Result<()> {
        conn.execute(
            "INSERT INTO hub_shares (share_hash, snapshot_seq, height, sent_ms, acked, accepted,
               reason, block_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT (share_hash) DO UPDATE SET acked = excluded.acked,
               accepted = excluded.accepted, reason = excluded.reason,
               block_hash = excluded.block_hash",
            params![
                blob(&r.share_hash),
                r.snapshot_seq,
                r.height,
                r.sent_ms as i64,
                r.accepted.is_some(),
                r.accepted,
                r.reason,
                r.block.then(|| r.share_hash.0.to_vec()),
            ],
        )?;
        Ok(())
    }

    /// Record what the wallet signed, before it leaves, durably.
    pub fn put_wallet_tx(
        &mut self,
        txid: &Key32,
        raw: &[u8],
        kind: &str,
        at_ms: u64,
        meta: Option<CandidateMeta>,
    ) -> Result<()> {
        let witness = self.witness_file.clone();
        self.durably(|tx| {
            Self::journal(tx, witness.as_deref(), kind, txid, txid, raw, &[], at_ms)?;
            Self::write_wallet_tx(tx, txid, raw, kind, at_ms)?;
            if let Some(m) = meta {
                Self::write_candidate(tx, txid, txid, kind, 0, raw, m, at_ms)?;
            }
            Ok(())
        })
    }

    /// Record transactions that merge the wallet's coins before a distribution
    /// (`ChainBackend::sign_consolidation`), before they leave: all of them or none.
    pub fn put_consolidations(
        &mut self,
        txs: &[(Key32, &[u8], Option<CandidateMeta>)],
        at_ms: u64,
    ) -> Result<()> {
        let witness = self.witness_file.clone();
        self.durably(|tx| {
            for (txid, raw, meta) in txs {
                Self::journal(
                    tx,
                    witness.as_deref(),
                    "consolidation",
                    txid,
                    txid,
                    raw,
                    &[],
                    at_ms,
                )?;
                Self::write_wallet_tx(tx, txid, raw, "consolidation", at_ms)?;
                if let Some(m) = meta {
                    Self::write_candidate(tx, txid, txid, "consolidation", 0, raw, *m, at_ms)?;
                }
            }
            Ok(())
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn write_candidate(
        c: &Connection,
        txid: &Key32,
        origin: &Key32,
        kind: &str,
        seq: u32,
        raw: &[u8],
        m: CandidateMeta,
        at_ms: u64,
    ) -> rusqlite::Result<()> {
        c.execute(
            "INSERT OR IGNORE INTO tx_candidates
               (txid, origin, kind, seq, raw, feerate_sat_vb, fee_sats, created_height, created_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                blob(txid),
                blob(origin),
                kind,
                seq,
                raw,
                m.feerate_sat_vb,
                m.fee_sats.map(|f| f as i64),
                m.created_height,
                at_ms as i64
            ],
        )?;
        Ok(())
    }

    /// A fee bump of the payment `origin` (a distribution's, or a `wallet_txs` row's first
    /// txid), durably and before it is sent: the next candidate, and the transaction the
    /// payment is sent again from.
    pub fn put_bump(
        &mut self,
        origin: &Key32,
        kind: &str,
        txid: &Key32,
        raw: &[u8],
        meta: CandidateMeta,
        at_ms: u64,
    ) -> Result<()> {
        let witness = self.witness_file.clone();
        self.durably(|tx| {
            Self::write_bump(tx, witness.as_deref(), origin, kind, txid, raw, meta, at_ms)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn write_bump(
        tx: &Transaction<'_>,
        witness: Option<&std::path::Path>,
        origin: &Key32,
        kind: &str,
        txid: &Key32,
        raw: &[u8],
        meta: CandidateMeta,
        at_ms: u64,
    ) -> Result<()> {
        let seq: Option<u32> = tx.query_row(
            "SELECT MAX(seq) FROM tx_candidates WHERE origin = ?1",
            params![blob(origin)],
            |r| r.get(0),
        )?;
        let seq = seq.map_or(1, |s| s + 1);
        let settles = Self::allocations_in(tx, origin)?;
        Self::journal(tx, witness, "bump", origin, txid, raw, &settles, at_ms)?;
        Self::write_candidate(tx, txid, origin, kind, seq, raw, meta, at_ms)?;
        tx.execute(
            "UPDATE distributions SET raw = ?2 WHERE txid = ?1 AND raw IS NOT NULL",
            params![blob(origin), raw],
        )?;
        tx.execute(
            "UPDATE wallet_txs SET raw = ?2 WHERE txid = ?1",
            params![blob(origin), raw],
        )?;
        Ok(())
    }

    /// The transactions signed for the payment `origin`, first to newest.
    pub fn candidates(&self, origin: &Key32) -> Result<Vec<Candidate>> {
        let mut q = self.conn.prepare_cached(
            "SELECT txid, seq, raw, feerate_sat_vb, fee_sats, created_height, kind
             FROM tx_candidates WHERE origin = ?1 ORDER BY seq",
        )?;
        let rows = q.query_map(params![blob(origin)], |r| {
            Ok(Candidate {
                txid: key(r.get(0)?)?,
                kind: r.get(6)?,
                seq: r.get(1)?,
                raw: r.get(2)?,
                meta: CandidateMeta {
                    feerate_sat_vb: r.get(3)?,
                    fee_sats: r.get::<_, Option<i64>>(4)?.map(|f| f as u64),
                    created_height: r.get(5)?,
                },
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// The payment `origin`, whose rows are keyed by `from` now, is keyed by `to` (one of its
    /// transactions, `to_raw`) from now on: confirmed at `height`, or, with `None`, no longer
    /// confirmed (a reorganisation took its block), and so to send again and bump. Its
    /// `distributions` row (with `to`'s fee, and `raw` kept to `send_raw`, the transaction to
    /// send again), its `distribution_outputs` (each matched to its output in `to_raw` by script
    /// and amount, [`crate::chain::match_vouts`]), its payout `ledger_entries` and its `wallet_txs`
    /// row follow, so that `/miner` shows what explorers show. A confirmed payment with
    /// candidates is watched ([`Self::watched_payments`]) until it is final. Whatever of it still
    /// waits for the external signer is dropped: its rows, returned as `(kind, txid)` so that their
    /// files can go too.
    pub fn set_payment(
        &mut self,
        origin: &Key32,
        from: &Key32,
        to: &Key32,
        to_raw: &[u8],
        send_raw: &[u8],
        height: Option<u32>,
    ) -> Result<Vec<(String, Key32)>> {
        self.durably(|tx| {
            if to != from {
                tx.execute(
                    "UPDATE distributions SET txid = ?2 WHERE txid = ?1",
                    params![blob(from), blob(to)],
                )?;
                tx.execute(
                    "UPDATE ledger_entries SET txid = ?2 WHERE txid = ?1",
                    params![blob(from), blob(to)],
                )?;
                tx.execute(
                    "UPDATE wallet_txs SET txid = ?2 WHERE txid = ?1",
                    params![blob(from), blob(to)],
                )?;
            }
            // Its outputs, where `to` pays them. Each row is matched on its own, by script and
            // amount: `bitcoind`'s wallet orders a transaction's outputs its own way, and a fee
            // bump's differently from the first's.
            let outs: Vec<(u32, Vec<u8>, Vec<u8>, i64)> = {
                let mut q = tx.prepare(
                    "SELECT vout, npub, script, sats FROM distribution_outputs
                     WHERE txid = ?1 ORDER BY vout",
                )?;
                let rows = q.query_map(params![blob(from)], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })?;
                rows.collect::<rusqlite::Result<_>>()?
            };
            if !outs.is_empty() {
                let wanted: Vec<(&[u8], u64)> =
                    outs.iter().map(|o| (&o.2[..], o.3 as u64)).collect();
                let vouts = crate::chain::match_vouts(to_raw, &wanted);
                tx.execute(
                    "DELETE FROM distribution_outputs WHERE txid = ?1",
                    params![blob(from)],
                )?;
                for (i, (vout, npub, script, sats)) in outs.iter().enumerate() {
                    let vout = vouts.as_ref().map_or(*vout, |v| v[i]);
                    tx.execute(
                        "INSERT INTO distribution_outputs (txid, vout, npub, script, sats)
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![blob(to), vout, npub, script, sats],
                    )?;
                }
            }
            // What it is sent again from, and what it paid in fees: `to`'s, whichever it is.
            let fee: Option<i64> = tx
                .query_row(
                    "SELECT fee_sats FROM tx_candidates WHERE txid = ?1",
                    params![blob(to)],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            tx.execute(
                "UPDATE distributions SET raw = CASE WHEN raw IS NULL THEN NULL ELSE ?2 END,
                   fee_sats = COALESCE(?3, fee_sats)
                 WHERE txid = ?1",
                params![blob(to), send_raw, fee],
            )?;
            tx.execute(
                "UPDATE wallet_txs SET raw = ?2 WHERE txid = ?1",
                params![blob(to), send_raw],
            )?;
            let watched: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM tx_candidates WHERE origin = ?1)",
                params![blob(origin)],
                |r| r.get(0),
            )?;
            match height {
                Some(h) => {
                    tx.execute(
                        "UPDATE wallet_txs SET confirmed = 1 WHERE txid = ?1",
                        params![blob(to)],
                    )?;
                    tx.execute(
                        "UPDATE distributions SET status = 'confirmed', confirmed_height = ?2
                         WHERE txid = ?1",
                        params![blob(to), h],
                    )?;
                    Self::advance_anchor(tx, to, to_raw)?;
                    if watched {
                        let kind: String = tx
                            .query_row(
                                "SELECT kind FROM tx_candidates WHERE origin = ?1 ORDER BY seq",
                                params![blob(origin)],
                                |r| r.get(0),
                            )
                            .optional()?
                            .unwrap_or_else(|| "distribution".into());
                        tx.execute(
                            "INSERT OR REPLACE INTO payment_watch (origin, txid, kind, confirmed_height)
                             VALUES (?1, ?2, ?3, ?4)",
                            params![blob(origin), blob(to), kind, h],
                        )?;
                    }
                }
                None => {
                    tx.execute(
                        "UPDATE wallet_txs SET confirmed = 0 WHERE txid = ?1",
                        params![blob(to)],
                    )?;
                    tx.execute(
                        "UPDATE distributions SET status = 'broadcast', confirmed_height = NULL
                         WHERE txid = ?1 AND status = 'confirmed'",
                        params![blob(to)],
                    )?;
                    tx.execute(
                        "DELETE FROM payment_watch WHERE origin = ?1",
                        params![blob(origin)],
                    )?;
                }
            }
            // Nothing of a confirmed payment waits for the signer any longer.
            let mut dropped = Vec::new();
            if height.is_some() {
                let keys = [origin, from, to];
                let mut q = tx.prepare(
                    "SELECT kind, txid FROM wallet_psbts
                     WHERE origin IN (?1, ?2, ?3) OR txid IN (?1, ?2, ?3)",
                )?;
                let rows = q.query_map(
                    params![blob(keys[0]), blob(keys[1]), blob(keys[2])],
                    |r| Ok((r.get::<_, String>(0)?, key(r.get(1)?)?)),
                )?;
                dropped = rows.collect::<rusqlite::Result<Vec<_>>>()?;
                for (_, t) in &dropped {
                    tx.execute("DELETE FROM wallet_psbts WHERE txid = ?1", params![blob(t)])?;
                }
            }
            Ok(dropped)
        })
    }

    /// Payments confirmed and not yet final ([`WatchedPayment`]).
    pub fn watched_payments(&self) -> Result<Vec<WatchedPayment>> {
        let mut q = self.conn.prepare_cached(
            "SELECT origin, txid, kind, confirmed_height FROM payment_watch ORDER BY rowid",
        )?;
        let rows = q.query_map([], |r| {
            Ok((key(r.get(0)?)?, key(r.get(1)?)?, r.get(2)?, r.get(3)?))
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// The payment `origin` is final: no longer watched.
    pub fn payment_final(&mut self, origin: &Key32) -> Result<()> {
        self.durably(|tx| {
            tx.execute(
                "DELETE FROM payment_watch WHERE origin = ?1",
                params![blob(origin)],
            )?;
            Ok(())
        })
    }

    /// The payment `origin`, still confirmed, now at `height`.
    pub fn payment_height(&mut self, origin: &Key32, txid: &Key32, height: u32) -> Result<()> {
        self.durably(|tx| {
            tx.execute(
                "UPDATE payment_watch SET confirmed_height = ?2 WHERE origin = ?1",
                params![blob(origin), height],
            )?;
            tx.execute(
                "UPDATE distributions SET confirmed_height = ?2 WHERE txid = ?1",
                params![blob(txid), height],
            )?;
            Ok(())
        })
    }

    /// Record a transaction (not a distribution) built for the external signer, before its PSBT
    /// is written out: a coin merge, a sweep, or a fee bump of `origin`.
    pub fn put_psbt(
        &mut self,
        txid: &Key32,
        kind: &str,
        origin: &Key32,
        psbt: &[u8],
        meta: CandidateMeta,
        at_ms: u64,
    ) -> Result<()> {
        let witness = self.witness_file.clone();
        self.durably(|tx| {
            let settles = Self::allocations_in(tx, origin)?;
            Self::journal(
                tx,
                witness.as_deref(),
                kind,
                origin,
                txid,
                psbt,
                &settles,
                at_ms,
            )?;
            Self::write_psbt(tx, txid, kind, origin, psbt, meta, at_ms)
        })
    }

    fn write_psbt(
        c: &Connection,
        txid: &Key32,
        kind: &str,
        origin: &Key32,
        psbt: &[u8],
        m: CandidateMeta,
        at_ms: u64,
    ) -> Result<()> {
        c.execute(
            "INSERT INTO wallet_psbts
               (txid, kind, origin, psbt, feerate_sat_vb, fee_sats, created_height, created_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                blob(txid),
                kind,
                blob(origin),
                psbt,
                m.feerate_sat_vb,
                m.fee_sats.map(|f| f as i64),
                m.created_height,
                at_ms as i64
            ],
        )?;
        Ok(())
    }

    /// What the external signer has yet to sign, oldest first.
    pub fn pending_psbts(&self) -> Result<Vec<PendingPsbt>> {
        let mut q = self.conn.prepare_cached(
            "SELECT txid, kind, origin, psbt, feerate_sat_vb, fee_sats, created_height, created_ms
             FROM wallet_psbts ORDER BY created_ms, rowid",
        )?;
        let rows = q.query_map([], |r| {
            Ok(PendingPsbt {
                txid: key(r.get(0)?)?,
                kind: r.get(1)?,
                origin: key(r.get(2)?)?,
                psbt: r.get(3)?,
                meta: CandidateMeta {
                    feerate_sat_vb: r.get(4)?,
                    fee_sats: r.get::<_, Option<i64>>(5)?.map(|f| f as u64),
                    created_height: r.get(6)?,
                },
                created_ms: r.get::<_, i64>(7)? as u64,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// The external signer signed `p`, which is `raw` once finalized and checked: recorded as
    /// signed transactions are, durably, before it is sent. A distribution goes from `psbt` to
    /// `broadcast`, a bump becomes its payment's newest candidate.
    /// Whether it was recorded: a bump of a payment that is no longer waiting (a block has one
    /// of its transactions, or it was replaced) is not, and its row is dropped.
    pub fn finish_psbt(&mut self, p: &PendingPsbt, raw: &[u8], at_ms: u64) -> Result<bool> {
        let witness = self.witness_file.clone();
        self.durably(|tx| {
            if p.kind == "bump" {
                let waiting: bool = tx.query_row(
                    "SELECT EXISTS (SELECT 1 FROM wallet_txs WHERE txid = ?1 AND confirmed = 0)
                       AND NOT EXISTS (SELECT 1 FROM distributions WHERE txid = ?1
                                       AND status IN ('confirmed', 'replaced'))",
                    params![blob(&p.origin)],
                    |r| r.get(0),
                )?;
                if !waiting {
                    tx.execute(
                        "DELETE FROM wallet_psbts WHERE txid = ?1",
                        params![blob(&p.txid)],
                    )?;
                    return Ok(false);
                }
                let kind: String = tx
                    .query_row(
                        "SELECT kind FROM wallet_txs WHERE txid = ?1",
                        params![blob(&p.origin)],
                        |r| r.get(0),
                    )
                    .optional()?
                    .unwrap_or_else(|| "distribution".into());
                Self::write_bump(
                    tx,
                    witness.as_deref(),
                    &p.origin,
                    &kind,
                    &p.txid,
                    raw,
                    p.meta,
                    at_ms,
                )?;
            } else {
                let settles = Self::allocations_in(tx, &p.origin)?;
                Self::journal(
                    tx,
                    witness.as_deref(),
                    "signed",
                    &p.origin,
                    &p.txid,
                    raw,
                    &settles,
                    at_ms,
                )?;
                Self::write_wallet_tx(tx, &p.txid, raw, &p.kind, at_ms)?;
                Self::write_candidate(tx, &p.txid, &p.txid, &p.kind, 0, raw, p.meta, at_ms)?;
                tx.execute(
                    "UPDATE distributions SET status = 'broadcast', broadcast_ms = ?2
                     WHERE txid = ?1 AND status = 'psbt'",
                    params![blob(&p.txid), at_ms as i64],
                )?;
            }
            tx.execute(
                "DELETE FROM wallet_psbts WHERE txid = ?1",
                params![blob(&p.txid)],
            )?;
            Ok(true)
        })
    }

    /// The merges [`Self::put_consolidations`] recorded that the chain has not confirmed, oldest
    /// first, with when each was signed.
    pub fn unconfirmed_consolidations(&self) -> Result<Vec<(Key32, Vec<u8>, u64)>> {
        let mut q = self.conn.prepare_cached(
            "SELECT txid, raw, created_ms FROM wallet_txs
             WHERE confirmed = 0 AND kind = 'consolidation' ORDER BY created_ms, rowid",
        )?;
        let rows = q.query_map([], |r| {
            Ok((key(r.get(0)?)?, r.get(1)?, r.get::<_, i64>(2)? as u64))
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    fn write_wallet_tx(
        c: &Connection,
        txid: &Key32,
        raw: &[u8],
        kind: &str,
        at_ms: u64,
    ) -> rusqlite::Result<()> {
        c.execute(
            "INSERT OR IGNORE INTO wallet_txs (txid, raw, kind, created_ms) VALUES (?1, ?2, ?3, ?4)",
            params![blob(txid), raw, kind, at_ms as i64],
        )?;
        Ok(())
    }

    /// What the wallet signed that the chain has not confirmed, oldest first.
    pub fn unconfirmed_wallet_txs(&self) -> Result<Vec<(Key32, Vec<u8>)>> {
        let mut q = self.conn.prepare_cached(
            "SELECT txid, raw FROM wallet_txs WHERE confirmed = 0 ORDER BY created_ms, rowid",
        )?;
        let rows = q.query_map([], |r| Ok((key(r.get(0)?)?, r.get(1)?)))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// What the unconfirmed payment or transfer `origin` is (`distribution`, `sweep`,
    /// `consolidation`, `anchor_init`).
    pub fn wallet_tx_kind(&self, origin: &Key32) -> Result<Option<String>> {
        Ok(self
            .conn
            .prepare_cached("SELECT kind FROM wallet_txs WHERE txid = ?1")?
            .query_row(params![blob(origin)], |r| r.get(0))
            .optional()?)
    }

    /// A transaction the wallet signed is in a block at `height`; a distribution's row says so
    /// too. `None`: it never will be in one, and is followed no longer
    /// ([`Self::close_wallet_tx`]).
    pub fn set_wallet_tx_confirmed(&mut self, txid: &Key32, height: Option<u32>) -> Result<()> {
        self.durably(|tx| {
            let Some(height) = height else {
                return Ok(Self::close_wallet_tx(tx, txid)?);
            };
            tx.execute(
                "UPDATE wallet_txs SET confirmed = 1 WHERE txid = ?1",
                params![blob(txid)],
            )?;
            tx.execute(
                "UPDATE distributions SET status = 'confirmed', confirmed_height = ?2
                 WHERE txid = ?1",
                params![blob(txid), height],
            )?;
            if let Some(raw) = Self::kept_raw(tx, txid)? {
                Self::advance_anchor(tx, txid, &raw)?;
            }
            Ok(())
        })
    }

    /// The wallet's transfer `txid` is waited for no longer, nor signed: another transaction
    /// spent its coins. It says nothing of a payment to miners, which no block has by this. A
    /// first anchor given up is no first anchor: the hub is to make another, not to wait for the
    /// output of one that never can confirm.
    fn close_wallet_tx(tx: &Transaction<'_>, txid: &Key32) -> rusqlite::Result<()> {
        tx.execute(
            "DELETE FROM wallet_psbts WHERE origin = ?1 OR txid = ?1",
            params![blob(txid)],
        )?;
        tx.execute(
            "UPDATE wallet_txs SET confirmed = 1,
               kind = CASE kind WHEN 'anchor_init' THEN 'consolidation' ELSE kind END
             WHERE txid = ?1",
            params![blob(txid)],
        )?;
        Ok(())
    }

    /// What a block's payout paid each hub-share.
    pub fn payout_shares(&self, block: &Key32) -> Result<Vec<PaidShareRow>> {
        let mut q = self.conn.prepare_cached(
            "SELECT share_hash, snapshot_seq, sats FROM payout_shares WHERE block_hash = ?1",
        )?;
        let rows = q.query_map(params![blob(block)], |r| {
            Ok(PaidShareRow {
                share_hash: key(r.get(0)?)?,
                snapshot_seq: r.get(1)?,
                sats: r.get::<_, i64>(2)? as u64,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// A hub-share by its hash.
    pub fn hub_share(&self, share_hash: &Key32) -> Result<Option<HubShareRow>> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {HUB_SHARE_COLUMNS} FROM hub_shares WHERE share_hash = ?1"),
                params![blob(share_hash)],
                hub_share_row,
            )
            .optional()?)
    }

    /// The hub-shares committing snapshots `from..=to`, by snapshot and then as they
    /// came: new rows only join the end of their snapshot, so an offset never skips one.
    pub fn hub_shares_page(
        &self,
        from: u32,
        to: u32,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<HubShareRow>> {
        let mut q = self.conn.prepare_cached(&format!(
            "SELECT {HUB_SHARE_COLUMNS} FROM hub_shares
             WHERE snapshot_seq BETWEEN ?1 AND ?2 ORDER BY snapshot_seq, rowid
             LIMIT ?3 OFFSET ?4"
        ))?;
        let rows = q.query_map(
            params![from, to, limit as i64, offset as i64],
            hub_share_row,
        )?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// [`Self::hub_shares_page`] from just after the hub-share `after` instead of an
    /// offset, which costs a walk past every row it skips. `None` when the hub has no
    /// hub-share `after` (pruned, or never).
    pub fn hub_shares_after(
        &self,
        from: u32,
        to: u32,
        after: &Key32,
        limit: usize,
    ) -> Result<Option<Vec<HubShareRow>>> {
        let at: Option<(u32, i64)> = self
            .conn
            .query_row(
                "SELECT snapshot_seq, rowid FROM hub_shares WHERE share_hash = ?1",
                [blob(after)],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((seq, rowid)) = at else {
            return Ok(None);
        };
        let mut q = self.conn.prepare_cached(&format!(
            "SELECT {HUB_SHARE_COLUMNS} FROM hub_shares
             WHERE snapshot_seq BETWEEN ?1 AND ?2 AND (snapshot_seq, rowid) > (?3, ?4)
             ORDER BY snapshot_seq, rowid LIMIT ?5"
        ))?;
        let rows = q.query_map(params![from, to, seq, rowid, limit as i64], hub_share_row)?;
        Ok(Some(rows.collect::<std::result::Result<_, _>>()?))
    }

    /// Every hub-share, oldest first. For tests: there is no limit on how many.
    pub fn hub_share_rows(&self) -> Result<Vec<HubShareRow>> {
        let mut q = self.conn.prepare(&format!(
            "SELECT {HUB_SHARE_COLUMNS} FROM hub_shares ORDER BY sent_ms, rowid"
        ))?;
        let rows = q.query_map([], hub_share_row)?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// The lowest height of a hub-share the node accepted, or may have: an undecided one can
    /// be on the share chain, and a block pay it, before the hub knows.
    pub fn first_hub_share_height(&self) -> Result<Option<u32>> {
        Ok(self.conn.query_row(
            "SELECT MIN(height) FROM hub_shares WHERE accepted = 1 OR accepted IS NULL",
            [],
            |r| r.get(0),
        )?)
    }

    /// Whether a hub-share sent before `before_ms` is still undecided. One index probe: it runs
    /// under the engine's lock, however many there are.
    pub fn any_undecided_before(&self, before_ms: u64) -> Result<bool> {
        Ok(self
            .conn
            .query_row(ANY_UNDECIDED_BEFORE, [ms_i64(before_ms)], |r| r.get(0))?)
    }

    /// Look at the next `batch` hub-shares with a verdict sent before `before_ms`, oldest first
    /// from after `after`, and delete them and their proofs. How many went, and where the next
    /// page starts, `None` once this was the last. One that was a block stays: it commits a root
    /// the chain still shows. So does one the node or the share chain is yet to decide, however
    /// old: a block may have paid it that the watcher has not read, and it says where to read from
    /// ([`Self::first_hub_share_height`]). Those cost a page nothing (`hub_shares_prune_idx`
    /// leaves them out), and one that is still in `node_submits` is passed over until the next
    /// pass, so no page reads more than `batch` rows.
    pub fn prune_hub_shares(
        &mut self,
        before_ms: u64,
        after: Option<HubShareAt>,
        batch: usize,
    ) -> Result<(usize, Option<HubShareAt>)> {
        let (ms, rowid) = after.unwrap_or((i64::MIN, i64::MIN));
        let tx = self.conn.transaction()?;
        let mut page: Vec<(Vec<u8>, HubShareAt, bool)> = Vec::with_capacity(batch);
        for sql in PRUNE_HUB_SHARES_PAGE {
            let left = batch - page.len();
            if left == 0 {
                break;
            }
            let mut q = tx.prepare_cached(sql)?;
            let rows = q.query_map(params![ms, rowid, ms_i64(before_ms), left as i64], |r| {
                Ok((r.get(0)?, (r.get(1)?, r.get(2)?), r.get(3)?))
            })?;
            for row in rows {
                page.push(row?);
            }
        }
        let next = page.last().filter(|_| page.len() == batch).map(|p| p.1);
        let mut gone = 0;
        for (hash, _, _) in page.iter().filter(|(_, _, unsettled)| !unsettled) {
            // Kept for this hub-share, and past the prune of `shares` by now.
            tx.execute("DELETE FROM shares WHERE share_hash = ?1", params![hash])?;
            tx.execute(
                "DELETE FROM hub_shares WHERE share_hash = ?1",
                params![hash],
            )?;
            tx.execute(
                "DELETE FROM hub_share_proofs WHERE share_hash = ?1",
                params![hash],
            )?;
            gone += 1;
        }
        tx.commit()?;
        Ok((gone, next))
    }

    /// Header, coinbase and merkle branch of a hub-share sent to a P2Poolv2 node.
    pub fn put_hub_share_proof(
        &mut self,
        share_hash: &Key32,
        header: &[u8; 80],
        coinbase: &[u8],
        branch: &[Hash32],
    ) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO hub_share_proofs (share_hash, header, coinbase, branch)
             VALUES (?1, ?2, ?3, ?4)",
            params![blob(share_hash), &header[..], coinbase, branch.concat()],
        )?;
        Ok(())
    }

    /// `(header, coinbase, branch)` stored for a hub-share.
    pub fn hub_share_proof(&self, share_hash: &Key32) -> Result<Option<HubShareProof>> {
        let row: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT header, coinbase, branch FROM hub_share_proofs WHERE share_hash = ?1",
                [blob(share_hash)],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((header, coinbase, branch)) = row else {
            return Ok(None);
        };
        let header: [u8; 80] = header
            .try_into()
            .map_err(|_| anyhow::anyhow!("hub-share proof header is not 80 bytes"))?;
        let branch = branch
            .chunks_exact(32)
            .map(|c| c.try_into().unwrap())
            .collect();
        Ok(Some((header, coinbase, branch)))
    }

    pub fn put_standalone_block(&mut self, b: &StandaloneBlock) -> Result<()> {
        self.durably(|tx| {
            tx.execute(
                "INSERT INTO standalone_blocks (block_hash, height, value, snapshot_seq, paid, path)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (block_hash) DO UPDATE SET paid = MAX(paid, excluded.paid)",
                params![
                    blob(&b.block_hash),
                    b.height,
                    b.value as i64,
                    b.snapshot_seq,
                    b.paid,
                    b.path.as_str()
                ],
            )?;
            Ok(())
        })
    }

    /// A window payout, its per-share split, the ledger entries it credits and the
    /// payout scripts it commits, in one transaction. Window payouts pay
    /// federation snapshots (blocks the federation path found).
    pub fn put_window_payout(
        &mut self,
        w: &WindowPayoutRow,
        entries: &[LedgerEntry],
        scripts: &[(Key32, Vec<u8>)],
    ) -> Result<()> {
        self.durably(|tx| {
            tx.execute(
                "INSERT INTO window_payouts (block_hash, path, height, total_sats, donation_sats,
                   received_ms, matured_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                params![
                    blob(&w.block_hash),
                    Path::Federation.as_str(),
                    w.height,
                    w.total_sats as i64,
                    w.donation_sats as i64,
                    w.received_ms as i64
                ],
            )?;
            for s in &w.shares {
                tx.execute(
                    "INSERT OR IGNORE INTO payout_shares (block_hash, share_hash, snapshot_seq, sats)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![
                        blob(&w.block_hash),
                        blob(&s.share_hash),
                        s.snapshot_seq,
                        s.sats as i64
                    ],
                )?;
            }
            Self::write_entries(tx, entries)?;
            for (npub, script) in scripts {
                tx.execute(
                    "INSERT INTO pay_scripts (npub, script) VALUES (?1, ?2)
                     ON CONFLICT (npub) DO UPDATE SET script = excluded.script",
                    params![blob(npub), script],
                )?;
            }
            Ok(())
        })
    }

    /// A paid block decided again after the share chain changed under it: its shares
    /// replaced, and the entries that correct each account, in one transaction.
    pub fn redo_window_payout(
        &mut self,
        block: &Key32,
        shares: &[PaidShareRow],
        entries: &[LedgerEntry],
        scripts: &[(Key32, Vec<u8>)],
    ) -> Result<()> {
        self.durably(|tx| {
            tx.execute(
                "DELETE FROM payout_shares WHERE block_hash = ?1",
                params![blob(block)],
            )?;
            for s in shares {
                tx.execute(
                    "INSERT OR IGNORE INTO payout_shares (block_hash, share_hash, snapshot_seq, sats)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![
                        blob(block),
                        blob(&s.share_hash),
                        s.snapshot_seq,
                        s.sats as i64
                    ],
                )?;
            }
            Self::write_entries(tx, entries)?;
            for (npub, script) in scripts {
                tx.execute(
                    "INSERT INTO pay_scripts (npub, script) VALUES (?1, ?2)
                     ON CONFLICT (npub) DO UPDATE SET script = excluded.script",
                    params![blob(npub), script],
                )?;
            }
            Ok(())
        })
    }

    fn write_entries(tx: &Transaction<'_>, entries: &[LedgerEntry]) -> rusqlite::Result<()> {
        Self::write_entries_ids(tx, entries).map(|_| ())
    }

    /// [`Self::write_entries`], returning the entries' ids.
    fn write_entries_ids(
        tx: &Transaction<'_>,
        entries: &[LedgerEntry],
    ) -> rusqlite::Result<Vec<i64>> {
        let mut ids = Vec::with_capacity(entries.len());
        let mut st = tx.prepare_cached(
            "INSERT INTO ledger_entries (npub, path, kind, sats, block_hash, snapshot_seq, txid,
               created_ms, period_day) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )?;
        let mut bal = tx.prepare_cached(
            "INSERT INTO account_balances (npub, path, balance_sats) VALUES (?1, ?2, ?3)
             ON CONFLICT (npub, path) DO UPDATE SET balance_sats = balance_sats + excluded.balance_sats",
        )?;
        // Each account's total and `positive_since` as the entries move them, one entry at a
        // time as `HubState::push_entries` moves them.
        let mut totals: HashMap<Key32, (i64, Option<u64>)> = HashMap::new();
        for e in entries {
            st.execute(params![
                blob(&e.npub),
                e.path.as_str(),
                kind_str(e.kind),
                e.sats,
                e.block_hash.map(|k| k.0.to_vec()),
                e.snapshot_seq,
                e.txid.map(|k| k.0.to_vec()),
                e.created_ms as i64,
                e.period_day.map(|d| d as i64),
            ])?;
            ids.push(tx.last_insert_rowid());
            if let std::collections::hash_map::Entry::Vacant(v) = totals.entry(e.npub) {
                let total: i64 = tx
                    .prepare_cached(
                        "SELECT IFNULL(SUM(balance_sats), 0) FROM account_balances WHERE npub = ?1",
                    )?
                    .query_row([blob(&e.npub)], |r| r.get(0))?;
                let since: Option<i64> = tx
                    .prepare_cached("SELECT since_ms FROM account_positive_since WHERE npub = ?1")?
                    .query_row([blob(&e.npub)], |r| r.get(0))
                    .optional()?;
                v.insert((total, since.map(|s| s.max(0) as u64)));
            }
            bal.execute(params![blob(&e.npub), e.path.as_str(), e.sats])?;
            let t = totals.get_mut(&e.npub).expect("just inserted");
            let before = t.0;
            t.0 = t.0.saturating_add(e.sats);
            let mut one = HashMap::new();
            if let Some(s) = t.1 {
                one.insert(e.npub, s);
            }
            next_positive_since(&mut one, &e.npub, before, t.0, e.created_ms);
            t.1 = one.get(&e.npub).copied();
        }
        for (npub, (_, since)) in totals {
            match since {
                Some(s) => tx
                    .prepare_cached(
                        "INSERT INTO account_positive_since (npub, since_ms) VALUES (?1, ?2)
                         ON CONFLICT (npub) DO UPDATE SET since_ms = excluded.since_ms",
                    )?
                    .execute(params![blob(&npub), ms_i64(s)])?,
                None => tx
                    .prepare_cached("DELETE FROM account_positive_since WHERE npub = ?1")?
                    .execute([blob(&npub)])?,
            };
        }
        Ok(ids)
    }

    /// A distribution, the ledger entries that pay it and the transaction it is, in one
    /// transaction, so that neither is kept without the other, and on disk before it is
    /// sent ([`Self::durably`]). `None` for one sent with no transaction kept, as
    /// `sendmany`'s were.
    pub fn put_distribution(
        &mut self,
        d: &Distribution,
        entries: &[LedgerEntry],
        signed: Option<DistributionTx<'_>>,
        meta: Meta,
    ) -> Result<()> {
        self.put_distribution_with(d, entries, &v16::settled_by(entries), signed, meta, None)
    }

    /// [`Self::put_distribution`], with what the hub knows of its fee (`tx_candidates`, from
    /// which fee bumps step up).
    pub fn put_distribution_with(
        &mut self,
        d: &Distribution,
        entries: &[LedgerEntry],
        settles: &[(Key32, Path, i64)],
        signed: Option<DistributionTx<'_>>,
        meta: Meta,
        candidate: Option<CandidateMeta>,
    ) -> Result<()> {
        let witness = self.witness_file.clone();
        self.durably(|tx| {
            Self::write_distribution(
                tx,
                witness.as_deref(),
                d,
                entries,
                settles,
                signed,
                meta,
                candidate,
                "distribution",
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn write_distribution(
        tx: &Transaction<'_>,
        witness: Option<&std::path::Path>,
        d: &Distribution,
        entries: &[LedgerEntry],
        settles: &[(Key32, Path, i64)],
        signed: Option<DistributionTx<'_>>,
        meta: Meta,
        candidate: Option<CandidateMeta>,
        kind: &str,
    ) -> Result<()> {
        let created_ms = d.created_ms as i64;
        // Before the journal, whose witness line says where each miner was paid.
        for o in &d.outputs {
            tx.execute(
                "INSERT INTO distribution_outputs (txid, vout, npub, script, sats)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    blob(&d.txid),
                    o.vout,
                    blob(&o.npub),
                    o.script,
                    o.sats as i64
                ],
            )?;
        }
        if let Some(t) = signed {
            let (DistributionTx::Bitcoind(bytes)
            | DistributionTx::Wallet(bytes)
            | DistributionTx::Psbt(bytes)) = t;
            let allocations = Self::allocate(tx, settles)?;
            Self::journal(
                tx,
                witness,
                kind,
                &d.txid,
                &d.txid,
                bytes,
                &allocations,
                d.created_ms,
            )?;
        }
        let unsent = match signed {
            Some(DistributionTx::Bitcoind(raw)) => Some(raw),
            _ => None,
        };
        let psbt = matches!(signed, Some(DistributionTx::Psbt(_)));
        let status = if psbt {
            "psbt"
        } else if unsent.is_some() {
            "built"
        } else {
            "broadcast"
        };
        tx.execute(
            "INSERT INTO distributions (txid, created_ms, broadcast_ms, fee_sats, status, raw)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                blob(&d.txid),
                created_ms,
                (unsent.is_none() && !psbt).then_some(created_ms),
                candidate.and_then(|c| c.fee_sats).unwrap_or(0) as i64,
                status,
                unsent
            ],
        )?;
        match signed {
            Some(DistributionTx::Wallet(raw)) | Some(DistributionTx::Bitcoind(raw)) => {
                if let Some(DistributionTx::Wallet(raw)) = signed {
                    Self::write_wallet_tx(tx, &d.txid, raw, "distribution", d.created_ms)?;
                }
                if let Some(m) = candidate {
                    Self::write_candidate(
                        tx,
                        &d.txid,
                        &d.txid,
                        "distribution",
                        0,
                        raw,
                        m,
                        d.created_ms,
                    )?;
                }
            }
            Some(DistributionTx::Psbt(p)) => Self::write_psbt(
                tx,
                &d.txid,
                "distribution",
                &d.txid,
                p,
                candidate.unwrap_or_default(),
                d.created_ms,
            )?,
            None => {}
        }
        Self::write_entries(tx, entries)?;
        Self::settle_accounts(tx, entries, false)?;
        Self::write_meta(tx, meta)?;
        Ok(())
    }

    /// Up to `limit` distributions of `bitcoind`'s wallet that no block is known to have:
    /// those not sent yet first, then the oldest. The BDK wallet's are followed in `wallet_txs`.
    pub fn unconfirmed_distributions(&self, limit: usize) -> Result<Vec<UnconfirmedDistribution>> {
        let mut q = self.conn.prepare_cached(
            "SELECT d.txid, d.created_ms, d.status = 'broadcast', d.raw FROM distributions d
             WHERE d.status IN ('built', 'broadcast')
               AND NOT EXISTS (SELECT 1 FROM wallet_txs w WHERE w.txid = d.txid)
             ORDER BY d.status = 'built' DESC, d.created_ms, d.rowid LIMIT ?1",
        )?;
        let rows = q.query_map(params![limit as i64], |r| {
            Ok(UnconfirmedDistribution {
                txid: key(r.get(0)?)?,
                created_ms: r.get::<_, i64>(1)? as u64,
                sent: r.get(2)?,
                raw: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Whether a distribution `bitcoind`'s wallet signed is still to be sent.
    pub fn unsent_distribution(&self) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM distributions WHERE status = 'built')",
            [],
            |r| r.get(0),
        )?)
    }

    /// What the distributions recorded and not sent yet pay, fees included: the wallet still
    /// counts the coins they spend.
    pub fn unsent_sats(&self) -> Result<u64> {
        let sats: i64 = self.conn.query_row(
            "SELECT (SELECT COALESCE(SUM(o.sats), 0) FROM distribution_outputs o
                       JOIN distributions d ON d.txid = o.txid WHERE d.status = 'built')
                  + (SELECT COALESCE(SUM(fee_sats), 0) FROM distributions WHERE status = 'built')",
            [],
            |r| r.get(0),
        )?;
        Ok(sats.max(0) as u64)
    }

    /// The distribution `txid`, recorded `built`, was sent at `at_ms`.
    pub fn set_distribution_sent(&mut self, txid: &Key32, at_ms: u64) -> Result<()> {
        self.durably(|tx| {
            tx.execute(
                "UPDATE distributions SET status = 'broadcast', broadcast_ms = ?2
                 WHERE txid = ?1 AND status = 'built'",
                params![blob(txid), ms_i64(at_ms)],
            )?;
            Ok(())
        })
    }

    /// A distribution confirmed at `height`, or replaced (`None`) by a transaction that
    /// spent its coins.
    pub fn set_distribution_mined(&mut self, txid: &Key32, height: Option<u32>) -> Result<()> {
        self.durably(|tx| {
            if height.is_none() {
                // Nothing of a replaced payment is signed any more.
                tx.execute(
                    "DELETE FROM wallet_psbts WHERE origin = ?1 OR txid = ?1",
                    params![blob(txid)],
                )?;
            }
            tx.execute(
                "UPDATE distributions SET status = ?2, confirmed_height = ?3 WHERE txid = ?1",
                params![
                    blob(txid),
                    if height.is_some() {
                        "confirmed"
                    } else {
                        "replaced"
                    },
                    height
                ],
            )?;
            if height.is_some() {
                Self::displace(tx, txid, false)?;
                if let Some(raw) = Self::kept_raw(tx, txid)? {
                    Self::advance_anchor(tx, txid, &raw)?;
                }
            }
            Ok(())
        })
    }

    /// B10: Atomically mark a replaced/conflicted payment closed (both `distributions`
    /// and `wallet_txs`), delete any pending PSBTs for it, and re-credit every miner's
    /// debited `payout` ledger entry for `origin` (idempotent if already `replaced` or
    /// `confirmed`). Returns `(recredit_entries, dropped_psbts)`.
    pub fn recredit_replaced_payment(&mut self, origin: &Key32, now: u64) -> Result<Recredited> {
        self.durably(|tx| Self::recredit(tx, origin, now, false))
    }

    /// Credit back the payment `txid` is a transaction of (its first, or a fee bump), as
    /// [`Self::recredit_replaced_payment`] does, and one recorded as confirmed too: an operator
    /// has it voided once a final block spent its coins otherwise, so the block it was in is gone.
    pub fn void_payment(&mut self, txid: &Key32, now: u64) -> Result<Recredited> {
        self.durably(|tx| Self::recredit(tx, txid, now, true))
    }

    /// The payment `txid` is a transaction of: its status, and what it debited its miners that is
    /// not credited back. `None` for a transfer that paid none.
    pub fn payment_debits(&self, txid: &Key32) -> Result<Option<(String, i64)>> {
        let origin = Self::origin_of(&self.conn, txid)?;
        let Some(row) = Self::payment_row(&self.conn, txid, &origin)? else {
            return Ok(None);
        };
        Ok(Some(self.conn.query_row(
            "SELECT status, (SELECT COALESCE(-SUM(sats), 0) FROM ledger_entries
                             WHERE txid = ?1 AND kind = 'payout' AND sats < 0)
             FROM distributions WHERE txid = ?1",
            params![blob(&row)],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?))
    }

    fn recredit(
        tx: &Transaction<'_>,
        txid: &Key32,
        now: u64,
        confirmed_too: bool,
    ) -> Result<Recredited> {
        // A payment's row, its entries and its debits go by the transaction that confirmed, when
        // one did; what it settled goes by its first.
        let origin = Self::origin_of(tx, txid)?;
        let row = Self::payment_row(tx, txid, &origin)?;
        let status: Option<String> = match &row {
            Some(r) => Some(tx.query_row(
                "SELECT status FROM distributions WHERE txid = ?1",
                params![blob(r)],
                |r| r.get(0),
            )?),
            None => None,
        };
        let keyed = row.unwrap_or(*txid);
        let ids = params![blob(txid), blob(&origin), blob(&keyed)];
        let dropped: Vec<(String, Key32)> = {
            let mut st = tx.prepare(
                "SELECT kind, txid FROM wallet_psbts
                 WHERE origin IN (?1, ?2, ?3) OR txid IN (?1, ?2, ?3)",
            )?;
            let rows = st.query_map(ids, |r| Ok((r.get::<_, String>(0)?, key(r.get(1)?)?)))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        for id in [txid, &origin, &keyed] {
            Self::close_wallet_tx(tx, id)?;
        }
        let mut entries = Vec::new();
        let undo = match status.as_deref() {
            None | Some("replaced") => false,
            Some("confirmed") => confirmed_too,
            Some(_) => true,
        };
        if undo {
            let mut st = tx.prepare(
                "SELECT npub, path, sats FROM ledger_entries
                 WHERE txid = ?1 AND kind = 'payout' AND sats < 0
                 ORDER BY id",
            )?;
            let rows = st.query_map(params![blob(&keyed)], |r| {
                let npub = key(r.get(0)?)?;
                let path_s: String = r.get(1)?;
                let sats: i64 = r.get(2)?;
                Ok((npub, path_s, sats))
            })?;
            for row in rows {
                let (npub, path_s, sats) = row?;
                let path = Path::parse(&path_s).unwrap_or(Path::Federation);
                entries.push(LedgerEntry {
                    npub,
                    path,
                    kind: EntryKind::Credit,
                    sats: sats.saturating_neg(),
                    block_hash: None,
                    snapshot_seq: None,
                    txid: Some(keyed),
                    created_ms: now,
                    period_day: None,
                });
            }
            // One an adopted payment displaced was taken out of them then ([`Self::displace`]).
            Self::displace(tx, &origin, false)?;
            if !entries.is_empty() {
                Self::write_entries(tx, &entries)?;
                Self::settle_accounts(tx, &entries, true)?;
            }
            tx.execute(
                "UPDATE distributions SET status = 'replaced', confirmed_height = NULL
                 WHERE txid = ?1",
                params![blob(&keyed)],
            )?;
            tx.execute(
                "DELETE FROM payment_watch WHERE origin = ?1",
                params![blob(&origin)],
            )?;
        }
        Ok((entries, dropped))
    }

    /// Count of blocks that paid this hub, the highest paid block height, and total sats paid.
    pub fn block_stats(&self) -> Result<(u64, Option<u64>, u64)> {
        let mut q = self.conn.prepare_cached(
            "SELECT COUNT(*), MAX(height), COALESCE(SUM(total_sats), 0) FROM window_payouts",
        )?;
        let row = q.query_row([], |r| {
            let count = r.get::<_, i64>(0)?.max(0) as u64;
            let last_h = r.get::<_, Option<i64>>(1)?.map(|h| h.max(0) as u64);
            let sats = r.get::<_, i64>(2)?.max(0) as u64;
            Ok((count, last_h, sats))
        })?;
        Ok(row)
    }

    /// A miner's payouts, oldest first.
    pub fn miner_payouts(&self, npub: &Key32) -> Result<Vec<MinerPayout>> {
        let mut q = self.conn.prepare_cached(
            "SELECT o.txid, o.vout, o.sats, d.confirmed_height FROM distribution_outputs o
               JOIN distributions d ON d.txid = o.txid
             WHERE o.npub = ?1 ORDER BY d.created_ms, d.rowid, o.vout",
        )?;
        let rows = q.query_map(params![blob(npub)], |r| {
            Ok((
                key(r.get(0)?)?,
                crate::chain::real_vout(r.get(1)?),
                r.get::<_, i64>(2)? as u64,
                r.get(3)?,
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// What the ledger holds for an account per block, `(block, path, sats)`, from its
    /// own entries.
    pub fn miner_block_sums(&self, npub: &Key32) -> Result<Vec<(Key32, Path, i64)>> {
        let mut q = self.conn.prepare_cached(
            "SELECT block_hash, path, SUM(sats) FROM ledger_entries
             WHERE npub = ?1 AND block_hash IS NOT NULL GROUP BY block_hash, path",
        )?;
        let rows = q.query_map(params![blob(npub)], |r| {
            Ok((
                key(r.get(0)?)?,
                path_of(&r.get::<_, String>(1)?)?,
                r.get(2)?,
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// What a block credited each account on the federation path, by kind:
    /// `(account, kind, sats)`.
    pub fn block_sums(&self, block: &Key32) -> Result<Vec<(Key32, EntryKind, i64)>> {
        let mut q = self.conn.prepare_cached(
            "SELECT npub, kind, SUM(sats) FROM ledger_entries
             WHERE block_hash = ?1 AND path = 'federation' GROUP BY npub, kind",
        )?;
        let rows = q.query_map(params![blob(block)], |r| {
            Ok((
                key(r.get(0)?)?,
                kind_of(&r.get::<_, String>(1)?)?,
                r.get(2)?,
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// A miner's upstream entries for UTC days `[from_day, to_day]`, in order.
    pub fn upstream_entries(
        &self,
        npub: &Key32,
        from_day: u64,
        to_day: u64,
    ) -> Result<Vec<LedgerEntry>> {
        let mut q = self.conn.prepare_cached(
            "SELECT kind, sats, snapshot_seq, created_ms, period_day FROM ledger_entries
             WHERE npub = ?1 AND path = 'upstream' AND period_day >= ?2 AND period_day <= ?3
             ORDER BY id",
        )?;
        let rows = q.query_map(
            params![blob(npub), day_i64(from_day), day_i64(to_day)],
            |r| {
                Ok(LedgerEntry {
                    npub: *npub,
                    path: Path::Upstream,
                    kind: kind_of(&r.get::<_, String>(0)?)?,
                    sats: r.get(1)?,
                    block_hash: None,
                    snapshot_seq: r.get(2)?,
                    txid: None,
                    created_ms: r.get::<_, i64>(3)? as u64,
                    period_day: r.get::<_, Option<i64>>(4)?.map(|d| d as u64),
                })
            },
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// A newly accepted binding event plus the resulting binding state, alias map
    /// entry and miner row.
    pub fn put_binding(
        &mut self,
        npub: &Key32,
        b: &Binding,
        st: &BindingState,
        aliases: &BTreeMap<String, Key32>,
        miner: &MinerRow,
    ) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO bindings (event_id, npub, payout_script, donation_bps, alias,
               created_ms, effective_block, raw_event, payout_mode)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                hex::decode(&b.event_id)?,
                blob(npub),
                b.payout_script,
                b.donation_bps,
                b.alias,
                (b.created_at * 1000) as i64,
                b.effective_block,
                serde_json::to_string(&b.raw_event)?,
                b.payout_mode.as_str(),
            ],
        )?;
        Self::write_binding_state(&tx, npub, st)?;
        tx.execute("DELETE FROM aliases WHERE npub = ?1", [blob(npub)])?;
        for (a, owner) in aliases.iter().filter(|(_, o)| *o == npub) {
            tx.execute(
                "INSERT OR REPLACE INTO aliases (alias, npub) VALUES (?1, ?2)",
                params![a, blob(owner)],
            )?;
        }
        Self::write_miner(&tx, npub, miner)?;
        tx.commit()?;
        Ok(())
    }

    /// The miner's binding state, and only the bindings it names: one it replaced
    /// is deleted, since nothing reads it (a paid snapshot committed the script it
    /// paid) and anyone may send bindings. The events stay on the relays.
    fn write_binding_state(tx: &Transaction<'_>, npub: &Key32, st: &BindingState) -> Result<()> {
        let id = |b: &Option<Binding>| -> Result<Option<Vec<u8>>> {
            Ok(match b {
                Some(b) => Some(hex::decode(&b.event_id)?),
                None => None,
            })
        };
        let (active, pending) = (id(&st.active)?, id(&st.pending)?);
        tx.execute(
            "INSERT INTO binding_state (npub, active_event, pending_event) VALUES (?1, ?2, ?3)
             ON CONFLICT (npub) DO UPDATE SET active_event = excluded.active_event,
               pending_event = excluded.pending_event",
            params![blob(npub), active, pending],
        )?;
        tx.execute(
            "DELETE FROM bindings WHERE npub = ?1 AND event_id IS NOT ?2 AND event_id IS NOT ?3",
            params![blob(npub), active, pending],
        )?;
        Ok(())
    }

    /// Forget a miner's binding, its aliases and its row: a key that bound and never
    /// mined (`engine::bindings`).
    pub fn delete_binding(&mut self, npub: &Key32) -> Result<()> {
        let tx = self.conn.transaction()?;
        for table in ["bindings", "binding_state", "aliases", "miners"] {
            tx.execute(
                &format!("DELETE FROM {table} WHERE npub = ?1"),
                [blob(npub)],
            )?;
        }
        tx.commit()?;
        self.dirty_miners.remove(npub);
        Ok(())
    }

    /// Free an alias its miner gave up a while ago.
    pub fn delete_alias(&mut self, alias: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM aliases WHERE alias = ?1", [alias])?;
        Ok(())
    }

    pub fn put_binding_state(&mut self, npub: &Key32, st: &BindingState) -> Result<()> {
        let tx = self.conn.transaction()?;
        Self::write_binding_state(&tx, npub, st)?;
        tx.commit()?;
        Ok(())
    }

    fn receipt_row(keys: &HubKeys, r: &rusqlite::Row<'_>) -> rusqlite::Result<StoredReceipt> {
        let path: String = r.get(3)?;
        Ok(StoredReceipt {
            seq: r.get::<_, i64>(0)? as u64,
            receipt: Receipt {
                hub_npub: keys.key_at(path_of(&path)?, r.get(4)?),
                path: path_of(&path)?,
                miner_npub: key(r.get(2)?)?,
                share_hash: key(r.get(1)?)?,
                local_target: r.get(6)?,
                snapshot_seq: r.get(4)?,
                scale_gen: r.get(5)?,
                d_fp_after: u128_of(r.get(7)?)?,
                stored_score_after: u128_of(r.get(8)?)?,
                total_stored_after: u128_of(r.get(9)?)?,
                unix_ms: r.get::<_, i64>(10)? as u64,
                sig: sig64(r.get(11)?)?,
            },
        })
    }

    const RECEIPT_COLS: &'static str = "seq, share_hash, npub, path, snapshot_seq, scale_gen, \
        local_target, d_fp_after, stored_score_after, total_stored_after, unix_ms, sig";

    /// Receipts for `npub` on `path` with `seq > since`, oldest first, up to
    /// `limit`. Receipt sequence numbers are shared by the paths.
    pub fn receipts_after(
        &self,
        path: Path,
        npub: &Key32,
        since: u64,
        limit: usize,
    ) -> Result<Vec<StoredReceipt>> {
        let keys = &self.keys;
        let mut st = self.conn.prepare_cached(&format!(
            "SELECT {} FROM receipts WHERE npub = ?1 AND path = ?2 AND seq > ?3
             ORDER BY seq LIMIT ?4",
            Self::RECEIPT_COLS
        ))?;
        let rows = st.query_map(
            params![
                blob(npub),
                path.as_str(),
                since.min(i64::MAX as u64) as i64,
                limit as i64
            ],
            |r| Self::receipt_row(keys, r),
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The newest `limit` receipts for `npub` on `path`, newest first.
    pub fn receipts_recent(
        &self,
        path: Path,
        npub: &Key32,
        limit: usize,
    ) -> Result<Vec<StoredReceipt>> {
        let keys = &self.keys;
        let mut st = self.conn.prepare_cached(&format!(
            "SELECT {} FROM receipts WHERE npub = ?1 AND path = ?2 ORDER BY seq DESC LIMIT ?3",
            Self::RECEIPT_COLS
        ))?;
        let rows = st.query_map(params![blob(npub), path.as_str(), limit as i64], |r| {
            Self::receipt_row(keys, r)
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn count(&self, table: &str) -> Result<u64> {
        let n: i64 = self
            .conn
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))?;
        Ok(n as u64)
    }

    // ---- retention (Reference schemas, "Retention jobs") ----

    /// The `accepted_ms` of the share on `path` `n` places from that path's
    /// newest, or `None` when the path has fewer than `n` shares. Used for
    /// "keep two windows", which each path's ledger needs of its own shares.
    pub fn share_time_at_depth(&self, path: Path, n: u64) -> Result<Option<u64>> {
        Ok(self
            .conn
            .query_row(
                "SELECT accepted_ms FROM shares WHERE path = ?1 ORDER BY id DESC LIMIT 1 OFFSET ?2",
                params![path.as_str(), n.min(131_072) as i64],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .map(|v| v as u64))
    }

    /// The `accepted_ms` of `path`'s oldest stored share, `None` when it has none.
    pub fn oldest_share_ms(&self, path: Path) -> Result<Option<u64>> {
        Ok(self
            .conn
            .query_row(
                "SELECT accepted_ms FROM shares WHERE path = ?1 ORDER BY id LIMIT 1",
                [path.as_str()],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .map(|v| v as u64))
    }

    /// Bound rows examined as well as deleted. Even a long run of referenced
    /// hub-shares advances the cursor without scanning an entire path.
    pub(crate) fn prune_share_batch(
        &mut self,
        cutoff_ms: u64,
        batch: usize,
    ) -> Result<(usize, bool)> {
        if batch == 0 {
            return Ok((0, false));
        }
        let mut top = self.shares_pruned_to;
        let mut examined = 0;
        {
            let mut q = self.conn.prepare_cached(OLD_SHARES)?;
            let mut rows = q.query(params![top, batch as i64])?;
            while let Some(r) = rows.next()? {
                if r.get::<_, u64>(1)? >= cutoff_ms {
                    break;
                }
                top = r.get(0)?;
                examined += 1;
            }
        }
        if examined == 0 {
            return Ok((0, false));
        }
        let n = self
            .conn
            .prepare_cached(DELETE_OLD_SHARES)?
            .execute(params![self.shares_pruned_to, top])?;
        // If we deleted the tail, SQLite can reuse those rowids on insert.
        self.shares_pruned_to = self
            .conn
            .query_row("SELECT COALESCE(MAX(id),0) FROM shares", [], |r| {
                r.get::<_, i64>(0)
            })?
            .min(top);
        Ok((n, examined == batch))
    }

    /// Delete unreferenced shares from the next bounded batch of expired rows.
    pub fn prune_shares(&mut self, cutoff_ms: u64, batch: usize) -> Result<usize> {
        Ok(self.prune_share_batch(cutoff_ms, batch)?.0)
    }

    /// Delete `path`'s unreferenced snapshots whose job set is stale (template
    /// older than `min_live_template`), never those in `keep` (the path's newest, and those of
    /// the roots the node may still send work on).
    /// Referenced snapshots stay. On the upstream path, which no hub-share
    /// references, the last snapshot of each UTC day also stays: it is the one
    /// current at that day's close, which the hub publishes (TDR 06 §5.1).
    pub fn prune_snapshots(
        &mut self,
        path: Path,
        min_live_template: u64,
        keep: &[u32],
        limit: usize,
    ) -> Result<usize> {
        let keep: Vec<String> = keep.iter().map(u32::to_string).collect();
        let keep = keep.join(",");
        let day_close = match path {
            Path::Federation => "",
            Path::Upstream => {
                "AND EXISTS (SELECT 1 FROM snapshots later WHERE later.path = snapshots.path
                   AND later.snapshot_seq > snapshots.snapshot_seq
                   AND later.taken_at_ms / ?4 = snapshots.taken_at_ms / ?4)"
            }
        };
        let sql = format!(
            "DELETE FROM snapshots WHERE rowid IN (
               SELECT rowid FROM snapshots WHERE path = ?1 AND referenced_by IS NULL
                 AND template_id < ?2 AND snapshot_seq NOT IN ({keep}) {day_close} LIMIT ?3)"
        );
        let n = match path {
            Path::Federation => self.conn.execute(
                &sql,
                params![path.as_str(), min_live_template as i64, limit as i64],
            )?,
            Path::Upstream => self.conn.execute(
                &sql,
                params![
                    path.as_str(),
                    min_live_template as i64,
                    limit as i64,
                    DAY_MS
                ],
            )?,
        };
        Ok(n)
    }

    /// The receipt cutoff for `days` of retention at `now_ms`: receipts whose credit
    /// a matured paying block committed (snapshot_seq below the newest snapshot paid
    /// by a block that matured at least `days` ago) and that are themselves that old.
    /// `None` when no block has matured that long ago. Federation receipts only:
    /// upstream receipts are kept until step 5 settles the days they earn in
    /// (TDR 06 §5.7).
    pub fn receipt_cutoff(&self, now_ms: u64, days: u32) -> Result<Option<(u32, u64)>> {
        let cut = now_ms.saturating_sub(days as u64 * 86_400_000);
        let seq: Option<u32> = self.conn.query_row(
            "SELECT MAX(p.snapshot_seq) FROM payout_shares p
               JOIN window_payouts w ON w.block_hash = p.block_hash
             WHERE w.matured_ms IS NOT NULL AND w.matured_ms <= ?1",
            [cut as i64],
            |r| r.get(0),
        )?;
        Ok(seq.map(|s| (s, cut)))
    }

    /// Delete up to `batch` federation receipts below the cutoff from
    /// `receipt_cutoff`. A path's receipts are issued in seq order with
    /// non-decreasing snapshot_seq and time, so the deletable rows are a prefix
    /// of that path's.
    pub fn prune_receipts(
        &mut self,
        below_snapshot: u32,
        cut_ms: u64,
        batch: usize,
    ) -> Result<usize> {
        let fed = Path::Federation.as_str();
        let (first, last): (Option<i64>, Option<i64>) = self.conn.query_row(
            "SELECT (SELECT MIN(seq) FROM receipts), (SELECT MAX(seq) FROM receipts)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let (Some(first), Some(last)) = (first, last) else {
            return Ok(0);
        };
        let conn = &self.conn;
        let boundary = first_holding(first, last + 1, |seq| {
            let row: Option<(u32, i64)> = conn
                .query_row(
                    "SELECT snapshot_seq, unix_ms FROM receipts
                     WHERE path = ?1 AND seq >= ?2 ORDER BY seq LIMIT 1",
                    params![fed, seq],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            Ok(row.is_none_or(|(snapshot, ms)| snapshot >= below_snapshot || ms > cut_ms as i64))
        })?;
        Ok(self.conn.execute(
            "DELETE FROM receipts WHERE seq IN (
               SELECT seq FROM receipts WHERE path = ?3 AND seq < ?1 ORDER BY seq LIMIT ?2)",
            params![boundary, batch as i64, fed],
        )?)
    }

    /// Prune up to `batch` finalized `pool_shares` rows from complete UTC days strictly
    /// before `before_ms`, atomically rolling their counts into `pool_share_day_counts`
    /// in the same transaction so `/upstream/statements` stays exact across restarts.
    pub fn prune_pool_shares(&mut self, before_ms: u64, batch: usize) -> Result<usize> {
        let cut_ms = (before_ms / DAY_MS as u64).saturating_mul(DAY_MS as u64);
        if cut_ms == 0 || batch == 0 {
            return Ok(0);
        }
        let tx = self.conn.transaction()?;
        let rows: Vec<(i64, i64, String, String, u32, String)> = {
            let mut q = tx.prepare_cached(
                "SELECT rowid, created_ms / ?3, verdict, IFNULL(code, ''), target, IFNULL(pool, '')
                 FROM pool_shares
                 WHERE created_ms < ?1 AND verdict NOT IN ('pending', 'submitted')
                 ORDER BY created_ms, rowid LIMIT ?2",
            )?;
            let mapped = q.query_map(params![ms_i64(cut_ms), batch as i64, DAY_MS], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })?;
            mapped.collect::<rusqlite::Result<_>>()?
        };
        if rows.is_empty() {
            return Ok(0);
        }
        let mut counts: BTreeMap<(i64, String, String, u32, String), i64> = BTreeMap::new();
        {
            let mut del = tx.prepare_cached("DELETE FROM pool_shares WHERE rowid = ?1")?;
            for (rowid, day, verdict, code, target, pool) in &rows {
                del.execute(params![rowid])?;
                *counts
                    .entry((*day, verdict.clone(), code.clone(), *target, pool.clone()))
                    .or_default() += 1;
            }
        }
        {
            let mut ins = tx.prepare_cached(
                "INSERT INTO pool_share_day_counts (day, verdict, code, target, pool, count)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (day, verdict, code, target, pool)
                 DO UPDATE SET count = count + excluded.count",
            )?;
            for ((day, verdict, code, target, pool), count) in counts {
                ins.execute(params![day, verdict, code, target, pool, count])?;
            }
        }
        tx.commit()?;
        Ok(rows.len())
    }

    /// Prune up to `batch` closed `upstream_outages` rows whose `end_ms < before_ms`.
    pub fn prune_upstream_outages(&mut self, before_ms: u64, batch: usize) -> Result<usize> {
        if before_ms == 0 || batch == 0 {
            return Ok(0);
        }
        Ok(self.conn.execute(
            "DELETE FROM upstream_outages WHERE id IN (
               SELECT id FROM upstream_outages
               WHERE end_ms IS NOT NULL AND end_ms < ?1
               ORDER BY end_ms LIMIT ?2)",
            params![ms_i64(before_ms), batch as i64],
        )?)
    }

    /// Prune up to `batch` closed `upstream_pool_periods` rows whose `end_ms < before_ms`.
    pub fn prune_upstream_pool_periods(&mut self, before_ms: u64, batch: usize) -> Result<usize> {
        if before_ms == 0 || batch == 0 {
            return Ok(0);
        }
        Ok(self.conn.execute(
            "DELETE FROM upstream_pool_periods WHERE id IN (
               SELECT id FROM upstream_pool_periods
               WHERE end_ms IS NOT NULL AND end_ms < ?1
               ORDER BY end_ms LIMIT ?2)",
            params![ms_i64(before_ms), batch as i64],
        )?)
    }

    /// Prune up to `delete_limit` snapshots on `path` older than `before_ms` (inspecting at
    /// most `scan_limit` rows per call from `max(scan_after_seq, persistent_cursor)` in
    /// `snapshot_seq` order).
    ///
    /// Permanently kept snapshots (block `hub_shares` and `fallback_snapshots` on federation;
    /// block-referenced `referenced_by IS NOT NULL` and `standalone_blocks` on upstream) are
    /// skipped and the persistent `hub_meta` cursor (`snapshots_ancient_cursor:<path>`) advances
    /// past them so future runs never rescan them. Temporarily protected snapshots (non-block
    /// `hub_shares`, unmatured or recent `window_payouts` / `standalone_blocks` / `upstream_days`),
    /// and those in `keep`, freeze the persistent cursor so they will be revisited once `before_ms` passes, while the
    /// in-sweep `next_scan_seq` continues scanning past them.
    #[allow(clippy::too_many_arguments)]
    pub fn prune_old_referenced_snapshots(
        &mut self,
        path: Path,
        min_live_template: u64,
        keep: &[u32],
        before_ms: u64,
        scan_after_seq: u32,
        delete_limit: usize,
        scan_limit: usize,
        hub_shares_kept_forever: bool,
    ) -> Result<SnapshotPruneStep> {
        if before_ms == 0 || delete_limit == 0 || scan_limit == 0 {
            return Ok(SnapshotPruneStep {
                deleted: 0,
                next_scan_seq: None,
            });
        }
        let meta_key = match path {
            Path::Federation => "snapshots_ancient_cursor:federation",
            Path::Upstream => "snapshots_ancient_cursor:upstream",
        };
        let persistent_cursor = self.meta_u64(meta_key)?.unwrap_or(0).min(u32::MAX as u64) as u32;
        let start_seq = scan_after_seq.max(persistent_cursor);
        let mut can_advance_persistent = scan_after_seq <= persistent_cursor;

        let tx = self.conn.transaction()?;
        let rows: Vec<(u32, u64, u64, bool)> = {
            let mut q = tx.prepare_cached(
                "SELECT snapshot_seq, template_id, taken_at_ms, referenced_by IS NOT NULL
                 FROM snapshots
                 WHERE path = ?1 AND snapshot_seq > ?2
                 ORDER BY snapshot_seq
                 LIMIT ?3",
            )?;
            let mapped =
                q.query_map(params![path.as_str(), start_seq, scan_limit as i64], |r| {
                    Ok((
                        r.get::<_, u32>(0)?,
                        r.get::<_, i64>(1)? as u64,
                        r.get::<_, i64>(2)? as u64,
                        r.get::<_, bool>(3)?,
                    ))
                })?;
            mapped.collect::<rusqlite::Result<_>>()?
        };

        enum Disposition {
            PermanentlyKept,
            TemporarilyProtected,
            Prunable,
        }

        let before_i64 = ms_i64(before_ms);
        let before_day = day_i64(before_ms / DAY_MS as u64);
        let mut deleted = 0usize;
        let mut last_seen_seq = start_seq;
        let mut new_persistent = persistent_cursor;
        let mut reached_cutoff = false;
        let mut hit_delete_limit = false;

        for &(seq, template_id, taken_at_ms, is_referenced) in &rows {
            if taken_at_ms >= before_ms || template_id >= min_live_template {
                reached_cutoff = true;
                break;
            }
            // A block still to be answered for may be paid by the snapshot it commits.
            let block_waits: bool = tx
                .prepare_cached(
                    "SELECT EXISTS (SELECT 1 FROM pending_blocks
                     WHERE state = 'queued' AND path = ?1 AND snapshot_seq = ?2)",
                )?
                .query_row(params![path.as_str(), seq], |r| r.get(0))?;
            let disp = match path {
                _ if block_waits || keep.contains(&seq) => Disposition::TemporarilyProtected,
                Path::Federation => {
                    let hs: Option<i64> = tx.query_row(
                        "SELECT MAX(CASE WHEN block_hash IS NOT NULL THEN 2 ELSE 1 END)
                         FROM hub_shares WHERE snapshot_seq = ?1",
                        [seq],
                        |r| r.get(0),
                    )?;
                    if hs == Some(2) || (hs == Some(1) && hub_shares_kept_forever) {
                        Disposition::PermanentlyKept
                    } else if hs == Some(1) {
                        Disposition::TemporarilyProtected
                    } else {
                        let is_fallback: bool = tx
                            .query_row(
                                "SELECT 1 FROM fallback_snapshots WHERE snapshot_seq = ?1 LIMIT 1",
                                [seq],
                                |_| Ok(true),
                            )
                            .optional()?
                            .unwrap_or(false);
                        if is_fallback {
                            Disposition::PermanentlyKept
                        } else {
                            let recent_payout: bool = tx
                                .query_row(
                                    "SELECT 1 FROM payout_shares p
                                     JOIN window_payouts w ON w.block_hash = p.block_hash
                                     WHERE p.snapshot_seq = ?1
                                       AND (w.matured_ms IS NULL OR w.matured_ms >= ?2)
                                     LIMIT 1",
                                    params![seq, before_i64],
                                    |_| Ok(true),
                                )
                                .optional()?
                                .unwrap_or(false);
                            let recent_standalone: bool = !recent_payout
                                && tx
                                    .query_row(
                                        "SELECT 1 FROM standalone_blocks b
                                         WHERE b.path = 'federation' AND b.snapshot_seq = ?1
                                           AND (b.paid = 0 OR EXISTS (
                                             SELECT 1 FROM window_payouts w
                                             WHERE w.block_hash = b.block_hash
                                               AND (w.matured_ms IS NULL OR w.matured_ms >= ?2)
                                           ))
                                         LIMIT 1",
                                        params![seq, before_i64],
                                        |_| Ok(true),
                                    )
                                    .optional()?
                                    .unwrap_or(false);
                            if recent_payout || recent_standalone {
                                Disposition::TemporarilyProtected
                            } else {
                                Disposition::Prunable
                            }
                        }
                    }
                }
                Path::Upstream => {
                    if is_referenced {
                        Disposition::PermanentlyKept
                    } else {
                        let is_block: bool = tx
                            .query_row(
                                "SELECT 1 FROM standalone_blocks
                                 WHERE path = 'upstream' AND snapshot_seq = ?1 LIMIT 1",
                                [seq],
                                |_| Ok(true),
                            )
                            .optional()?
                            .unwrap_or(false);
                        if is_block {
                            Disposition::PermanentlyKept
                        } else {
                            let recent_day: bool = tx
                                .query_row(
                                    "SELECT 1 FROM upstream_days
                                     WHERE snapshot_seq = ?1
                                       AND (day >= ?2 OR settled_ms >= ?3)
                                     LIMIT 1",
                                    params![seq, before_day, before_i64],
                                    |_| Ok(true),
                                )
                                .optional()?
                                .unwrap_or(false);
                            if recent_day {
                                Disposition::TemporarilyProtected
                            } else {
                                Disposition::Prunable
                            }
                        }
                    }
                }
            };

            match disp {
                Disposition::PermanentlyKept => {
                    last_seen_seq = seq;
                    if can_advance_persistent {
                        new_persistent = seq;
                    }
                }
                Disposition::TemporarilyProtected => {
                    last_seen_seq = seq;
                    can_advance_persistent = false;
                }
                Disposition::Prunable => {
                    tx.execute(
                        "DELETE FROM snapshots WHERE snapshot_seq = ?1 AND path = ?2",
                        params![seq, path.as_str()],
                    )?;
                    deleted += 1;
                    last_seen_seq = seq;
                    if can_advance_persistent {
                        new_persistent = seq;
                    }
                    if deleted >= delete_limit {
                        hit_delete_limit = true;
                        break;
                    }
                }
            }
        }

        if new_persistent > persistent_cursor {
            Self::put_meta_tx(&tx, meta_key, new_persistent.to_string())?;
        }
        tx.commit()?;

        let next_scan_seq = if reached_cutoff {
            None
        } else if hit_delete_limit || rows.len() == scan_limit {
            Some(last_seen_seq)
        } else {
            None
        };
        Ok(SnapshotPruneStep {
            deleted,
            next_scan_seq,
        })
    }

    /// Fold the WAL back into the main file (on shutdown, and before measuring size).
    pub fn checkpoint(&self) -> Result<()> {
        self.conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .optional()?;
        Ok(())
    }

    /// Bytes on disk, per table and index where `dbstat` is available.
    pub fn sizes(&self) -> Result<SizeReport> {
        let page_size: i64 = self.conn.query_row("PRAGMA page_size", [], |r| r.get(0))?;
        let pages: i64 = self.conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        let mut by_object = Vec::new();
        if let Ok(mut st) = self.conn.prepare(
            "SELECT d.name, m.tbl_name, SUM(d.pgsize) FROM dbstat d
               JOIN sqlite_master m ON m.name = d.name GROUP BY d.name ORDER BY 3 DESC",
        ) {
            let rows = st.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })?;
            for row in rows {
                let (n, t, b) = row?;
                by_object.push((n, t, b as u64));
            }
        }
        Ok(SizeReport {
            total_bytes: (page_size * pages) as u64,
            by_object,
        })
    }

    // ---- startup ----

    /// Rebuild the in-memory state. `fresh` supplies the ledger parameters for a new
    /// database; an existing one keeps the parameters it was created with.
    pub fn load(&mut self, fresh: ScoreLedger) -> Result<(HubState, Meta)> {
        let mut st = HubState::new(fresh);
        if self.is_empty()? {
            if !self.inspecting {
                self.init(&st)?;
            }
            return Ok((
                st,
                Meta {
                    next_template_id: 1,
                    next_receipt_seq: 1,
                    next_account_receipt_seq: 1,
                    next_job_id: 1,
                    last_distribution_ms: 0,
                },
            ));
        }
        let alpha: Option<u128> = match self.meta_get("alpha_fp")? {
            Some(a) => Some(a.parse().context("hub_meta alpha_fp")?),
            None => None,
        };
        let threshold = self.meta_u64("rescale_log2_threshold")?;
        // A database from before schema 4 has only the federation row: its
        // upstream ledger starts empty, and gets its row here.
        let mut missing = Vec::new();
        for path in PATHS {
            let pl = st.path_mut(path);
            if let Some(a) = alpha {
                pl.ledger.alpha_fp = a;
            }
            if let Some(t) = threshold {
                pl.ledger.rescale_log2_threshold = t as u32;
            }
            let row = self
                .conn
                .query_row(
                    "SELECT d_fp, scale_gen, total_stored, next_snapshot_seq,work_clock FROM ledger_state
                     WHERE path = ?1",
                    [path.as_str()],
                    |r| {
                        Ok((
                            u128_of(r.get(0)?)?,
                            r.get::<_, u16>(1)?,
                            u128_of(r.get(2)?)?,
                            r.get::<_, u32>(3)?,read_clock(r.get(4)?)?,
                        ))
                    },
                )
                .optional()?;
            let Some((d, gen, total, next_seq, clock)) = row else {
                // Pre-schema-4 databases predate both upstream and work clocks.
                pl.ledger.clock = None;
                missing.push(path);
                continue;
            };
            if clock.is_some_and(|c| c.alpha_fp != pl.ledger.alpha_fp) {
                bail!("work clock alpha differs from ledger")
            }
            pl.ledger.clock = clock;
            pl.ledger.d_fp = d;
            pl.ledger.scale_gen = gen;
            pl.ledger.total_stored = total;
            pl.next_snapshot_seq = next_seq;
            let mut q = self
                .conn
                .prepare("SELECT npub, stored_score FROM scores WHERE path = ?1")?;
            for row in q.query_map([path.as_str()], |r| {
                Ok((key(r.get(0)?)?, u128_of(r.get(1)?)?))
            })? {
                let (k, v) = row?;
                pl.ledger.scores.insert(k, StoredScore(v));
            }
        }
        if missing.contains(&Path::Federation) {
            bail!("the database has ledgers but none for the federation path");
        }
        if !missing.is_empty() && !self.inspecting {
            let tx = self.conn.transaction()?;
            for path in &missing {
                let pl = st.path(*path);
                Self::write_ledger_state(&tx, *path, &pl.ledger, pl.next_snapshot_seq)?;
            }
            tx.commit()?;
        }
        let c = &self.conn;
        {
            let mut q = c.prepare("SELECT npub, alias, first_seen_ms, last_seen_ms FROM miners")?;
            for row in q.query_map([], |r| {
                Ok((
                    key(r.get(0)?)?,
                    MinerRow {
                        alias: r.get(1)?,
                        first_seen_ms: r.get::<_, i64>(2)? as u64,
                        last_seen_ms: r.get::<_, i64>(3)? as u64,
                    },
                ))
            })? {
                let (k, m) = row?;
                st.miners.insert(k, m);
            }
        }
        {
            let mut q = c.prepare("SELECT alias, npub FROM aliases")?;
            for row in q.query_map([], |r| Ok((r.get::<_, String>(0)?, key(r.get(1)?)?)))? {
                let (a, k) = row?;
                st.aliases.insert(a, k);
            }
        }
        {
            // Bindings no miner's state names were replaced. An older build kept every
            // one; they go here, once.
            if !self.inspecting {
                c.execute(
                    "DELETE FROM bindings WHERE event_id NOT IN
                       (SELECT active_event FROM binding_state WHERE active_event IS NOT NULL
                        UNION SELECT pending_event FROM binding_state
                              WHERE pending_event IS NOT NULL)",
                    [],
                )?;
            }
            let mut by_id: HashMap<Vec<u8>, Binding> = HashMap::new();
            let mut q = c.prepare(
                "SELECT event_id, payout_script, donation_bps, alias, created_ms, effective_block,
                   raw_event, payout_mode FROM bindings",
            )?;
            let rows = q.query_map([], |r| {
                Ok((
                    (
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Option<u16>>(2)?,
                        r.get::<_, Option<String>>(3)?,
                    ),
                    r.get::<_, i64>(4)?,
                    r.get::<_, u32>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                ))
            })?;
            for row in rows {
                let ((id, script, bps, alias), created_ms, eff, raw, mode) = row?;
                let payout_mode = if mode == "B" {
                    hubledger::nostr::PayoutMode::B
                } else {
                    hubledger::nostr::PayoutMode::A
                };
                // `null` for an address miner's implicit binding, which is public.
                let ev: Option<Event> = serde_json::from_str(&raw).context("bindings.raw_event")?;
                by_id.insert(
                    id.clone(),
                    Binding {
                        event_id: hex::encode(&id),
                        payout_script: script,
                        donation_bps: bps,
                        alias,
                        public: ev.as_ref().is_none_or(|e| e.tag("public") == Some("true")),
                        created_at: created_ms as u64 / 1000,
                        effective_block: eff,
                        raw_event: ev,
                        payout_mode,
                    },
                );
            }
            let mut q = c.prepare("SELECT npub, active_event, pending_event FROM binding_state")?;
            let rows = q.query_map([], |r| {
                Ok((
                    key(r.get(0)?)?,
                    r.get::<_, Option<Vec<u8>>>(1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?,
                ))
            })?;
            for row in rows {
                let (npub, a, p) = row?;
                st.bindings.insert(
                    npub,
                    BindingState {
                        active: a.and_then(|id| by_id.get(&id).cloned()),
                        pending: p.and_then(|id| by_id.get(&id).cloned()),
                    },
                );
            }
        }
        {
            let mut q = c.prepare(
                "SELECT npub, name, path, last_share_ms, accepted, stale, rejected,
                   best_share_diff
                 FROM workers",
            )?;
            let rows = q.query_map([], |r| {
                Ok((
                    WorkerId {
                        npub: key(r.get(0)?)?,
                        name: r.get(1)?,
                        path: path_of(&r.get::<_, String>(2)?)?,
                    },
                    WorkerStats {
                        last_share_ms: r.get::<_, Option<i64>>(3)?.unwrap_or(0) as u64,
                        accepted: r.get::<_, i64>(4)? as u64,
                        stale: r.get::<_, i64>(5)? as u64,
                        rejected: r.get::<_, i64>(6)? as u64,
                        best_share_diff: r.get(7)?,
                        recent: Default::default(),
                        today: Default::default(),
                    },
                ))
            })?;
            for row in rows {
                let (id, w) = row?;
                st.workers.insert(id, w);
            }
        }
        for path in PATHS {
            let keys = &self.keys;
            let mut q = c.prepare(
                "SELECT scale_gen_old, scale_gen_new, factor_fp, at_snapshot_seq, sig
                 FROM rescales WHERE path = ?1 ORDER BY scale_gen_new",
            )?;
            for row in q.query_map([path.as_str()], |r| {
                Ok(Rescale {
                    hub_npub: keys.key_at(path, r.get(3)?),
                    path,
                    scale_gen_old: r.get(0)?,
                    scale_gen_new: r.get(1)?,
                    factor_fp: u128_of(r.get(2)?)?,
                    at_snapshot_seq: r.get(3)?,
                    sig: sig64(r.get(4)?)?,
                })
            })? {
                st.path_mut(path).rescales.push(row?);
            }
        }
        {
            let mut q = c.prepare(
                "SELECT block_hash, height, total_sats, donation_sats, received_ms
                 FROM window_payouts ORDER BY received_ms, rowid",
            )?;
            for row in q.query_map([], |r| {
                Ok(WindowPayoutRow {
                    block_hash: key(r.get(0)?)?,
                    height: r.get::<_, Option<u32>>(1)?.unwrap_or(0),
                    total_sats: r.get::<_, i64>(2)? as u64,
                    donation_sats: r.get::<_, i64>(3)? as u64,
                    received_ms: r.get::<_, i64>(4)? as u64,
                    shares: vec![],
                })
            })? {
                st.window_payouts.push(row?);
            }
        }
        {
            let mut q = c.prepare("SELECT npub, path, balance_sats FROM account_balances")?;
            for row in q.query_map([], |r| {
                Ok((
                    key(r.get(0)?)?,
                    path_of(&r.get::<_, String>(1)?)?,
                    r.get::<_, i64>(2)?,
                ))
            })? {
                let (npub, path, sats) = row?;
                st.balances.insert((npub, path), sats);
            }
            let mut q = c.prepare("SELECT npub, since_ms FROM account_positive_since")?;
            for row in q.query_map([], |r| Ok((key(r.get(0)?)?, r.get::<_, i64>(1)?)))? {
                let (npub, since) = row?;
                st.positive_since.insert(npub, since.max(0) as u64);
            }
        }
        {
            let mut q = c.prepare(
                "SELECT npub, kind, sats, block_hash, snapshot_seq, txid, created_ms, path,
                   period_day
                 FROM (
                   SELECT id, npub, kind, sats, block_hash, snapshot_seq, txid, created_ms, path,
                     period_day
                   FROM ledger_entries ORDER BY id DESC LIMIT ?1
                 ) ORDER BY id ASC",
            )?;
            for row in q.query_map([MAX_IN_MEMORY_LEDGER_ENTRIES as i64], |r| {
                Ok(LedgerEntry {
                    npub: key(r.get(0)?)?,
                    path: path_of(&r.get::<_, String>(7)?)?,
                    kind: kind_of(&r.get::<_, String>(1)?)?,
                    sats: r.get(2)?,
                    block_hash: r.get::<_, Option<Vec<u8>>>(3)?.map(key).transpose()?,
                    snapshot_seq: r.get(4)?,
                    txid: r.get::<_, Option<Vec<u8>>>(5)?.map(key).transpose()?,
                    created_ms: r.get::<_, i64>(6)? as u64,
                    period_day: r.get::<_, Option<i64>>(8)?.map(|d| d as u64),
                })
            })? {
                st.push_recent_entry(row?);
            }
        }
        {
            let mut outs: HashMap<Key32, Vec<DistributionOutput>> = HashMap::new();
            let mut q = c.prepare(
                "SELECT txid, vout, npub, script, sats FROM distribution_outputs ORDER BY txid, vout",
            )?;
            for row in q.query_map([], |r| {
                Ok((
                    key(r.get(0)?)?,
                    DistributionOutput {
                        vout: r.get(1)?,
                        npub: key(r.get(2)?)?,
                        script: r.get(3)?,
                        sats: r.get::<_, i64>(4)? as u64,
                    },
                ))
            })? {
                let (t, o) = row?;
                outs.entry(t).or_default().push(o);
            }
            let mut q =
                c.prepare("SELECT txid, created_ms FROM distributions ORDER BY created_ms, rowid")?;
            for row in q.query_map([], |r| {
                Ok(Distribution {
                    txid: key(r.get(0)?)?,
                    created_ms: r.get::<_, i64>(1)? as u64,
                    outputs: vec![],
                })
            })? {
                let mut d = row?;
                d.outputs = outs.remove(&d.txid).unwrap_or_default();
                st.distributions.push(d);
            }
        }
        {
            let mut q = c.prepare(
                "SELECT block_hash, height, value, snapshot_seq, paid, path FROM standalone_blocks
                 ORDER BY height, rowid",
            )?;
            for row in q.query_map([], |r| {
                Ok(StandaloneBlock {
                    block_hash: key(r.get(0)?)?,
                    height: r.get(1)?,
                    value: r.get::<_, i64>(2)? as u64,
                    snapshot_seq: r.get(3)?,
                    paid: r.get(4)?,
                    path: path_of(&r.get::<_, String>(5)?)?,
                })
            })? {
                st.standalone_blocks.push(row?);
            }
        }
        {
            let mut q = c.prepare("SELECT npub, script FROM pay_scripts")?;
            for row in q.query_map([], |r| Ok((key(r.get(0)?)?, r.get::<_, Vec<u8>>(1)?)))? {
                let (k, s) = row?;
                st.pay_scripts.insert(k, ScriptHex(s));
            }
        }
        let max_receipt: i64 =
            c.query_row("SELECT IFNULL(MAX(seq), 0) FROM receipts", [], |r| r.get(0))?;
        let max_account_receipt: i64 = c.query_row(
            "SELECT IFNULL(MAX(seq), 0) FROM account_receipts",
            [],
            |r| r.get(0),
        )?;
        let meta = Meta {
            next_template_id: self.meta_u64("next_template_id")?.unwrap_or(1),
            next_receipt_seq: self
                .meta_u64("next_receipt_seq")?
                .unwrap_or(1)
                .max(max_receipt as u64 + 1),
            next_account_receipt_seq: self
                .meta_u64("next_account_receipt_seq")?
                .unwrap_or(1)
                .max(max_account_receipt as u64 + 1),
            next_job_id: self.meta_u64("next_job_id")?.unwrap_or(1),
            last_distribution_ms: self.meta_u64("last_distribution_ms")?.unwrap_or(0),
        };
        // Template ids are referenced by snapshots; never reuse one.
        let max_template: i64 = c.query_row(
            "SELECT IFNULL(MAX(template_id), 0) FROM snapshots",
            [],
            |r| r.get(0),
        )?;
        let meta = Meta {
            next_template_id: meta.next_template_id.max(max_template as u64 + 1),
            ..meta
        };
        st.next_template_id = meta.next_template_id;
        st.next_receipt_seq = meta.next_receipt_seq;
        st.next_account_receipt_seq = meta.next_account_receipt_seq;
        st.last_distribution_ms = meta.last_distribution_ms;
        Ok((st, meta))
    }
}

// Mode B eHash (schema 15, amendment 54): the mint's records. Each write is one
// durable transaction made before the hub answers.
impl Store {
    fn blind_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<crate::ehash::BlindRow> {
        Ok(crate::ehash::BlindRow {
            seq: r.get(0)?,
            b: arr::<33>(r.get(1)?)?,
            keyset_day: r.get(2)?,
            amount: r.get::<_, i64>(3)?.max(0) as u64,
            c: arr::<33>(r.get(4)?)?,
            dleq_e: arr::<32>(r.get(5)?)?,
            dleq_s: arr::<32>(r.get(6)?)?,
            origin: key(r.get(7)?)?,
            output_idx: r.get(8)?,
            unix_ms: r.get::<_, i64>(9)?.max(0) as u64,
            listed: r.get(10)?,
        })
    }

    const BLIND_COLS: &'static str =
        "seq, b, keyset_day, amount, c, dleq_e, dleq_s, origin, output_idx, unix_ms, listed";

    fn spent_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<crate::ehash::SpentRow> {
        Ok(crate::ehash::SpentRow {
            seq: r.get(0)?,
            y: arr::<33>(r.get(1)?)?,
            keyset_day: r.get(2)?,
            amount: r.get::<_, i64>(3)?.max(0) as u64,
            origin: key(r.get(4)?)?,
            unix_ms: r.get::<_, i64>(5)?.max(0) as u64,
        })
    }

    fn issuance_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<crate::ehash::IssuanceRow> {
        let ids: String = r.get(5)?;
        let auth: String = r.get(6)?;
        let bad = |e: serde_json::Error| {
            rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
        };
        Ok(crate::ehash::IssuanceRow {
            seq: r.get(0)?,
            id: key(r.get(1)?)?,
            npub: key(r.get(2)?)?,
            keyset_day: r.get(3)?,
            sats: r.get::<_, i64>(4)?.max(0) as u64,
            ledger_entry_ids: serde_json::from_str(&ids).map_err(bad)?,
            auth_event: serde_json::from_str(&auth).map_err(bad)?,
            unix_ms: r.get::<_, i64>(7)?.max(0) as u64,
        })
    }

    const ISSUANCE_COLS: &'static str =
        "seq, id, npub, keyset_day, sats, ledger_entry_ids, auth_event, unix_ms";

    /// The blind signatures made for `origin`, in output order.
    pub fn ehash_blinded_of(&self, origin: &Key32) -> Result<Vec<crate::ehash::BlindRow>> {
        let mut q = self.conn.prepare_cached(&format!(
            "SELECT {} FROM ehash_blinded WHERE origin = ?1 ORDER BY output_idx",
            Self::BLIND_COLS
        ))?;
        let rows = q.query_map([blob(origin)], Self::blind_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Each of `bs`'s blind signature, if the hub made one.
    pub fn ehash_blinded(&self, bs: &[[u8; 33]]) -> Result<Vec<Option<crate::ehash::BlindRow>>> {
        let mut q = self.conn.prepare_cached(&format!(
            "SELECT {} FROM ehash_blinded WHERE b = ?1",
            Self::BLIND_COLS
        ))?;
        bs.iter()
            .map(|b| Ok(q.query_row([&b[..]], Self::blind_row).optional()?))
            .collect()
    }

    /// Each of `ys`'s burn, if it was burned.
    pub fn ehash_spent(&self, ys: &[[u8; 33]]) -> Result<Vec<Option<crate::ehash::SpentRow>>> {
        let mut q = self.conn.prepare_cached(
            "SELECT seq, y, keyset_day, amount, origin, unix_ms FROM ehash_spent WHERE y = ?1",
        )?;
        ys.iter()
            .map(|y| Ok(q.query_row([&y[..]], Self::spent_row).optional()?))
            .collect()
    }

    /// The issuance `id`.
    pub fn ehash_issuance(&self, id: &Key32) -> Result<Option<crate::ehash::IssuanceRow>> {
        Ok(self
            .conn
            .prepare_cached(&format!(
                "SELECT {} FROM ehash_issuances WHERE id = ?1",
                Self::ISSUANCE_COLS
            ))?
            .query_row([blob(id)], Self::issuance_row)
            .optional()?)
    }

    /// A miner's issuances after `after` (a `seq`), oldest first, at most `limit`.
    pub fn ehash_issuances_after(
        &self,
        npub: &Key32,
        after: i64,
        limit: usize,
    ) -> Result<Vec<crate::ehash::IssuanceRow>> {
        let mut q = self.conn.prepare_cached(&format!(
            "SELECT {} FROM ehash_issuances WHERE npub = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3",
            Self::ISSUANCE_COLS
        ))?;
        let rows = q.query_map(
            params![blob(npub), after, i64::try_from(limit).unwrap_or(i64::MAX)],
            Self::issuance_row,
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Every redemption's id.
    pub fn ehash_redemption_ids(&self) -> Result<Vec<Key32>> {
        let mut q = self
            .conn
            .prepare_cached("SELECT id FROM ehash_redemptions")?;
        let rows = q.query_map([], |r| key(r.get(0)?))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Each keyset day's rows summed: what was signed listed and unlisted, and burned.
    pub fn ehash_day_sums(&self) -> Result<BTreeMap<u32, crate::ehash::DaySums>> {
        let mut out: BTreeMap<u32, crate::ehash::DaySums> = BTreeMap::new();
        let mut q = self.conn.prepare_cached(
            "SELECT keyset_day, listed, IFNULL(SUM(amount), 0) FROM ehash_blinded
             GROUP BY keyset_day, listed",
        )?;
        let rows = q.query_map([], |r| {
            Ok((
                r.get::<_, u32>(0)?,
                r.get::<_, bool>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        for row in rows {
            let (day, listed, sats) = row?;
            let s = out.entry(day).or_default();
            let sats = sats.max(0) as u64;
            if listed {
                s.listed = s.listed.saturating_add(sats);
            } else {
                s.unlisted = s.unlisted.saturating_add(sats);
            }
        }
        let mut q = self.conn.prepare_cached(
            "SELECT keyset_day, IFNULL(SUM(amount), 0) FROM ehash_spent GROUP BY keyset_day",
        )?;
        let rows = q.query_map([], |r| Ok((r.get::<_, u32>(0)?, r.get::<_, i64>(1)?)))?;
        for row in rows {
            let (day, sats) = row?;
            out.entry(day).or_default().burned = sats.max(0) as u64;
        }
        Ok(out)
    }

    /// `/ehash/liabilities`' figures in one read transaction: the eHash account, and each
    /// keyset with the last `seq` of its `issued` and `spent` lists.
    pub fn ehash_liabilities_snapshot(&self) -> Result<crate::ehash::LiabilitiesSnapshot> {
        let tx = self.conn.unchecked_transaction()?;
        let balance: i64 = tx.query_row(
            "SELECT IFNULL(SUM(balance_sats), 0) FROM account_balances WHERE npub = ?1",
            [blob(&hubledger::ehash::ehash_account())],
            |r| r.get(0),
        )?;
        let mut q = tx.prepare_cached(
            "SELECT k.day, k.id, k.issued_sats, k.burned_sats,
               (SELECT IFNULL(MAX(seq), 0) FROM ehash_blinded b
                 WHERE b.keyset_day = k.day AND b.listed = 1),
               (SELECT IFNULL(MAX(seq), 0) FROM ehash_spent s WHERE s.keyset_day = k.day)
             FROM ehash_keysets k ORDER BY k.day",
        )?;
        let keysets = q
            .query_map([], |r| {
                Ok((
                    crate::ehash::KeysetRow {
                        day: r.get(0)?,
                        id: r.get(1)?,
                        issued_sats: r.get::<_, i64>(2)?.max(0) as u64,
                        burned_sats: r.get::<_, i64>(3)?.max(0) as u64,
                    },
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(q);
        tx.finish()?;
        Ok(crate::ehash::LiabilitiesSnapshot { balance, keysets })
    }

    /// A payout script no longer needed (a redemption paid).
    pub fn delete_pay_script(&mut self, npub: &Key32) -> Result<()> {
        self.conn
            .execute("DELETE FROM pay_scripts WHERE npub = ?1", [blob(npub)])?;
        Ok(())
    }

    /// Sats a miner has minted in all.
    pub fn ehash_minted_by(&self, npub: &Key32) -> Result<u64> {
        let s: i64 = self.conn.query_row(
            "SELECT IFNULL(SUM(sats), 0) FROM ehash_issuances WHERE npub = ?1",
            [blob(npub)],
            |r| r.get(0),
        )?;
        Ok(s.max(0) as u64)
    }

    /// The parts of entries `ids` debiting `npub`, per path: `(federation, upstream)`.
    pub fn entry_parts(&self, ids: &[i64], npub: &Key32) -> Result<(i64, i64)> {
        let mut q = self
            .conn
            .prepare_cached("SELECT path, sats FROM ledger_entries WHERE id = ?1 AND npub = ?2")?;
        let (mut f, mut u) = (0i64, 0i64);
        for id in ids {
            if let Some((path, sats)) = q
                .query_row(params![id, blob(npub)], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                })
                .optional()?
            {
                match path.as_str() {
                    "upstream" => u = u.saturating_sub(sats),
                    _ => f = f.saturating_sub(sats),
                }
            }
        }
        Ok((f, u))
    }

    /// An account's balance, both paths.
    pub fn account_balance(&self, npub: &Key32) -> Result<i64> {
        Ok(self.conn.query_row(
            "SELECT IFNULL(SUM(balance_sats), 0) FROM account_balances WHERE npub = ?1",
            [blob(npub)],
            |r| r.get(0),
        )?)
    }

    /// The redemption `id`.
    pub fn ehash_redemption(&self, id: &Key32) -> Result<Option<crate::ehash::RedemptionRow>> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT id, script, sats, unix_ms, queued_sats FROM ehash_redemptions
                 WHERE id = ?1",
            )?
            .query_row([blob(id)], |r| {
                let sats = r.get::<_, i64>(2)?.max(0) as u64;
                Ok(crate::ehash::RedemptionRow {
                    id: key(r.get(0)?)?,
                    script: r.get(1)?,
                    sats,
                    unix_ms: r.get::<_, i64>(3)?.max(0) as u64,
                    queued_sats: r
                        .get::<_, Option<i64>>(4)?
                        .map_or(sats, |q| q.max(0) as u64),
                })
            })
            .optional()?)
    }

    /// The transaction paying a redemption's account, as it stands (a fee bump moves the
    /// outputs to the bumping transaction), and its distribution's status.
    pub fn ehash_redemption_payment(&self, account: &Key32) -> Result<Option<(Key32, String)>> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT o.txid, d.status FROM distribution_outputs o
                   JOIN distributions d ON d.txid = o.txid
                 WHERE o.npub = ?1 AND d.status != 'replaced'
                 ORDER BY d.created_ms DESC, d.rowid DESC LIMIT 1",
            )?
            .query_row([blob(account)], |r| Ok((key(r.get(0)?)?, r.get(1)?)))
            .optional()?)
    }

    /// Every keyset the mint has had, oldest first.
    pub fn ehash_keysets(&self) -> Result<Vec<crate::ehash::KeysetRow>> {
        let mut q = self.conn.prepare_cached(
            "SELECT day, id, issued_sats, burned_sats FROM ehash_keysets ORDER BY day",
        )?;
        let rows = q.query_map([], |r| {
            Ok(crate::ehash::KeysetRow {
                day: r.get(0)?,
                id: r.get(1)?,
                issued_sats: r.get::<_, i64>(2)?.max(0) as u64,
                burned_sats: r.get::<_, i64>(3)?.max(0) as u64,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Day `day`'s keyset, `id`, from now on listed (its counters at zero).
    pub fn ehash_put_keyset(&mut self, day: u32, id: &str) -> Result<()> {
        self.durably(|tx| {
            tx.execute(
                "INSERT INTO ehash_keysets (day, id, issued_sats, burned_sats) VALUES (?1, ?2, 0, 0)
                 ON CONFLICT (day) DO NOTHING",
                params![day, id],
            )?;
            Ok(())
        })
    }

    /// What keyset `day` signed, after `after` (a `seq`), oldest first.
    pub fn ehash_issued_page(
        &self,
        day: u32,
        after: i64,
        limit: usize,
    ) -> Result<Vec<crate::ehash::BlindRow>> {
        let mut q = self.conn.prepare_cached(&format!(
            "SELECT {} FROM ehash_blinded WHERE keyset_day = ?1 AND seq > ?2 AND listed = 1
             ORDER BY seq LIMIT ?3",
            Self::BLIND_COLS
        ))?;
        let rows = q.query_map(params![day, after, limit as i64], Self::blind_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// What was burned of keyset `day`, after `after`, oldest first.
    pub fn ehash_spent_page(
        &self,
        day: u32,
        after: i64,
        limit: usize,
    ) -> Result<Vec<crate::ehash::SpentRow>> {
        let mut q = self.conn.prepare_cached(
            "SELECT seq, y, keyset_day, amount, origin, unix_ms FROM ehash_spent
             WHERE keyset_day = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3",
        )?;
        let rows = q.query_map(params![day, after, limit as i64], Self::spent_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The blinded messages of `outs` signed under another origin than theirs.
    fn ehash_check_outputs(tx: &Transaction<'_>, outs: &[crate::ehash::BlindRow]) -> Result<bool> {
        let mut q = tx.prepare_cached("SELECT 1 FROM ehash_blinded WHERE b = ?1")?;
        for o in outs {
            if q.exists([&o.b[..]])? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn ehash_insert_outputs(tx: &Transaction<'_>, outs: &[crate::ehash::BlindRow]) -> Result<()> {
        let mut ins = tx.prepare_cached(
            "INSERT INTO ehash_blinded (b, keyset_day, amount, c, dleq_e, dleq_s, origin,
               output_idx, unix_ms, listed) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )?;
        let mut count = tx.prepare_cached(
            "UPDATE ehash_keysets SET issued_sats = issued_sats + ?2 WHERE day = ?1",
        )?;
        for o in outs {
            ins.execute(params![
                &o.b[..],
                o.keyset_day,
                sats_i64(o.amount),
                &o.c[..],
                &o.dleq_e[..],
                &o.dleq_s[..],
                blob(&o.origin),
                o.output_idx,
                ms_i64(o.unix_ms),
                o.listed,
            ])?;
            if o.listed && count.execute(params![o.keyset_day, sats_i64(o.amount)])? != 1 {
                bail!(
                    "signed on keyset day {} the mint never listed",
                    o.keyset_day
                );
            }
        }
        Ok(())
    }

    /// Whether every one of `burns` is unspent.
    fn ehash_check_unspent(tx: &Transaction<'_>, burns: &[crate::ehash::Burn]) -> Result<bool> {
        let mut q = tx.prepare_cached("SELECT 1 FROM ehash_spent WHERE y = ?1")?;
        for b in burns {
            if q.exists([&b.y[..]])? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether every keyset of `burns` has issued at least what it will have burned.
    fn ehash_burns_covered(tx: &Transaction<'_>, burns: &[crate::ehash::Burn]) -> Result<bool> {
        let mut by_day: BTreeMap<u32, u64> = BTreeMap::new();
        for b in burns {
            let s = by_day.entry(b.keyset_day).or_default();
            *s = s.saturating_add(b.amount);
        }
        let mut q = tx
            .prepare_cached("SELECT issued_sats - burned_sats FROM ehash_keysets WHERE day = ?1")?;
        for (day, sats) in by_day {
            let left: Option<i64> = q.query_row([day], |r| r.get(0)).optional()?;
            if left.is_none_or(|l| l < sats_i64(sats)) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn ehash_insert_burns(
        tx: &Transaction<'_>,
        burns: &[crate::ehash::Burn],
        origin: &Key32,
        at_ms: u64,
    ) -> Result<()> {
        let mut ins = tx.prepare_cached(
            "INSERT INTO ehash_spent (y, keyset_day, amount, origin, unix_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        let mut count = tx.prepare_cached(
            "UPDATE ehash_keysets SET burned_sats = burned_sats + ?2 WHERE day = ?1",
        )?;
        for b in burns {
            ins.execute(params![
                &b.y[..],
                b.keyset_day,
                sats_i64(b.amount),
                blob(origin),
                ms_i64(at_ms)
            ])?;
            if count.execute(params![b.keyset_day, sats_i64(b.amount)])? != 1 {
                bail!(
                    "burned on keyset day {} the mint never listed",
                    b.keyset_day
                );
            }
        }
        Ok(())
    }

    /// A mint: the miner's entries moving its balance to the eHash account, the issuance
    /// and its signatures, durably. `Ok(Err(..))` when an output was signed before (the
    /// caller looked up the issuance itself first). The ids of the entries written.
    pub fn ehash_mint(
        &mut self,
        iss: &crate::ehash::IssuanceRow,
        outs: &[crate::ehash::BlindRow],
        entries: &[LedgerEntry],
    ) -> Result<std::result::Result<Vec<i64>, crate::ehash::Conflict>> {
        self.durably(|tx| {
            if !Self::ehash_check_outputs(tx, outs)? {
                return Ok(Err(crate::ehash::Conflict::OutputSigned));
            }
            let ids = Self::write_entries_ids(tx, entries)?;
            tx.execute(
                "INSERT INTO ehash_issuances (id, npub, keyset_day, sats, ledger_entry_ids,
                   auth_event, unix_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    blob(&iss.id),
                    blob(&iss.npub),
                    iss.keyset_day,
                    sats_i64(iss.sats),
                    serde_json::to_string(&ids)?,
                    serde_json::to_string(&iss.auth_event)?,
                    ms_i64(iss.unix_ms),
                ],
            )?;
            Self::ehash_insert_outputs(tx, outs)?;
            Ok(Ok(ids))
        })
    }

    /// A swap: its inputs burned, its outputs signed, durably; no ledger entry. With
    /// `cap`, no keyset burns past what it issued.
    pub fn ehash_swap(
        &mut self,
        origin: &Key32,
        burns: &[crate::ehash::Burn],
        outs: &[crate::ehash::BlindRow],
        at_ms: u64,
        cap: bool,
    ) -> Result<std::result::Result<(), crate::ehash::Conflict>> {
        self.durably(|tx| {
            if !Self::ehash_check_unspent(tx, burns)? {
                return Ok(Err(crate::ehash::Conflict::Spent));
            }
            if cap && !Self::ehash_burns_covered(tx, burns)? {
                return Ok(Err(crate::ehash::Conflict::Uncovered));
            }
            if !Self::ehash_check_outputs(tx, outs)? {
                return Ok(Err(crate::ehash::Conflict::OutputSigned));
            }
            Self::ehash_insert_burns(tx, burns, origin, at_ms)?;
            Self::ehash_insert_outputs(tx, outs)?;
            Ok(Ok(()))
        })
    }

    /// A redemption: its proofs burned, the eHash account debited and the redemption's
    /// own account credited with the redeemer's script to pay, durably. With `cap`, no
    /// keyset burns past what it issued.
    pub fn ehash_redeem(
        &mut self,
        r: &crate::ehash::RedemptionRow,
        burns: &[crate::ehash::Burn],
        entries: &[LedgerEntry],
        cap: bool,
    ) -> Result<std::result::Result<(), crate::ehash::Conflict>> {
        self.durably(|tx| {
            if !Self::ehash_check_unspent(tx, burns)? {
                return Ok(Err(crate::ehash::Conflict::Spent));
            }
            if cap && !Self::ehash_burns_covered(tx, burns)? {
                return Ok(Err(crate::ehash::Conflict::Uncovered));
            }
            // The eHash account pays the redemption: it holds at least its sats, in the
            // same transaction as the debit.
            let held: i64 = tx.query_row(
                "SELECT IFNULL(SUM(balance_sats), 0) FROM account_balances WHERE npub = ?1",
                [blob(&hubledger::ehash::ehash_account())],
                |row| row.get(0),
            )?;
            if cap && held < sats_i64(r.sats) {
                return Ok(Err(crate::ehash::Conflict::Uncovered));
            }
            Self::ehash_insert_burns(tx, burns, &r.id, r.unix_ms)?;
            Self::write_entries_ids(tx, entries)?;
            tx.execute(
                "INSERT INTO ehash_redemptions (id, script, sats, unix_ms, queued_sats)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    blob(&r.id),
                    r.script,
                    sats_i64(r.sats),
                    ms_i64(r.unix_ms),
                    sats_i64(r.queued_sats)
                ],
            )?;
            tx.execute(
                "INSERT INTO pay_scripts (npub, script) VALUES (?1, ?2)
                 ON CONFLICT (npub) DO UPDATE SET script = excluded.script",
                params![blob(&hubledger::ehash::redemption_account(&r.id)), r.script],
            )?;
            Ok(Ok(()))
        })
    }
}

fn arr<const N: usize>(b: Vec<u8>) -> rusqlite::Result<[u8; N]> {
    b.try_into().map_err(|v: Vec<u8>| {
        rusqlite::Error::FromSqlConversionFailure(
            v.len(),
            rusqlite::types::Type::Blob,
            format!("expected {N} bytes").into(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> Store {
        Store::open(None, "full", Key32([7; 32])).unwrap()
    }

    fn share(s: &mut Store, i: u64, ms: u64) -> Key32 {
        let mut ledger = ScoreLedger::new(hubledger::scoring::DEFAULT_ALPHA_FP, 32);
        ledger.credit(Key32([1; 32]), 1);
        share_on(s, Path::Federation, i, ms, &ledger, 1)
    }

    /// Share `i` by miner `[1; 32]` on `path`, with its receipt, crediting
    /// `ledger` (that path's).
    fn share_on(
        s: &mut Store,
        path: Path,
        i: u64,
        ms: u64,
        ledger: &ScoreLedger,
        next_snapshot_seq: u32,
    ) -> Key32 {
        let mut h = [0u8; 32];
        h[..8].copy_from_slice(&i.to_le_bytes());
        h[31] = path.byte();
        let hash = Key32(h);
        let wid = WorkerId {
            npub: Key32([1; 32]),
            name: "w".into(),
            path,
        };
        let w = ShareWrite {
            worker: &wid,
            job_id: 1,
            template_id: 1,
            version: 0x2000_0000,
            ntime: 0,
            nonce: i as u32,
            extranonce: &[0; 8],
            share_hash: hash,
            local_target: 0x1d00_ffff,
            weight: 1,
            snapshot_seq: (i / 10) as u32,
            meets_federation: false,
            meets_bitcoin: false,
            accepted_ms: ms,
        };
        let r = StoredReceipt {
            seq: i + 1,
            receipt: Receipt {
                hub_npub: Key32([7; 32]),
                path,
                miner_npub: Key32([1; 32]),
                share_hash: hash,
                local_target: 0x1d00_ffff,
                snapshot_seq: (i / 10) as u32,
                scale_gen: 0,
                d_fp_after: 1,
                stored_score_after: i as u128,
                total_stored_after: i as u128,
                unix_ms: ms,
                sig: [0; 64],
            },
        };
        s.record_share(&w, ledger, next_snapshot_seq, None, Some(&r), None)
            .unwrap();
        hash
    }

    #[test]
    fn hub_share_pruning_keeps_recent_ones_and_blocks() {
        let mut s = store();
        for i in 0..6u8 {
            let share = Key32([i + 1; 32]);
            s.put_hub_share(&HubShareRow {
                share_hash: share,
                snapshot_seq: 1 + u32::from(i) / 2,
                height: 100 + u32::from(i),
                sent_ms: 1_000 * u64::from(i),
                accepted: Some(i != 3),
                reason: None,
                block: i == 1,
            })
            .unwrap();
            s.put_hub_share_proof(&share, &[i; 80], &[i; 10], &[])
                .unwrap();
        }
        // In order, across a page boundary and only in range.
        let seqs = |p: Vec<HubShareRow>| p.iter().map(|r| r.share_hash.0[0]).collect::<Vec<_>>();
        assert_eq!(seqs(s.hub_shares_page(1, 2, 0, 3).unwrap()), [1, 2, 3]);
        assert_eq!(seqs(s.hub_shares_page(1, 2, 3, 3).unwrap()), [4]);
        // The same pages from a cursor, which skips nothing by walking it.
        let after = |a: u8, n| s.hub_shares_after(1, 2, &Key32([a; 32]), n).unwrap();
        assert_eq!(seqs(after(3, 3).unwrap()), [4]);
        assert_eq!(seqs(after(1, 2).unwrap()), [2, 3]);
        assert_eq!(seqs(after(4, 3).unwrap()), Vec::<u8>::new());
        assert!(after(9, 3).is_none(), "an unknown cursor");
        assert_eq!(s.first_hub_share_height().unwrap(), Some(100));

        // Three are old enough, and one of those was a block; a small batch stops early.
        let (n, next) = s.prune_hub_shares(3_000, None, 1).unwrap();
        assert_eq!((n, next.map(|at| at.0)), (1, Some(0)));
        assert_eq!(s.prune_hub_shares(3_000, next, 10).unwrap(), (1, None));
        assert_eq!(s.prune_hub_shares(3_000, None, 10).unwrap(), (0, None));
        assert!(s.hub_share(&Key32([1; 32])).unwrap().is_none());
        assert!(s.hub_share_proof(&Key32([1; 32])).unwrap().is_none());
        assert!(s.hub_share(&Key32([2; 32])).unwrap().is_some());
        assert!(s.hub_share_proof(&Key32([2; 32])).unwrap().is_some());
        assert!(s.hub_share_proof(&Key32([4; 32])).unwrap().is_some());
    }

    /// A backlog the share chain is yet to decide, longer than many pages, costs retention
    /// nothing, and what is behind it goes. Hub-shares still in `node_submits` though they have
    /// a verdict are passed over a page at a time. All go once they are settled.
    #[test]
    fn hub_share_pruning_is_bounded_behind_a_protected_backlog() {
        const PAGE: usize = 50;
        let mut s = store();
        let row = |n: u32, sent_ms, accepted| {
            let mut share_hash = Key32([0; 32]);
            share_hash.0[..4].copy_from_slice(&n.to_le_bytes());
            HubShareRow {
                share_hash,
                snapshot_seq: 1,
                height: 100,
                sent_ms,
                accepted,
                reason: None,
                block: false,
            }
        };
        let submit = |r: &HubShareRow| NodeSubmit {
            share_hash: r.share_hash,
            job_id: "1a".into(),
            extranonce2: vec![],
            ntime: 0,
            nonce: 0,
            version: 0,
            is_block: false,
            created_ms: r.sent_ms,
        };
        // The oldest 200 undecided, then 60 with a verdict and not settled, then 130 finalized:
        // of each of the last two, all sent in one millisecond, so pages end inside it.
        let undecided: Vec<_> = (0..200).map(|n| row(n, u64::from(n), None)).collect();
        for r in &undecided {
            s.put_node_submit(r, &submit(r)).unwrap();
        }
        s.settle_node_submits(&undecided).unwrap();
        let unsettled: Vec<_> = (200..260).map(|n| row(n, 1_000, Some(true))).collect();
        for r in &unsettled {
            s.put_node_submit(r, &submit(r)).unwrap();
        }
        for n in 260..390 {
            let r = row(n, 2_000, Some(n % 2 == 0));
            s.put_hub_share(&r).unwrap();
            s.put_hub_share_proof(&r.share_hash, &[0; 80], &[], &[])
                .unwrap();
        }
        // Kept by any pass: a block, and one not old enough.
        let block = HubShareRow {
            block: true,
            ..row(390, 1_500, Some(true))
        };
        s.put_hub_share(&block).unwrap();
        s.put_hub_share(&row(391, 3_000, Some(true))).unwrap();

        let pass = |s: &mut Store| {
            let (mut after, mut gone) = (None, vec![]);
            loop {
                let (n, next) = s.prune_hub_shares(3_000, after, PAGE).unwrap();
                gone.push(n);
                if next.is_none() {
                    return gone;
                }
                assert!(next > after, "{next:?} is not past {after:?}");
                after = next;
            }
        };
        // A page with nothing to delete does not end the pass, and no page starts over.
        assert_eq!(pass(&mut s), [0, 40, 50, 40]);
        assert_eq!(s.count("hub_shares").unwrap(), 262);
        assert_eq!(s.count("hub_share_proofs").unwrap(), 0);
        assert_eq!(s.count("node_submits").unwrap(), 260);
        for r in undecided.iter().chain(&unsettled) {
            assert!(s.hub_share(&r.share_hash).unwrap().is_some());
        }
        assert_eq!(pass(&mut s), [0, 0]);
        assert!(s.any_undecided_before(3_000).unwrap());
        assert!(!s.any_undecided_before(0).unwrap(), "none sent before 0");

        // Decided, all of them: the next pass takes them.
        let settled: Vec<_> = undecided
            .iter()
            .map(|r| HubShareRow {
                accepted: Some(true),
                ..r.clone()
            })
            .chain(unsettled.iter().cloned())
            .collect();
        s.settle_node_submits(&settled).unwrap();
        assert!(!s.any_undecided_before(3_000).unwrap());
        assert_eq!(pass(&mut s), [50, 50, 50, 50, 50, 10]);
        assert_eq!(s.count("hub_shares").unwrap(), 2);
        assert!(s.hub_share(&block.share_hash).unwrap().is_some());

        // Every one of these reads by an index, from where the last page ended.
        let plan = |sql: &str| {
            let mut q = s
                .conn
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap();
            let args = vec![0i64; q.parameter_count()];
            let rows = q
                .query_map(rusqlite::params_from_iter(args), |r| r.get::<_, String>(3))
                .unwrap();
            rows.map(|r| r.unwrap()).collect::<Vec<_>>().join("; ")
        };
        for (sql, by) in [
            (
                PRUNE_HUB_SHARES_PAGE[0],
                "hub_shares_prune_idx (sent_ms=? AND rowid>?)",
            ),
            (
                PRUNE_HUB_SHARES_PAGE[1],
                "hub_shares_prune_idx (sent_ms>? AND sent_ms<?)",
            ),
            (
                ANY_UNDECIDED_BEFORE,
                "node_submits_state (state=? AND created_ms<?)",
            ),
        ] {
            let plan = plan(sql);
            assert!(plan.contains(by), "{sql}: {plan}");
            assert!(!plan.contains("TEMP B-TREE"), "{sql}: {plan}");
        }
    }

    #[test]
    fn first_holding_finds_where_a_condition_starts() {
        let at = |start: i64| move |k: i64| -> Result<bool> { Ok(k >= start) };
        assert_eq!(first_holding(0, 100, at(37)).unwrap(), 37);
        assert_eq!(first_holding(0, 100, at(0)).unwrap(), 0);
        assert_eq!(first_holding(0, 100, at(100)).unwrap(), 100);
        assert_eq!(first_holding(5, 5, at(0)).unwrap(), 5);
    }

    /// A hub that has run for a day holds some 10 million shares, and these run hourly
    /// under the engine's lock. A scan of them held every miner up for 22 s in the
    /// 24-hour load test, on a hub with nothing on its upstream path to find.
    #[test]
    fn what_the_hourly_job_asks_does_not_scan_the_shares() {
        let s = store();
        let plan = |sql: &str, path: &str| -> String {
            let mut q = s
                .conn
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap();
            let rows = q.query_map([path], |r| r.get::<_, String>(3)).unwrap();
            rows.map(|r| r.unwrap()).collect::<Vec<_>>().join("; ")
        };
        for sql in [
            "SELECT accepted_ms FROM shares WHERE path = ?1 ORDER BY id DESC LIMIT 1 OFFSET 131072",
            "SELECT accepted_ms FROM shares WHERE path = ?1 ORDER BY id LIMIT 1",
        ] {
            let plan = plan(sql, "upstream");
            assert!(plan.contains("shares_path_id"), "{sql}: {plan}");
        }
        // V2 reads at most a batch by rowid and probes each reference by hash.
        for sql in [OLD_SHARES, DELETE_OLD_SHARES] {
            let mut st = s
                .conn
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap();
            let plan = st
                .query_map([0, 256], |r| r.get::<_, String>(3))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
                .join(" ");
            assert!(
                plan.contains("SEARCH shares USING INTEGER PRIMARY KEY"),
                "{plan}"
            );
            assert!(
                !plan.contains("SCAN ") && !plan.contains("TEMP B-TREE"),
                "{plan}"
            );
        }
        // MIN and MAX in one select read every row: SQLite only goes straight to the end of
        // an index for one of them. A prune asks for both on each step.
        for (sql, scans) in [
            ("SELECT MIN(id), MAX(id) FROM shares WHERE ?1 = ?1", true),
            (
                "SELECT (SELECT MIN(id) FROM shares), (SELECT MAX(id) FROM shares) WHERE ?1 = ?1",
                false,
            ),
        ] {
            let plan = plan(sql, "any");
            assert_eq!(plan.contains("SCAN shares USING"), scans, "{sql}: {plan}");
        }
    }

    /// A hub-share keeps its share past the prune of `shares`. The prune does not read
    /// it again, and it goes when the hub-share does.
    #[test]
    fn a_kept_share_goes_with_its_hub_share() {
        let mut s = store();
        s.init(&HubState::new(ScoreLedger::new(
            hubledger::scoring::DEFAULT_ALPHA_FP,
            32,
        )))
        .unwrap();
        let mut hashes = vec![];
        for i in 0..20 {
            hashes.push(share(&mut s, i, 1_000 + i * 10));
        }
        s.put_hub_share(&HubShareRow {
            share_hash: hashes[3],
            snapshot_seq: 0,
            height: 1,
            sent_ms: 50,
            accepted: Some(true),
            reason: None,
            block: false,
        })
        .unwrap();
        assert_eq!(s.prune_shares(1_100, 100).unwrap(), 9);
        assert_eq!(s.count("shares").unwrap(), 11);
        assert_eq!(s.prune_shares(1_100, 100).unwrap(), 0);
        assert_eq!(s.prune_hub_shares(100, None, 10).unwrap(), (1, None));
        assert_eq!(s.count("shares").unwrap(), 10);
    }

    /// How long a retention step holds the lock on a table of a day's shares and receipts:
    /// `HB_RETENTION_ROWS` of each, 10 million by default, in a file on the real disk.
    #[test]
    #[ignore = "writes gigabytes; run on the target disk, in release"]
    fn retention_steps_are_short_on_full_tables() {
        let rows: i64 = std::env::var("HB_RETENTION_ROWS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(10_000_000);
        let file = std::env::temp_dir().join(format!("hb-retention-{}.sqlite", std::process::id()));
        let mut s = Store::open(Some(file.to_str().unwrap()), "normal", Key32([7; 32])).unwrap();
        s.init(&HubState::new(ScoreLedger::new(
            hubledger::scoring::DEFAULT_ALPHA_FP,
            32,
        )))
        .unwrap();
        let started = std::time::Instant::now();
        // Only the writing is hurried: what is timed below runs as a hub's does.
        s.conn
            .execute_batch("PRAGMA synchronous = OFF; PRAGMA cache_size = -4000000")
            .unwrap();
        {
            let tx = s.conn.transaction().unwrap();
            {
                let mut shares = tx
                    .prepare(
                        "INSERT INTO shares (worker_id, path, job_id, template_id, version, ntime,
                           nonce, extranonce2, share_hash, local_target, weight, snapshot_seq,
                           meets_federation, meets_bitcoin, accepted_ms)
                         VALUES (1, 'federation', ?1, 1, 1, 1, 1, X'0000000000000000', ?2, 1, 1,
                           ?3, 0, 0, ?4)",
                    )
                    .unwrap();
                let mut receipts = tx
                    .prepare(
                        "INSERT INTO receipts (seq, share_hash, npub, path, snapshot_seq, scale_gen,
                           local_target, d_fp_after, stored_score_after, total_stored_after,
                           unix_ms, sig)
                         VALUES (?1, ?2, ?3, 'federation', ?4, 0, 1,
                           '18446744073709551616', '18446744073709551616', '18446744073709551616',
                           ?5, ?6)",
                    )
                    .unwrap();
                let sig = [7u8; 64];
                for i in 0..rows {
                    let mut hash = [0u8; 32];
                    hash[..8].copy_from_slice(&i.to_le_bytes());
                    let hash = hubledger::sha256(&hash);
                    let npub = [(i % 251) as u8; 32];
                    shares.execute(params![i, &hash[..], i / 3_000, i]).unwrap();
                    receipts
                        .execute(params![i + 1, &hash[..], &npub[..], i / 3_000, i, &sig[..]])
                        .unwrap();
                }
            }
            tx.commit().unwrap();
        }
        s.checkpoint().unwrap();
        s.conn
            .execute_batch("PRAGMA synchronous = NORMAL; PRAGMA cache_size = -2000")
            .unwrap();
        // The bulk write must be on the disk, or it is what the steps below are timing.
        std::fs::File::open(&file).unwrap().sync_all().unwrap();
        println!(
            "{rows} shares and receipts written in {:?}",
            started.elapsed()
        );

        let timed = |name: &str, f: &mut dyn FnMut()| -> std::time::Duration {
            let at = std::time::Instant::now();
            f();
            let took = at.elapsed();
            println!("{name}: {took:?}");
            took
        };
        // As the job did before: no index for it to use.
        s.conn.execute_batch("DROP INDEX shares_path_id").unwrap();
        timed("an empty path's age, by scanning", &mut || {
            s.share_time_at_depth(Path::Upstream, 131_072).unwrap();
        });
        s.conn
            .execute_batch("CREATE INDEX shares_path_id ON shares (path, id)")
            .unwrap();
        let mut worst = std::time::Duration::ZERO;
        worst = worst.max(timed("an empty path's age", &mut || {
            s.share_time_at_depth(Path::Upstream, 131_072).unwrap();
            s.oldest_share_ms(Path::Upstream).unwrap();
        }));
        worst = worst.max(timed("a full path's age", &mut || {
            s.share_time_at_depth(Path::Federation, 131_072).unwrap();
            s.oldest_share_ms(Path::Federation).unwrap();
        }));
        // A quarter of each table is due. A step's cost is its rows' index pages, so a run
        // of them, not the first alone, says what a hub pays hour after hour.
        const STEP: usize = 50;
        const STEPS: u32 = 400;
        let mut slowest = std::time::Duration::ZERO;
        let at = std::time::Instant::now();
        for _ in 0..STEPS {
            let step = std::time::Instant::now();
            assert_eq!(s.prune_shares(rows as u64 / 4, STEP).unwrap(), STEP);
            slowest = slowest.max(step.elapsed());
        }
        println!(
            "{STEP} shares a step: average {:?}, slowest {slowest:?}",
            at.elapsed() / STEPS
        );
        worst = worst.max(slowest);
        let below = (rows / 4 / 3_000) as u32;
        let mut slowest = std::time::Duration::ZERO;
        let at = std::time::Instant::now();
        for _ in 0..STEPS {
            let step = std::time::Instant::now();
            assert_eq!(s.prune_receipts(below, u64::MAX / 2, STEP).unwrap(), STEP);
            slowest = slowest.max(step.elapsed());
        }
        println!(
            "{STEP} receipts a step: average {:?}, slowest {slowest:?}",
            at.elapsed() / STEPS
        );
        worst = worst.max(slowest);
        drop(s);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", file.to_str().unwrap()));
        }
        assert!(
            worst < std::time::Duration::from_secs(2),
            "a step took {worst:?}"
        );
    }

    #[test]
    fn share_pruning_keeps_recent_and_hub_shares() {
        let mut s = store();
        s.init(&HubState::new(ScoreLedger::new(
            hubledger::scoring::DEFAULT_ALPHA_FP,
            32,
        )))
        .unwrap();
        let mut hashes = vec![];
        for i in 0..100 {
            hashes.push(share(&mut s, i, 1_000 + i * 10));
        }
        s.put_hub_share(&HubShareRow {
            share_hash: hashes[5],
            snapshot_seq: 0,
            height: 1,
            sent_ms: 0,
            accepted: Some(true),
            reason: None,
            block: false,
        })
        .unwrap();
        // cutoff at share 50: 0..50 expire except the hub-share
        let mut n = 0;
        loop {
            let (d, more) = s.prune_share_batch(1_500, 7).unwrap();
            n += d;
            if !more {
                break;
            }
        }
        assert_eq!(n, 49);
        assert_eq!(s.count("shares").unwrap(), 51);
        assert_eq!(
            s.count("receipts").unwrap(),
            100,
            "receipts are not pruned with shares"
        );
        assert_eq!(
            s.share_time_at_depth(Path::Federation, 0).unwrap(),
            Some(1_990)
        );
        assert_eq!(
            s.share_time_at_depth(Path::Federation, 49).unwrap(),
            Some(1_500)
        );
        assert_eq!(s.share_time_at_depth(Path::Federation, 51).unwrap(), None);
    }

    #[test]
    fn receipts_pruned_only_after_paying_block_matured() {
        let mut s = store();
        s.init(&HubState::new(ScoreLedger::new(
            hubledger::scoring::DEFAULT_ALPHA_FP,
            32,
        )))
        .unwrap();
        for i in 0..100 {
            share(&mut s, i, 1_000 + i);
        }
        let day = 86_400_000;
        assert_eq!(
            s.receipt_cutoff(10 * day, 1).unwrap(),
            None,
            "nothing paid yet"
        );
        // A block paid snapshot 5 (receipts with snapshot_seq < 5 are committed in it).
        let w = WindowPayoutRow {
            block_hash: Key32([9; 32]),
            height: 1,
            total_sats: 100,
            donation_sats: 0,
            received_ms: 2 * day,
            shares: vec![PaidShareRow {
                share_hash: Key32([8; 32]),
                snapshot_seq: 5,
                sats: 100,
            }],
        };
        s.put_window_payout(&w, &[], &[]).unwrap();
        assert_eq!(
            s.receipt_cutoff(2 * day + day - 1, 1).unwrap(),
            None,
            "not yet a day past maturity"
        );
        let (below, cut) = s.receipt_cutoff(3 * day, 1).unwrap().unwrap();
        assert_eq!(below, 5);
        let n = s.prune_receipts(below, cut, 1000).unwrap();
        assert_eq!(n, 50);
        assert_eq!(s.count("receipts").unwrap(), 50);
        let left = s
            .receipts_after(Path::Federation, &Key32([1; 32]), 0, 1)
            .unwrap();
        assert_eq!(left[0].receipt.snapshot_seq, 5);
        assert_eq!(s.count("window_payouts").unwrap(), 1);
    }

    /// A version-8 database gains `distributions.raw`, and what `sendmany` sent is followed
    /// as sent, with no transaction kept. One `bitcoind`'s wallet signed is recorded `built`,
    /// followed before the rest until it is sent, and then in its turn.
    #[test]
    fn v8_upgrades_and_a_built_distribution_goes_first() {
        let p = std::env::temp_dir().join(format!(
            "hb-store-v8-{}-{}.sqlite",
            std::process::id(),
            hubledger::util::now_ms()
        ));
        let path = p.to_string_lossy().into_owned();
        let hub = Key32([7; 32]);
        let fresh = || ScoreLedger::new(hubledger::scoring::DEFAULT_ALPHA_FP, 32);
        let distribution = |id: u8| Distribution {
            txid: Key32([id; 32]),
            created_ms: id as u64,
            outputs: vec![],
        };
        {
            let mut s = Store::open(Some(&path), "full", hub).unwrap();
            s.load(fresh()).unwrap();
            s.put_distribution(&distribution(1), &[], None, Meta::default())
                .unwrap();
            s.conn
                .execute_batch(
                    "UPDATE hub_meta SET value = '8' WHERE key = 'schema_version';
                     ALTER TABLE distributions DROP COLUMN raw;",
                )
                .unwrap();
        }
        let mut s = Store::open(Some(&path), "full", hub).unwrap();
        assert_eq!(
            Store::schema_version(&s.conn).unwrap(),
            Some(SCHEMA_VERSION)
        );
        assert!(!s.unsent_distribution().unwrap());
        let raw = [0xab; 4];
        s.put_distribution(
            &distribution(2),
            &[],
            Some(DistributionTx::Bitcoind(&raw)),
            Meta::default(),
        )
        .unwrap();
        assert!(s.unsent_distribution().unwrap());
        let pending = |s: &Store| {
            s.unconfirmed_distributions(10)
                .unwrap()
                .into_iter()
                .map(|d| (d.txid.0[0], d.sent, d.raw))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            pending(&s),
            vec![(2, false, Some(vec![0xab; 4])), (1, true, None)]
        );
        s.set_distribution_sent(&Key32([2; 32]), 3).unwrap();
        assert!(!s.unsent_distribution().unwrap());
        assert_eq!(
            pending(&s),
            vec![(1, true, None), (2, true, Some(vec![0xab; 4]))]
        );
        for x in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{x}"));
        }
    }

    /// With `synchronous = normal` a commit is not on disk until the WAL is synced, and a
    /// power cut can take it back. A payment's is synced before it is sent; every other
    /// commit keeps the cheaper setting.
    #[test]
    fn a_payment_is_committed_durably_and_nothing_else_pays_for_it() {
        let p = std::env::temp_dir().join(format!(
            "hb-store-durable-{}-{}.sqlite",
            std::process::id(),
            hubledger::util::now_ms()
        ));
        let path = p.to_string_lossy().into_owned();
        let mut s = Store::open(Some(&path), "normal", Key32([7; 32])).unwrap();
        s.load(ScoreLedger::new(hubledger::scoring::DEFAULT_ALPHA_FP, 32))
            .unwrap();
        assert_eq!(s.synchronous().unwrap(), 1);
        let during = s
            .durably(|tx| Ok(tx.query_row("PRAGMA synchronous", [], |r| r.get::<_, i64>(0))?))
            .unwrap();
        assert_eq!(during, 2, "full while a payment commits");
        assert_eq!(s.synchronous().unwrap(), 1, "normal again after it");
        // A payment that fails to write leaves the setting as it was too.
        assert!(s
            .durably(|tx| Ok(tx.execute("INSERT INTO no_such_table VALUES (1)", [])?))
            .is_err());
        assert_eq!(s.synchronous().unwrap(), 1);
        let d = Distribution {
            txid: Key32([1; 32]),
            created_ms: 1,
            outputs: vec![],
        };
        s.put_distribution(
            &d,
            &[],
            Some(DistributionTx::Bitcoind(&[1])),
            Meta::default(),
        )
        .unwrap();
        s.put_wallet_tx(&Key32([2; 32]), &[2], "sweep", 2, None)
            .unwrap();
        assert_eq!(s.synchronous().unwrap(), 1);
        drop(s);
        // Set to full, it stays full.
        let s = Store::open(Some(&path), "full", Key32([7; 32])).unwrap();
        assert_eq!(s.synchronous().unwrap(), 2);
        drop(s);
        for x in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{x}"));
        }
    }

    /// What public pages and a settlement ask under the engine's lock reads an index, not
    /// a table: a miner's payouts and entries, a block's entries, a day's upstream work
    /// (from the index alone), a day's pool shares.
    #[test]
    fn what_pages_and_settlements_ask_reads_an_index() {
        let s = store();
        let plan = |sql: &str| -> String {
            let mut q = s
                .conn
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap();
            let n = q.parameter_count();
            let args: Vec<i64> = vec![0; n];
            let rows = q
                .query_map(rusqlite::params_from_iter(args), |r| r.get::<_, String>(3))
                .unwrap();
            rows.map(|r| r.unwrap()).collect::<Vec<_>>().join("; ")
        };
        for (sql, index) in [
            (
                "SELECT o.txid, o.vout, o.sats, d.confirmed_height FROM distribution_outputs o
                   JOIN distributions d ON d.txid = o.txid WHERE o.npub = ?1",
                "distribution_outputs_npub",
            ),
            (
                "SELECT block_hash, path, SUM(sats) FROM ledger_entries
                 WHERE npub = ?1 AND block_hash IS NOT NULL GROUP BY block_hash, path",
                "entries_npub",
            ),
            (
                "SELECT npub, kind, SUM(sats) FROM ledger_entries
                 WHERE block_hash = ?1 AND path = 'federation' GROUP BY npub, kind",
                "entries_block",
            ),
            (
                "SELECT npub, local_target, COUNT(*) FROM receipts
                 WHERE path = 'upstream' AND unix_ms >= ?1 AND unix_ms < ?2
                 GROUP BY npub, local_target",
                "COVERING INDEX receipts_upstream_work",
            ),
            (
                "SELECT created_ms / 86400000 AS day, verdict, code, target, COUNT(*)
                 FROM pool_shares WHERE created_ms >= ?1 AND created_ms < ?2
                 GROUP BY day, verdict, code, target",
                "pool_shares_created",
            ),
            (
                "SELECT txid, raw, created_ms FROM wallet_txs
                 WHERE confirmed = 0 AND kind = 'consolidation' ORDER BY created_ms, rowid",
                "wallet_txs_unconfirmed",
            ),
        ] {
            let plan = plan(sql);
            assert!(plan.contains(index), "{sql}: {plan}");
        }
    }

    /// An address miner's binding has no event and reloads as public; a
    /// version-1 database opens as version 5 and a newer one is refused.
    #[test]
    fn address_binding_round_trips_and_v1_upgrades() {
        let p = std::env::temp_dir().join(format!(
            "hb-store-v1-{}-{}.sqlite",
            std::process::id(),
            hubledger::util::now_ms()
        ));
        let path = p.to_string_lossy().into_owned();
        let hub = Key32([7; 32]);
        let fresh = || ScoreLedger::new(hubledger::scoring::DEFAULT_ALPHA_FP, 32);
        {
            let mut s = Store::open(Some(&path), "full", hub).unwrap();
            s.load(fresh()).unwrap();
            s.conn
                .execute_batch(
                    "UPDATE hub_meta SET value = '1' WHERE key = 'schema_version';
                     ALTER TABLE snapshots DROP COLUMN version;
                     ALTER TABLE standalone_blocks DROP COLUMN path;
                     DELETE FROM ledger_state WHERE path = 'upstream';",
                )
                .unwrap();
        }
        let mut s = Store::open(Some(&path), "full", hub).unwrap();
        assert_eq!(
            Store::schema_version(&s.conn).unwrap(),
            Some(SCHEMA_VERSION)
        );
        let script = [&[0x51, 0x20][..], &[9; 32]].concat();
        let miner = hubledger::keys::address_miner_id(&script);
        let b = Binding {
            event_id: miner.hex(),
            payout_script: script.clone(),
            donation_bps: None,
            alias: None,
            public: true,
            created_at: 1_761_600_000,
            effective_block: 5,
            raw_event: None,
            payout_mode: Default::default(),
        };
        let st = BindingState {
            active: Some(b),
            pending: None,
        };
        let row = MinerRow {
            alias: None,
            first_seen_ms: 1,
            last_seen_ms: 1,
        };
        s.put_binding(
            &miner,
            st.active.as_ref().unwrap(),
            &st,
            &BTreeMap::new(),
            &row,
        )
        .unwrap();
        drop(s);
        let mut s = Store::open(Some(&path), "full", hub).unwrap();
        let (state, _) = s.load(fresh()).unwrap();
        let got = state.bindings[&miner].active.clone().unwrap();
        assert!(got.raw_event.is_none() && got.public);
        assert_eq!(got.payout_script, script);
        assert_eq!(got.event_id, miner.hex());
        assert!(state.miners.contains_key(&miner));
        let newer = (SCHEMA_VERSION + 1).to_string();
        s.conn
            .execute(
                "UPDATE hub_meta SET value = ?1 WHERE key = 'schema_version'",
                [&newer],
            )
            .unwrap();
        drop(s);
        let err = Store::open(Some(&path), "full", hub).err().unwrap();
        assert!(
            err.to_string().contains(&format!("schema version {newer}")),
            "{err}"
        );
        for x in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{x}"));
        }
    }

    /// A database of a newer build is refused before anything is run on it: no table made, no
    /// journal mode set, not a byte changed. Nor does looking at one change any of it.
    #[test]
    fn a_newer_database_is_refused_untouched() {
        let path = std::env::temp_dir().join(format!(
            "hb-store-newer-{}-{}.sqlite",
            std::process::id(),
            hubledger::util::now_ms()
        ));
        let path = path.to_str().unwrap().to_string();
        let hub = Key32([0x42; 32]);
        let fresh = || ScoreLedger::new(1u128 << 63, 40);
        {
            let mut s = Store::open(Some(&path), "full", hub).unwrap();
            s.load(fresh()).unwrap();
        }
        let bytes = || std::fs::read(&path).unwrap();
        let before = bytes();
        {
            let mut s = Store::open_inspect(&path, hub).unwrap();
            s.load(fresh()).unwrap();
            assert!(s.freeze("a dry run", true).is_err());
            assert!(s.conn.execute("DELETE FROM hub_meta", []).is_err());
        }
        assert!(before == bytes());
        assert!(Store::open_inspect(&path, Key32([1; 32])).is_err());
        assert!(Store::open_inspect(&format!("{path}.none"), hub).is_err());
        assert!(!std::path::Path::new(&format!("{path}.none")).exists());

        for (version, inspect) in [(SCHEMA_VERSION + 1, "schema version"), (15, "upgrades")] {
            {
                let c = Connection::open(&path).unwrap();
                c.execute_batch(&format!(
                    "PRAGMA journal_mode = DELETE;
                     DROP TABLE IF EXISTS pending_blocks;
                     UPDATE hub_meta SET value = '{version}' WHERE key = 'schema_version';"
                ))
                .unwrap();
            }
            let before = bytes();
            let err = Store::open_inspect(&path, hub).err().unwrap().to_string();
            assert!(err.contains(inspect), "{err}");
            assert!(before == bytes());
            if version > SCHEMA_VERSION {
                let err = Store::open(Some(&path), "full", hub).err().unwrap();
                assert!(err.to_string().contains("schema version"), "{err}");
                assert!(before == bytes(), "written to before it was refused");
                assert!(!std::path::Path::new(&format!("{path}-wal")).exists());
            }
        }
        for x in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{x}"));
        }
    }

    fn event_binding(id: u8, script: u8, created_at: u64) -> Binding {
        Binding {
            event_id: hex::encode([id; 32]),
            payout_script: [&[0x00, 0x14][..], &[script; 20]].concat(),
            donation_bps: None,
            alias: None,
            public: false,
            created_at,
            effective_block: 0,
            raw_event: None,
            payout_mode: Default::default(),
        }
    }

    /// Only the bindings a miner's state names are kept: a rebinding replaces its row,
    /// a pending one keeps the active one until it takes over, and rows an older build
    /// kept go at the next load. A key that never mined is forgotten whole.
    #[test]
    fn superseded_bindings_are_not_kept() {
        let mut s = store();
        let fresh = || ScoreLedger::new(hubledger::scoring::DEFAULT_ALPHA_FP, 32);
        s.load(fresh()).unwrap();
        let miner = Key32([3; 32]);
        let row = MinerRow {
            alias: Some("rig".into()),
            first_seen_ms: 1,
            last_seen_ms: 1,
        };
        let aliases = BTreeMap::from([("rig".to_string(), miner)]);
        let mut st = BindingState::default();
        for i in 1..=5u8 {
            let b = event_binding(i, 1, u64::from(i));
            st.active = Some(b.clone());
            s.put_binding(&miner, &b, &st, &aliases, &row).unwrap();
        }
        assert_eq!(s.count("bindings").unwrap(), 1);
        // A script change waits: both are kept, then the old one goes.
        let pending = event_binding(6, 2, 6);
        st.pending = Some(pending.clone());
        s.put_binding(&miner, &pending, &st, &aliases, &row)
            .unwrap();
        assert_eq!(s.count("bindings").unwrap(), 2);
        st.active = st.pending.take();
        s.put_binding_state(&miner, &st).unwrap();
        assert_eq!(s.count("bindings").unwrap(), 1);
        // Rows of an older build, which kept every binding, go at load.
        s.conn
            .execute(
                "INSERT INTO bindings (event_id, npub, payout_script, created_ms, effective_block,
                   raw_event) VALUES (?1, ?2, x'00', 0, 0, 'null')",
                params![vec![9u8; 32], blob(&miner)],
            )
            .unwrap();
        let (state, _) = s.load(fresh()).unwrap();
        assert_eq!(s.count("bindings").unwrap(), 1);
        let active = state.bindings[&miner].active.as_ref().unwrap();
        assert_eq!(active.event_id, hex::encode([6; 32]));
        s.delete_binding(&miner).unwrap();
        for t in ["bindings", "binding_state", "aliases", "miners"] {
            assert_eq!(s.count(t).unwrap(), 0, "{t}");
        }
    }

    /// Each relay's binding cursor is its own; one written before there was one per
    /// relay is where each starts.
    #[test]
    fn relay_binding_cursors_are_per_relay() {
        let mut s = store();
        s.put_meta("relay_bindings_since", "500".into()).unwrap();
        assert_eq!(s.relay_bindings_since("wss://a").unwrap(), 500);
        s.put_relay_bindings_since("wss://a", 400).unwrap();
        assert_eq!(s.relay_bindings_since("wss://a").unwrap(), 400);
        s.put_relay_bindings_since("wss://a", 300).unwrap();
        assert_eq!(
            s.relay_bindings_since("wss://a").unwrap(),
            400,
            "never back"
        );
        s.put_relay_bindings_since("wss://b", 900).unwrap();
        assert_eq!(s.relay_bindings_since("wss://a").unwrap(), 400);
        assert_eq!(s.relay_bindings_since("wss://b").unwrap(), 900);
    }

    /// The API's reader sees what the hub committed, and cannot write.
    #[test]
    fn a_reader_reads_the_writers_commits() {
        let p = std::env::temp_dir().join(format!(
            "hb-store-reader-{}-{}.sqlite",
            std::process::id(),
            hubledger::util::now_ms()
        ));
        let path = p.to_string_lossy().into_owned();
        let hub = Key32([7; 32]);
        let mut s = Store::open(Some(&path), "normal", hub).unwrap();
        let r = Store::open_reader(&path, hub).unwrap();
        let row = HubShareRow {
            share_hash: Key32([1; 32]),
            snapshot_seq: 1,
            height: 100,
            sent_ms: 1,
            accepted: Some(true),
            reason: None,
            block: false,
        };
        s.put_hub_share(&row).unwrap();
        let got = r.hub_shares_page(0, 10, 0, 10).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].share_hash, row.share_hash);
        assert!(r.conn.execute("DELETE FROM hub_shares", []).is_err());
        drop((r, s));
        for x in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{x}"));
        }
    }

    /// A database file of the test's own, removed when it is dropped.
    struct TempDb(String);

    impl TempDb {
        fn new(name: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "hb-store-{name}-{}-{}.sqlite",
                std::process::id(),
                hubledger::util::now_ms()
            ));
            Self(p.to_string_lossy().into_owned())
        }
    }

    impl Drop for TempDb {
        fn drop(&mut self) {
            for x in ["", "-wal", "-shm", ".lock"] {
                let _ = std::fs::remove_file(format!("{}{x}", self.0));
            }
        }
    }

    /// With `synchronous = normal`, whatever a coinbase commits to, a miner is owed or was paid,
    /// a block is owed for, and what an operator reconciled is synced as it commits: a power cut
    /// takes none of it back.
    #[test]
    fn every_commitment_and_money_write_is_durable_with_synchronous_normal() {
        let db = TempDb::new("durably");
        let mut s = Store::open(Some(&db.0), "normal", Key32([7; 32])).unwrap();
        let ledger = ScoreLedger::new(hubledger::scoring::DEFAULT_ALPHA_FP, 32);
        let mut lazy: Vec<&str> = Vec::new();
        let mut last = DURABLE_COMMITS.with(|c| c.get());
        let mut check = |what: &'static str| {
            let now = DURABLE_COMMITS.with(|c| c.get());
            if now == last {
                lazy.push(what);
            }
            last = now;
        };
        let k = |n: u8| Key32([n; 32]);

        s.load(ledger.clone()).unwrap();
        check("init");
        s.put_snapshot(&snapshot(1, None), &ledger, 2, Meta::default())
            .unwrap();
        check("put_snapshot");
        s.set_snapshot_referenced(Path::Federation, 1, &k(1))
            .unwrap();
        check("set_snapshot_referenced");
        let b = StandaloneBlock {
            block_hash: k(2),
            height: 5,
            value: 50,
            snapshot_seq: 1,
            paid: false,
            path: Path::Federation,
        };
        s.put_standalone_block(&b).unwrap();
        check("put_standalone_block");
        let w = WindowPayoutRow {
            block_hash: k(2),
            height: 5,
            total_sats: 50,
            donation_sats: 0,
            received_ms: 1,
            shares: Vec::new(),
        };
        s.put_window_payout(&w, &[], &[]).unwrap();
        check("put_window_payout");
        s.redo_window_payout(&k(2), &[], &[], &[]).unwrap();
        check("redo_window_payout");
        let pending = PendingBlockRow {
            block_hash: k(3),
            prev_hash: k(4),
            height: 6,
            path: Path::Federation,
            job_id: 1,
            snapshot_seq: 1,
            raw_block: vec![1],
            dispatches: String::new(),
            submit_only: false,
            released: false,
            created_ms: 1,
        };
        s.put_pending_blocks(&[pending]).unwrap();
        check("put_pending_blocks");
        s.pending_block_released(&k(3), 2).unwrap();
        check("pending_block_released");
        s.finish_pending_block(&k(3), PendingBlockState::Accepted, None, 3)
            .unwrap();
        check("finish_pending_block");

        let d = Distribution {
            txid: k(5),
            created_ms: 1,
            outputs: vec![],
        };
        s.put_distribution(
            &d,
            &[],
            Some(DistributionTx::Bitcoind(&[1])),
            Meta::default(),
        )
        .unwrap();
        check("put_distribution");
        s.set_distribution_sent(&k(5), 2).unwrap();
        check("set_distribution_sent");
        s.set_distribution_mined(&k(5), Some(7)).unwrap();
        check("set_distribution_mined");
        s.payment_height(&k(5), &k(5), 8).unwrap();
        check("payment_height");
        s.payment_final(&k(5)).unwrap();
        check("payment_final");
        s.recredit_replaced_payment(&k(5), 3).unwrap();
        check("recredit_replaced_payment");
        s.put_wallet_tx(&k(6), &[2], "sweep", 2, None).unwrap();
        check("put_wallet_tx");
        s.set_wallet_tx_confirmed(&k(6), Some(9)).unwrap();
        check("set_wallet_tx_confirmed");
        s.put_anchor_script(&[0x51]).unwrap();
        check("put_anchor_script");
        s.put_reconciled_height(9).unwrap();
        check("put_reconciled_height");

        let key = hubledger::SigningKey::from_seed("store-durably");
        let ev = Event::new_signed(&key, 1383, vec![], "{}".into(), 100);
        s.put_terms(1, 100, &ev).unwrap();
        check("put_terms");
        let rate = DayRate {
            day: 1,
            source: RateSource::Previous,
            from_day: 0,
            blocks: 0,
            first_height: None,
            last_height: Some(9),
            subsidy_sats: 0,
            fees_sats: 0,
            reward_sats: 1,
            bits: 0x1d00_ffff,
        };
        s.settle_upstream_day(&rate, &[], &[], &[], 2).unwrap();
        check("settle_upstream_day");
        s.put_upstream_payments(&[], &[], 6, None).unwrap();
        check("put_upstream_payments");
        s.rewind_upstream_payments(5, None).unwrap();
        check("rewind_upstream_payments");
        s.put_fedwatch_position(5, None).unwrap();
        check("put_fedwatch_position");
        s.put_fedwatch_undecided(&[]).unwrap();
        check("put_fedwatch_undecided");
        let f = s.open_fallback(1, "node gone").unwrap();
        check("open_fallback");
        s.add_fallback_snapshot(f, 1).unwrap();
        check("add_fallback_snapshot");
        s.close_fallback(Some(f), 2).unwrap();
        check("close_fallback");

        assert!(lazy.is_empty(), "not synced: {lazy:?}");
        assert_eq!(s.synchronous().unwrap(), 1, "every share's stays cheap");
    }

    /// A transfer the wallet follows no longer, its coins spent by another, is in no block: it is
    /// not taken for a confirmed one, nor is a payment to miners of the same id.
    #[test]
    fn a_wallet_transaction_given_up_is_not_recorded_as_confirmed() {
        let mut s = store();
        let d = Distribution {
            txid: Key32([5; 32]),
            created_ms: 1,
            outputs: vec![],
        };
        s.put_distribution(&d, &[], Some(DistributionTx::Wallet(&[1])), Meta::default())
            .unwrap();
        s.set_wallet_tx_confirmed(&d.txid, None).unwrap();
        let (status, height): (String, Option<u32>) = s
            .conn
            .query_row(
                "SELECT status, confirmed_height FROM distributions",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((&status[..], height), ("broadcast", None));

        // The first anchor, given up: the hub is to make another, not to wait for this one.
        let init = Key32([6; 32]);
        s.put_wallet_tx(&init, &[2], "anchor_init", 2, None)
            .unwrap();
        s.set_wallet_tx_confirmed(&init, None).unwrap();
        assert!(s.wallet_txs_of("anchor_init").unwrap().is_empty());
        assert!(s.unconfirmed_wallet_txs().unwrap().is_empty());
    }

    /// The API's reader reads this build's schema or nothing: columns of another build's would be
    /// misread, and it opens no database it would have to create.
    #[test]
    fn a_reader_refuses_a_database_of_another_schema() {
        let db = TempDb::new("reader-schema");
        let hub = Key32([7; 32]);
        assert!(Store::open_reader(&db.0, hub).is_err(), "made one");
        assert!(!std::path::Path::new(&db.0).exists());
        for version in [SCHEMA_VERSION + 1, SCHEMA_VERSION - 1] {
            let s = Store::open(Some(&db.0), "full", hub).unwrap();
            assert!(Store::open_reader(&db.0, hub).is_ok());
            s.conn
                .execute(
                    "UPDATE hub_meta SET value = ?1 WHERE key = 'schema_version'",
                    [version.to_string()],
                )
                .unwrap();
            let err = Store::open_reader(&db.0, hub).err().expect("opened");
            assert!(err.to_string().contains("schema version"), "{err}");
            s.conn
                .execute(
                    "UPDATE hub_meta SET value = ?1 WHERE key = 'schema_version'",
                    [SCHEMA_VERSION.to_string()],
                )
                .unwrap();
        }
        // Read-only by its file, not only by a setting that could be turned off again.
        let r = Store::open_reader(&db.0, hub).unwrap();
        r.conn.execute_batch("PRAGMA query_only = 0").unwrap();
        assert!(r.conn.execute("DELETE FROM hub_meta", []).is_err());
    }

    /// `hb-hub reconcile --dry-run` beside a running hub reads one state of its database: what
    /// the hub commits meanwhile is in none of it, rather than in some.
    #[test]
    fn an_inspection_reads_one_state_of_the_database() {
        let db = TempDb::new("inspect");
        let hub = Key32([7; 32]);
        let mut s = Store::open(Some(&db.0), "full", hub).unwrap();
        s.load(ScoreLedger::new(hubledger::scoring::DEFAULT_ALPHA_FP, 32))
            .unwrap();
        s.put_reconciled_height(5).unwrap();
        let seen = Store::open_inspect(&db.0, hub).unwrap();
        s.put_reconciled_height(6).unwrap();
        s.put_wallet_tx(&Key32([1; 32]), &[2], "sweep", 2, None)
            .unwrap();
        assert_eq!(seen.reconciled_height().unwrap(), Some(5));
        assert!(seen.unconfirmed_wallet_txs().unwrap().is_empty());
        drop(seen);
        let seen = Store::open_inspect(&db.0, hub).unwrap();
        assert_eq!(seen.reconciled_height().unwrap(), Some(6));
    }

    /// Two processes, or a hub and a command that rewrites its database, never run on one.
    #[test]
    fn a_locked_database_is_not_locked_again() {
        let db = TempDb::new("lock");
        let held = lock_database(&db.0).unwrap();
        let err = lock_database(&db.0).expect_err("locked twice");
        assert!(err.to_string().contains("another hb-hub"), "{err}");
        drop(held);
        lock_database(&db.0).unwrap();
    }

    fn snapshot(seq: u32, rates: Option<[u16; 2]>) -> StoredSnapshot {
        let mut leaves: Vec<hubledger::LedgerLeaf> = (0..2u8)
            .map(|i| hubledger::LedgerLeaf {
                miner_npub: Key32([i + 1; 32]),
                payout_script: vec![0x00, 0x14, i, 2, 3],
                stored_score: 1_000 * (i as u128 + 1),
                donation_bps: rates.map(|r| r[i as usize]),
            })
            .collect();
        let (_, root) = hubledger::merkle::build(&mut leaves);
        StoredSnapshot {
            header: SnapshotHeader {
                clock: None,
                hub_npub: Key32([7; 32]),
                path: Path::Federation,
                snapshot_seq: seq,
                scale_gen: 0,
                d_at_snapshot: 1 << 64,
                total_stored: 3_000,
                leaf_count: 2,
                tree_root: Key32(root),
                donation_bps_committed: 100,
                taken_at_ms: seq as u64,
                version: if rates.is_some() {
                    hubledger::SNAPSHOT_V2
                } else {
                    hubledger::SNAPSHOT_V1
                },
            },
            leaves,
            template_id: seq as u64,
            referenced_by: Some(Key32([seq as u8; 32])),
        }
    }

    /// Amendment 15: a version-2 database (no `snapshots.version`) upgrades to
    /// version 5 with its snapshots read as version 1: same header bytes, so
    /// the same `hub_ledger_root` as the one stored and committed, and leaves
    /// with no rate. Version-2 snapshots stored after the upgrade keep theirs.
    #[test]
    fn version_1_snapshots_survive_the_upgrade() {
        let p = std::env::temp_dir().join(format!(
            "hb-store-v2-{}-{}.sqlite",
            std::process::id(),
            hubledger::util::now_ms()
        ));
        let path = p.to_string_lossy().into_owned();
        let hub = Key32([7; 32]);
        let ledger = ScoreLedger::new(hubledger::scoring::DEFAULT_ALPHA_FP, 32);
        let old = snapshot(1, None);
        {
            let mut s = Store::open(Some(&path), "full", hub).unwrap();
            s.load(ledger.clone()).unwrap();
            s.put_snapshot(&old, &ledger, 2, Meta::default()).unwrap();
            // What a schema-2 database holds: no version column, version-1 leaves.
            s.conn
                .execute_batch(
                    "UPDATE hub_meta SET value = '2' WHERE key = 'schema_version';
                     ALTER TABLE snapshots DROP COLUMN version;
                     ALTER TABLE standalone_blocks DROP COLUMN path;",
                )
                .unwrap();
        }
        let mut s = Store::open(Some(&path), "full", hub).unwrap();
        assert_eq!(
            Store::schema_version(&s.conn).unwrap(),
            Some(SCHEMA_VERSION)
        );
        let got = s.snapshot(Path::Federation, 1).unwrap().unwrap();
        assert_eq!(got.header, old.header);
        assert_eq!(got.leaves, old.leaves);
        assert_eq!(got.header.version, hubledger::SNAPSHOT_V1);
        assert!(got.leaves.iter().all(|l| l.donation_bps.is_none()));
        let stored_root: Vec<u8> = s
            .conn
            .query_row(
                "SELECT hub_ledger_root FROM snapshots WHERE snapshot_seq = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stored_root, got.header.hub_ledger_root().to_vec());
        let hashes: Vec<_> = got.leaves.iter().map(|l| l.hash()).collect();
        assert_eq!(hubledger::merkle::root(&hashes), got.header.tree_root.0);

        let new = snapshot(2, Some([250, 0]));
        s.put_snapshot(&new, &ledger, 3, Meta::default()).unwrap();
        drop(s);
        let s = Store::open(Some(&path), "full", hub).unwrap();
        let got = s.snapshot(Path::Federation, 2).unwrap().unwrap();
        assert_eq!(got.header, new.header);
        assert_eq!(got.leaves, new.leaves);
        assert_eq!(
            s.snapshot(Path::Federation, 1).unwrap().unwrap().header,
            old.header
        );
        drop(s);
        for x in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{x}"));
        }
    }

    #[test]
    fn snapshot_pruning_keeps_referenced_live_and_newest() {
        let mut s = store();
        let ledger = ScoreLedger::new(hubledger::scoring::DEFAULT_ALPHA_FP, 32);
        s.init(&HubState::new(ledger.clone())).unwrap();
        for seq in 1..=10u32 {
            let snap = StoredSnapshot {
                header: SnapshotHeader {
                    clock: None,
                    hub_npub: Key32([7; 32]),
                    path: Path::Federation,
                    snapshot_seq: seq,
                    scale_gen: 0,
                    d_at_snapshot: 1,
                    total_stored: 0,
                    leaf_count: 0,
                    tree_root: Key32([0; 32]),
                    donation_bps_committed: 0,
                    taken_at_ms: seq as u64,
                    version: hubledger::SNAPSHOT_V2,
                },
                leaves: vec![],
                template_id: seq as u64,
                referenced_by: None,
            };
            s.put_snapshot(&snap, &ledger, seq + 1, Meta::default())
                .unwrap();
        }
        s.set_snapshot_referenced(Path::Federation, 2, &Key32([3; 32]))
            .unwrap();
        // templates 8.. are live; snapshot 10 is newest
        // A step takes no more than it is given, and the next carries on.
        assert_eq!(s.prune_snapshots(Path::Federation, 8, &[10], 2).unwrap(), 2);
        let n = s.prune_snapshots(Path::Federation, 8, &[10], 100).unwrap();
        assert_eq!(n, 4); // of 1,3,4,5,6,7
        assert!(s
            .snapshot(Path::Federation, 2)
            .unwrap()
            .unwrap()
            .referenced_by
            .is_some());
        assert!(s.snapshot(Path::Federation, 3).unwrap().is_none());
        assert!(s.snapshot(Path::Federation, 8).unwrap().is_some());
        let n = s
            .prune_snapshots(Path::Federation, 100, &[10], 100)
            .unwrap();
        assert_eq!(n, 2); // 8, 9
        assert!(s.snapshot(Path::Federation, 10).unwrap().is_some());
        assert!(s.snapshot(Path::Federation, 2).unwrap().is_some());
    }

    /// An empty snapshot of `path` with sequence `seq`, taken at `taken_at_ms`.
    fn bare_snapshot(path: Path, seq: u32, taken_at_ms: u64) -> StoredSnapshot {
        StoredSnapshot {
            header: SnapshotHeader {
                clock: None,
                hub_npub: Key32([7; 32]),
                path,
                snapshot_seq: seq,
                scale_gen: 0,
                d_at_snapshot: 1,
                total_stored: 0,
                leaf_count: 0,
                tree_root: Key32([0; 32]),
                donation_bps_committed: 0,
                taken_at_ms,
                version: hubledger::SNAPSHOT_V2,
            },
            leaves: vec![],
            template_id: seq as u64,
            referenced_by: None,
        }
    }

    /// TDR 06 §5.1: each path's ledger, snapshot sequence, rescales,
    /// receipts, workers, entries and blocks are stored apart and reload apart,
    /// the same snapshot number naming two snapshots.
    #[test]
    fn per_path_ledgers_round_trip() {
        let p = std::env::temp_dir().join(format!(
            "hb-store-paths-{}-{}.sqlite",
            std::process::id(),
            hubledger::util::now_ms()
        ));
        let path = p.to_string_lossy().into_owned();
        let hub = Key32([7; 32]);
        let fresh =
            || ScoreLedger::new(hubledger::scoring::DEFAULT_ALPHA_FP, 32).with_work_clock(7);
        let miner = Key32([1; 32]);
        let mut fed = fresh();
        let mut up = fresh();
        {
            let mut s = Store::open(Some(&path), "full", hub).unwrap();
            let (st, _) = s.load(fresh()).unwrap();
            assert_eq!(st.upstream.next_snapshot_seq, 1);
            fed.credit(miner, 10);
            share_on(&mut s, Path::Federation, 1, 1_000, &fed, 2);
            up.credit(miner, 3);
            up.credit(Key32([2; 32]), 5);
            share_on(&mut s, Path::Upstream, 2, 1_001, &up, 4);
            // Snapshot 1 on each path: two rows, two headers.
            s.put_snapshot(
                &bare_snapshot(Path::Federation, 1, 10),
                &fed,
                2,
                Meta::default(),
            )
            .unwrap();
            s.put_snapshot(
                &bare_snapshot(Path::Upstream, 1, 20),
                &up,
                4,
                Meta::default(),
            )
            .unwrap();
            // An upstream rescale, written with a share as the engine does.
            let ev = Rescale {
                hub_npub: hub,
                path: Path::Upstream,
                scale_gen_old: 0,
                scale_gen_new: 1,
                factor_fp: 1 << 60,
                at_snapshot_seq: 4,
                sig: [0; 64],
            };
            let wid = WorkerId {
                npub: miner,
                name: "w".into(),
                path: Path::Upstream,
            };
            let w = ShareWrite {
                worker: &wid,
                job_id: 2,
                template_id: 2,
                version: 0x2000_0000,
                ntime: 0,
                nonce: 99,
                extranonce: &[1; 8],
                share_hash: Key32([9; 32]),
                local_target: 0x1d00_ffff,
                weight: 1,
                snapshot_seq: 3,
                meets_federation: false,
                meets_bitcoin: false,
                accepted_ms: 1_002,
            };
            s.record_share(&w, &up, 4, Some(&ev), None, None).unwrap();
            let entry = |path, sats| LedgerEntry {
                npub: miner,
                path,
                kind: EntryKind::Credit,
                sats,
                block_hash: None,
                snapshot_seq: None,
                txid: None,
                created_ms: 5,
                period_day: None,
            };
            let d = Distribution {
                txid: Key32([4; 32]),
                created_ms: 6,
                outputs: vec![],
            };
            s.put_distribution(
                &d,
                &[entry(Path::Federation, 700), entry(Path::Upstream, 300)],
                None,
                Meta::default(),
            )
            .unwrap();
            s.put_standalone_block(&StandaloneBlock {
                block_hash: Key32([5; 32]),
                height: 9,
                value: 1_000,
                snapshot_seq: 1,
                paid: false,
                path: Path::Upstream,
            })
            .unwrap();
            s.set_snapshot_referenced(Path::Upstream, 1, &Key32([5; 32]))
                .unwrap();
        }
        let mut s = Store::open(Some(&path), "full", hub).unwrap();
        let (st, _) = s.load(fresh()).unwrap();
        assert_eq!(st.federation.ledger.clock, fed.clock);
        assert_eq!(st.upstream.ledger.clock, up.clock);
        assert_eq!(st.federation.next_snapshot_seq, 2);
        assert_eq!(st.upstream.next_snapshot_seq, 4);
        assert_eq!(st.federation.ledger.stored(&miner), fed.stored(&miner));
        assert_eq!(st.federation.ledger.total_stored, fed.total_stored);
        assert_eq!(st.upstream.ledger.stored(&miner), up.stored(&miner));
        assert_eq!(
            st.upstream.ledger.stored(&Key32([2; 32])),
            up.stored(&Key32([2; 32]))
        );
        assert_eq!(st.federation.ledger.stored(&Key32([2; 32])), 0);
        assert_eq!(st.upstream.ledger.total_stored, up.total_stored);
        assert!(st.federation.rescales.is_empty());
        assert_eq!(st.upstream.rescales.len(), 1);
        assert_eq!(st.upstream.rescales[0].path, Path::Upstream);
        let f1 = s.snapshot(Path::Federation, 1).unwrap().unwrap();
        let u1 = s.snapshot(Path::Upstream, 1).unwrap().unwrap();
        assert_eq!(
            (f1.header.path, f1.header.taken_at_ms),
            (Path::Federation, 10)
        );
        assert_eq!(
            (u1.header.path, u1.header.taken_at_ms),
            (Path::Upstream, 20)
        );
        assert_eq!(u1.referenced_by, Some(Key32([5; 32])));
        assert!(f1.referenced_by.is_none());
        let heads = s.snapshot_headers(Path::Upstream, 0, 10).unwrap();
        assert_eq!(heads.len(), 1);
        assert_eq!(heads[0].0, u1.header);
        let fr = s.receipts_after(Path::Federation, &miner, 0, 10).unwrap();
        let ur = s.receipts_after(Path::Upstream, &miner, 0, 10).unwrap();
        assert_eq!(fr.len(), 1);
        assert_eq!(ur.len(), 1);
        assert_eq!(fr[0].receipt.path, Path::Federation);
        assert_eq!(ur[0].receipt.path, Path::Upstream);
        assert_eq!(
            s.receipts_recent(Path::Upstream, &miner, 10).unwrap().len(),
            1
        );
        let paths: Vec<Path> = st.workers.keys().map(|w| w.path).collect();
        assert_eq!(paths, vec![Path::Federation, Path::Upstream]);
        assert_eq!(st.path_balance(&miner, Path::Federation), 700);
        assert_eq!(st.path_balance(&miner, Path::Upstream), 300);
        assert_eq!(st.balance(&miner), 1_000);
        assert_eq!(st.standalone_blocks[0].path, Path::Upstream);
        drop(s);
        for x in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{x}"));
        }
    }

    /// Schema 5: a pool share's row follows its verdicts, the day counts
    /// group them, and an outage is opened, routed, closed and found by any
    /// window it overlaps. A schema-4 database gains both tables on open.
    #[test]
    fn pool_shares_and_outages() {
        let p = std::env::temp_dir().join(format!(
            "hb-store-v4-{}-{}.sqlite",
            std::process::id(),
            hubledger::util::now_ms()
        ));
        let path = p.to_string_lossy().into_owned();
        let hub = Key32([7; 32]);
        let fresh = || ScoreLedger::new(hubledger::scoring::DEFAULT_ALPHA_FP, 32);
        {
            let mut s = Store::open(Some(&path), "full", hub).unwrap();
            s.load(fresh()).unwrap();
            s.conn
                .execute_batch(
                    "UPDATE hub_meta SET value = '4' WHERE key = 'schema_version';
                     DROP TABLE pool_shares; DROP TABLE upstream_outages;
                     ALTER TABLE ledger_entries DROP COLUMN period_day;",
                )
                .unwrap();
        }
        let mut s = Store::open(Some(&path), "full", hub).unwrap();
        assert_eq!(
            Store::schema_version(&s.conn).unwrap(),
            Some(SCHEMA_VERSION)
        );
        let day = 20_000u64 * DAY_MS as u64;
        let mut row = PoolShareRow {
            share_hash: Key32([1; 32]),
            job_id: 9,
            pool_job_id: 3,
            channel_id: 1,
            target: 0x1e00_ffff,
            seq: None,
            verdict: PoolVerdict::Pending,
            code: None,
            ack_seq: None,
            block: false,
            created_ms: day + 5,
            updated_ms: day + 5,
            pool: None,
        };
        s.put_pool_share(&row).unwrap();
        row.seq = Some(4);
        row.verdict = PoolVerdict::Submitted;
        s.put_pool_share(&row).unwrap();
        row.verdict = PoolVerdict::Accepted;
        row.ack_seq = Some(6);
        row.updated_ms = day + 9;
        s.put_pool_share(&row).unwrap();
        let rejected = PoolShareRow {
            share_hash: Key32([2; 32]),
            seq: Some(5),
            verdict: PoolVerdict::Rejected,
            code: Some("stale-share".into()),
            created_ms: day + DAY_MS as u64 + 1,
            ..row.clone()
        };
        s.put_pool_share(&rejected).unwrap();
        assert_eq!(
            s.pool_shares(day, day + 2 * DAY_MS as u64, 10).unwrap(),
            vec![row.clone(), rejected.clone()]
        );
        assert_eq!(s.pool_shares(day, day + 1, 10).unwrap(), vec![]);
        let counts = s.pool_share_counts(0, u64::MAX).unwrap();
        assert_eq!(
            counts,
            vec![
                PoolShareCount {
                    day: 20_000,
                    verdict: PoolVerdict::Accepted,
                    code: None,
                    target: 0x1e00_ffff,
                    count: 1,
                    pool: None,
                },
                PoolShareCount {
                    day: 20_001,
                    verdict: PoolVerdict::Rejected,
                    code: Some("stale-share".into()),
                    target: 0x1e00_ffff,
                    count: 1,
                    pool: None,
                },
            ]
        );
        let id = s
            .open_outage(day + 100, "pool connection: refused")
            .unwrap();
        s.set_outage_routed(id, day + 700).unwrap();
        let open = s.outages(day + 800, day + 900).unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!((open[0].routed_ms, open[0].end_ms), (Some(day + 700), None));
        assert_eq!(s.close_outage(Some(id), day + 1000).unwrap(), 1);
        assert_eq!(s.close_outage(Some(id), day + 2000).unwrap(), 0);
        let id2 = s.open_outage(day + 5000, "declare: timeout").unwrap();
        assert_eq!(s.close_outage(None, day + 6000).unwrap(), 1);
        assert!(s.outages(day + 1001, day + 4999).unwrap().is_empty());
        let all = s.outages(0, u64::MAX).unwrap();
        assert_eq!(all.iter().map(|o| o.id).collect::<Vec<_>>(), vec![id, id2]);
        assert_eq!(all[1].end_ms, Some(day + 6000));
        assert_eq!(all[0].reason, "pool connection: refused");
        drop(s);
        for x in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{x}"));
        }
    }

    /// Version 19 adds `node_submits` and `sv1_submits` to a file of any version before it, in
    /// place: what it holds stays, and the hub-shares of a hub that stops go on from there. A
    /// version 20 is refused.
    #[test]
    fn schema_19_adds_the_unanswered_submits_in_place() {
        let db = TempDb::new("v19");
        let hub = Key32([7; 32]);
        let open = || Store::open(Some(&db.0), "full", hub);
        let row = |n: u8, accepted| HubShareRow {
            share_hash: Key32([n; 32]),
            snapshot_seq: 1,
            height: 100 + u32::from(n),
            sent_ms: 1_000 + u64::from(n),
            accepted,
            reason: None,
            block: false,
        };
        open().unwrap().put_hub_share(&row(1, Some(true))).unwrap();
        // One an older build stopped before it had an answer for: the share chain is to decide it.
        open().unwrap().put_hub_share(&row(6, None)).unwrap();
        for version in 1..19 {
            let s = open().unwrap();
            s.conn
                .execute_batch(&format!(
                    "DROP TABLE node_submits; DROP TABLE sv1_submits;
                     UPDATE hub_meta SET value = '{version}' WHERE key = 'schema_version';"
                ))
                .unwrap();
            drop(s);
            let s = open().unwrap_or_else(|e| panic!("from version {version}: {e:#}"));
            assert_eq!(Store::schema_version(&s.conn).unwrap(), Some(19));
            assert_eq!(s.count("node_submits").unwrap(), 1);
            let (undecided, _) = s.undecided_hub_shares(None, 10).unwrap();
            assert_eq!(undecided[0].share_hash, Key32([6; 32]));
            assert_eq!(s.count("sv1_submits").unwrap(), 0);
            let kept = s.hub_share(&Key32([1; 32])).unwrap().unwrap();
            assert_eq!((kept.accepted, kept.height), (Some(true), 101));
        }

        // A version-19 file from before `sv1_submits` named accounts, and `node_submits` counted.
        let s = open().unwrap();
        s.conn
            .execute_batch(
                "ALTER TABLE sv1_submits DROP COLUMN account_id;
                 ALTER TABLE sv1_submits DROP COLUMN epoch;
                 ALTER TABLE node_submits DROP COLUMN sends;",
            )
            .unwrap();
        drop(s);

        // An unanswered hub-share, and a block an SV1 pool did not answer for, over a restart.
        let submit = NodeSubmit {
            share_hash: Key32([2; 32]),
            job_id: "1a".into(),
            extranonce2: vec![2; 8],
            ntime: u32::MAX,
            nonce: u32::MAX,
            version: 0x3fff_e000,
            is_block: false,
            created_ms: 1_002,
        };
        let pool = PoolShareRow {
            share_hash: Key32([3; 32]),
            job_id: 1,
            pool_job_id: 1,
            channel_id: 0,
            target: 0x207f_ffff,
            seq: None,
            verdict: PoolVerdict::Pending,
            code: None,
            ack_seq: None,
            block: true,
            created_ms: 5,
            updated_ms: 5,
            pool: Some("p".into()),
        };
        let share = sv1_link::Sv1Share {
            pool_job_id: "9f".into(),
            short_job_id: None,
            job_ntime: 1,
            // A bit under the mask set already: the miner cleared it, and set another.
            job_version: 0x2000_4000,
            miner_en1: [1; 4],
            miner_en2: [2; 4],
            en2_pad_len: 4,
            ntime: 2,
            nonce: 3,
            version: 0x2000_2000,
            job_version_mask: 0x1fff_e000,
        };
        {
            let mut s = open().unwrap();
            s.put_node_submit(&row(2, None), &submit).unwrap();
            assert_eq!(s.queued_node_submits().unwrap()[0].2, 0);
            for _ in 0..2 {
                s.node_submits_sent(&[submit.share_hash]).unwrap();
            }
            s.put_sv1_block(&pool, 4, &share).unwrap();
            let (en2, bits): (Vec<u8>, u32) = s
                .conn
                .query_row(
                    "SELECT extranonce2, version_bits FROM sv1_submits",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(en2, [1, 1, 1, 1, 2, 2, 2, 2, 0, 0, 0, 0]);
            assert_eq!(bits, 0x6000);
            let account = Key32([9; 32]);
            s.put_account_sv1_block(&Key32([4; 32]), (&account, 7), 5, &share, 6)
                .unwrap();
            s.put_account_sv1_block(&Key32([5; 32]), (&account, 7), 5, &share, 6)
                .unwrap();
            s.finish_account_sv1_blocks(&[Key32([5; 32])]).unwrap();
            let of = |session: i64| -> (String, i64) {
                let sql = "SELECT account_id, epoch FROM sv1_submits WHERE session = ?1";
                let row = |r: &rusqlite::Row<'_>| Ok((r.get(0)?, r.get(1)?));
                s.conn.query_row(sql, [session], row).unwrap()
            };
            assert_eq!(of(4), (String::new(), 0));
            assert_eq!(of(5), (account.hex(), 7));
            assert_eq!(s.count("sv1_submits").unwrap(), 2);
        }
        let mut s = open().unwrap();
        let queued = s.queued_node_submits().unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!((&queued[0].1, queued[0].2), (&submit, 2));
        assert_eq!(queued[0].0.accepted, None);
        assert_eq!(s.count("sv1_submits").unwrap(), 0);
        let closed = &s.pool_shares(0, 10, 10).unwrap()[0];
        assert_eq!(closed.verdict, PoolVerdict::Unconfirmed);
        assert_eq!(closed.code.as_deref(), Some("hub-restart"));
        // Retention takes the hub-share with a verdict, and the others once they have theirs.
        assert_eq!(s.prune_hub_shares(2_000, None, 10).unwrap(), (1, None));
        assert_eq!(s.count("node_submits").unwrap(), 2);
        assert!(s.any_undecided_before(2_000).unwrap());
        assert_eq!(s.first_hub_share_height().unwrap(), Some(102));
        s.settle_node_submits(&[row(2, Some(false)), row(6, Some(true))])
            .unwrap();
        assert_eq!(s.prune_hub_shares(2_000, None, 10).unwrap(), (2, None));
        assert_eq!(s.count("hub_shares").unwrap(), 0);

        s.conn
            .execute_batch("UPDATE hub_meta SET value = '20' WHERE key = 'schema_version';")
            .unwrap();
        drop(s);
        let err = open().err().unwrap().to_string();
        assert!(err.contains("schema version 20"), "{err}");
    }

    /// What version 18 (6141071) left of a hub that stopped: hub-shares written as refused until
    /// the node answered, for the share chain to decide now, and shares its pool never answered
    /// for, which none ever will. What had its answer keeps it.
    #[test]
    fn schema_19_takes_up_what_version_18_left_unanswered() {
        let db = TempDb::new("v18-left");
        let hub = Key32([7; 32]);
        let open = || Store::open(Some(&db.0), "full", hub).unwrap();
        let s = open();
        s.conn
            .execute_batch(
                "DROP TABLE node_submits; DROP TABLE sv1_submits;
                 UPDATE hub_meta SET value = '18' WHERE key = 'schema_version';",
            )
            .unwrap();
        let unanswered = Some("no answer from the node before a restart");
        let lost = Some("node lost: connection closed");
        for (n, accepted, reason, block) in [
            (1u8, Some(false), unanswered, false),
            (2, Some(false), unanswered, true),
            (3, Some(false), Some("low difficulty"), false),
            (4, Some(true), None, false),
            (5, Some(false), lost, false),
            (6, Some(false), lost, true),
            (7, Some(false), Some("the node lost: it"), false),
        ] {
            let hash = [n; 32];
            s.conn
                .execute(
                    "INSERT INTO hub_shares
                       (share_hash, snapshot_seq, height, sent_ms, acked, accepted, reason, block_hash)
                     VALUES (?1, 1, ?2, ?3, 0, ?4, ?5, ?6)",
                    params![hash, 100 + n, 1_000 + i64::from(n), accepted, reason, block.then_some(hash)],
                )
                .unwrap();
        }
        for (n, verdict) in [(1u8, "pending"), (2, "submitted"), (3, "accepted")] {
            s.conn
                .execute(
                    "INSERT INTO pool_shares
                       (share_hash, job_id, pool_job_id, channel_id, target, verdict, block,
                        created_ms, updated_ms, pool)
                     VALUES (?1, 1, 1, 0, 545259519, ?2, 1, ?3, ?3, 'p')",
                    params![[n; 32], verdict, n],
                )
                .unwrap();
        }
        drop(s);

        // Taken up once, and again by nothing.
        for _ in 0..2 {
            let s = open();
            assert_eq!(Store::schema_version(&s.conn).unwrap(), Some(19));
            let (undecided, _) = s.undecided_hub_shares(None, 10).unwrap();
            let hashes: Vec<Key32> = undecided.iter().map(|r| r.share_hash).collect();
            assert_eq!(hashes, [1, 2, 5, 6].map(|n| Key32([n; 32])));
            assert!(undecided.iter().all(|r| r.accepted.is_none()));
            assert_eq!(s.first_hub_share_height().unwrap(), Some(101));
            assert!(s.queued_node_submits().unwrap().is_empty());
            let accepted = |n: u8| s.hub_share(&Key32([n; 32])).unwrap().unwrap().accepted;
            assert_eq!((accepted(3), accepted(4)), (Some(false), Some(true)));
            assert_eq!(accepted(7), Some(false));

            let rows = s.pool_shares(0, 10, 10).unwrap();
            assert_eq!(rows.len(), 3);
            for r in rows {
                let answered = r.share_hash == Key32([3; 32]);
                let want = if answered {
                    (PoolVerdict::Accepted, None)
                } else {
                    (PoolVerdict::Unconfirmed, Some("hub-restart"))
                };
                assert_eq!((r.verdict, r.code.as_deref()), want, "{:?}", r.share_hash);
            }
        }
    }

    #[test]
    fn schema_17_separates_public_splits_without_losing_work() {
        let path = std::env::temp_dir().join(format!(
            "hb-store-v17-{}-{}.sqlite",
            std::process::id(),
            hubledger::util::now_ms()
        ));
        let file = path.to_str().unwrap();
        let hub = Key32([7; 32]);
        {
            let s = Store::open(Some(file), "full", hub).unwrap();
            s.conn.execute_batch("UPDATE hub_meta SET value='17' WHERE key='schema_version';
            DROP TABLE route_groups;
            CREATE TABLE route_groups(day INTEGER,miner BLOB,account BLOB,split TEXT,fed TEXT,up TEXT,PRIMARY KEY(day,miner,account));
            INSERT INTO route_groups VALUES(5,zeroblob(32),x'','0','67108864','0');").unwrap();
        }
        {
            let s = Store::open(Some(file), "full", hub).unwrap();
            s.conn
                .execute(
                    "INSERT INTO route_groups VALUES (5,zeroblob(32),x'','50','0','67108864','50')",
                    [],
                )
                .unwrap();
            assert_eq!(
                s.conn
                    .query_row("SELECT fed FROM route_groups WHERE scope='0'", [], |r| {
                        r.get::<_, String>(0)
                    })
                    .unwrap(),
                "67108864"
            );
            assert_eq!(s.count("route_groups").unwrap(), 2);
        }
        std::fs::remove_file(path).unwrap();
    }

    /// A schema-3 database (no `standalone_blocks.path`, no upstream ledger
    /// row, receipts indexed without the path) opens as version 5: its blocks
    /// are federation, and it gains an empty upstream ledger that takes shares.
    #[test]
    fn schema_3_upgrades_with_an_empty_upstream_ledger() {
        let p = std::env::temp_dir().join(format!(
            "hb-store-v3-{}-{}.sqlite",
            std::process::id(),
            hubledger::util::now_ms()
        ));
        let path = p.to_string_lossy().into_owned();
        let hub = Key32([7; 32]);
        let fresh = || ScoreLedger::new(hubledger::scoring::DEFAULT_ALPHA_FP, 32);
        {
            let mut s = Store::open(Some(&path), "full", hub).unwrap();
            s.load(fresh()).unwrap();
            share(&mut s, 1, 1_000);
            s.put_standalone_block(&StandaloneBlock {
                block_hash: Key32([5; 32]),
                height: 9,
                value: 1_000,
                snapshot_seq: 1,
                paid: false,
                path: Path::Federation,
            })
            .unwrap();
            s.conn
                .execute_batch(
                    "UPDATE hub_meta SET value = '3' WHERE key = 'schema_version';
                     ALTER TABLE standalone_blocks DROP COLUMN path;
                     DELETE FROM ledger_state WHERE path = 'upstream';
                     DROP INDEX receipts_npub_path_seq;
                     CREATE INDEX receipts_npub_seq ON receipts (npub, seq);",
                )
                .unwrap();
        }
        let mut s = Store::open(Some(&path), "full", hub).unwrap();
        assert_eq!(
            Store::schema_version(&s.conn).unwrap(),
            Some(SCHEMA_VERSION)
        );
        let index = |name: &str| -> bool {
            s.conn
                .query_row(
                    "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type = 'index' AND name = ?1",
                    [name],
                    |r| r.get(0),
                )
                .unwrap()
        };
        assert!(!index("receipts_npub_seq") && index("receipts_npub_path_seq"));
        let (st, _) = s
            .load(
                ScoreLedger::new(hubledger::scoring::DEFAULT_ALPHA_V2_FP, 32)
                    .with_work_clock(hubledger::scoring::Q_WORK),
            )
            .unwrap();
        assert!(st.upstream.ledger.clock.is_none());
        assert_eq!(st.upstream.ledger.alpha_fp, st.federation.ledger.alpha_fp);

        assert_eq!(st.standalone_blocks[0].path, Path::Federation);
        assert_eq!(st.upstream.next_snapshot_seq, 1);
        assert_eq!(st.upstream.ledger.total_stored, 0);
        assert!(st.federation.ledger.total_stored > 0);
        // The upstream row exists now, so an upstream share is persisted.
        let mut up = fresh();
        up.credit(Key32([1; 32]), 1);
        share_on(&mut s, Path::Upstream, 2, 1_001, &up, 1);
        let (st, _) = s.load(fresh()).unwrap();
        assert_eq!(st.upstream.ledger.total_stored, up.total_stored);
        drop(s);
        for x in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{x}"));
        }
    }

    /// TDR 06 §5.1: on the upstream path retention keeps the snapshot that
    /// closed each UTC day, besides live, referenced and newest ones; each
    /// path's prune leaves the other's snapshots alone.
    #[test]
    fn upstream_pruning_keeps_each_days_close() {
        let mut s = store();
        let ledger = ScoreLedger::new(hubledger::scoring::DEFAULT_ALPHA_FP, 32);
        s.init(&HubState::new(ledger.clone())).unwrap();
        let day = DAY_MS as u64;
        // Upstream 1..=3 on day 10, 4..=5 on day 11, 6..=8 on day 12;
        // federation 1..=8 alongside, same numbers.
        let days = [10, 10, 10, 11, 11, 12, 12, 12];
        for (i, d) in days.iter().enumerate() {
            let seq = i as u32 + 1;
            let at = d * day + seq as u64;
            for path in [Path::Federation, Path::Upstream] {
                s.put_snapshot(
                    &bare_snapshot(path, seq, at),
                    &ledger,
                    seq + 1,
                    Meta::default(),
                )
                .unwrap();
            }
        }
        s.set_snapshot_referenced(Path::Upstream, 1, &Key32([3; 32]))
            .unwrap();
        // Templates 8.. are live; snapshot 8 is newest.
        // 2 and 4 are not their day's last (3 and 5 are); 6 and 7 are not
        // day 12's, which so far is 8, the newest. One at a time keeps the same ones.
        for _ in 0..4 {
            assert_eq!(s.prune_snapshots(Path::Upstream, 8, &[8], 1).unwrap(), 1);
        }
        assert_eq!(s.prune_snapshots(Path::Upstream, 8, &[8], 1).unwrap(), 0);
        let kept = |s: &Store, path| -> Vec<u32> {
            (1..=8)
                .filter(|q| s.snapshot(path, *q).unwrap().is_some())
                .collect()
        };
        assert_eq!(kept(&s, Path::Upstream), vec![1, 3, 5, 8]);
        assert_eq!(kept(&s, Path::Federation), (1..=8).collect::<Vec<_>>());
        // The federation path keeps no day's close, only its live, referenced
        // and newest snapshots, and its prune leaves the upstream path's alone.
        let n = s.prune_snapshots(Path::Federation, 8, &[8], 100).unwrap();
        assert_eq!(n, 7);
        assert_eq!(kept(&s, Path::Federation), vec![8]);
        assert_eq!(kept(&s, Path::Upstream), vec![1, 3, 5, 8]);
    }

    /// Receipt retention follows federation payouts, so it never deletes an
    /// upstream receipt, whatever its snapshot number.
    #[test]
    fn receipt_pruning_leaves_upstream_receipts() {
        let mut s = store();
        let ledger = ScoreLedger::new(hubledger::scoring::DEFAULT_ALPHA_FP, 32);
        s.init(&HubState::new(ledger.clone())).unwrap();
        for i in 0..40 {
            let path = if i % 2 == 0 {
                Path::Federation
            } else {
                Path::Upstream
            };
            share_on(&mut s, path, i, 1_000 + i, &ledger, 1);
        }
        let n = s.prune_receipts(10, u64::MAX / 2, 1000).unwrap();
        // All 20 federation receipts commit snapshots below 10.
        assert_eq!(n, 20);
        let miner = Key32([1; 32]);
        assert!(s
            .receipts_after(Path::Federation, &miner, 0, 100)
            .unwrap()
            .is_empty());
        assert_eq!(
            s.receipts_after(Path::Upstream, &miner, 0, 100)
                .unwrap()
                .len(),
            20
        );
    }

    /// Schema 6 (TDR 06 step 5): a schema-5 database gains the FPPS tables
    /// and `ledger_entries.period_day`; the terms chain, a settled day (rate,
    /// obligations, entries by day, payout scripts), the pool's payments and
    /// the chain scan's position round-trip; a rewind forgets payments above
    /// a height; upstream receipts are pruned by time, federation ones never.
    #[test]
    fn schema_6_upstream_accounting_round_trips() {
        let p = std::env::temp_dir().join(format!(
            "hb-store-v5-{}-{}.sqlite",
            std::process::id(),
            hubledger::util::now_ms()
        ));
        let path = p.to_string_lossy().into_owned();
        let hub = Key32([7; 32]);
        let fresh = || ScoreLedger::new(hubledger::scoring::DEFAULT_ALPHA_FP, 32);
        let old_entry = LedgerEntry {
            npub: Key32([1; 32]),
            path: Path::Federation,
            kind: EntryKind::Credit,
            sats: 10,
            block_hash: None,
            snapshot_seq: None,
            txid: None,
            created_ms: 1,
            period_day: None,
        };
        {
            let mut s = Store::open(Some(&path), "full", hub).unwrap();
            s.load(fresh()).unwrap();
            s.conn
                .execute_batch(
                    "UPDATE hub_meta SET value = '5' WHERE key = 'schema_version';
                     DROP TABLE upstream_terms; DROP TABLE upstream_rates;
                     DROP TABLE upstream_days; DROP TABLE upstream_payments;
                     ALTER TABLE ledger_entries DROP COLUMN period_day;",
                )
                .unwrap();
            s.conn
                .execute(
                    "INSERT INTO ledger_entries (npub, path, kind, sats, created_ms)
                     VALUES (?1, 'federation', 'credit', 10, 1)",
                    [&[1u8; 32][..]],
                )
                .unwrap();
        }
        let mut s = Store::open(Some(&path), "full", hub).unwrap();
        assert_eq!(
            Store::schema_version(&s.conn).unwrap(),
            Some(SCHEMA_VERSION)
        );
        let (st, _) = s.load(fresh()).unwrap();
        assert_eq!(st.ledger_entries.len(), 1);
        assert_eq!(st.ledger_entries[0].period_day, old_entry.period_day);

        // The terms chain.
        let key = hubledger::SigningKey::from_seed("store-terms");
        let ev = hubledger::nostr::Event::new_signed(&key, 1383, vec![], "{}".into(), 100);
        s.put_terms(1, 100, &ev).unwrap();
        assert!(s.put_terms(1, 200, &ev).is_err(), "one row per version");
        assert_eq!(s.terms().unwrap(), vec![ev]);

        // Upstream receipts by time, and the snapshot that closed a day.
        let ledger = fresh();
        let day = 20_000u64;
        let at = day * DAY_MS as u64;
        for i in 0..6 {
            let path = if i % 2 == 0 {
                Path::Upstream
            } else {
                Path::Federation
            };
            share_on(&mut s, path, i, at + i * 1_000, &ledger, 1);
        }
        let ups = s.upstream_receipts(at, at + DAY_MS as u64).unwrap();
        assert_eq!(
            ups.iter().map(|r| r.1).collect::<Vec<_>>(),
            vec![at, at + 2_000, at + 4_000]
        );
        assert_eq!(ups[0].2, 0x1d00_ffff);
        assert_eq!(
            s.upstream_work(at, at + DAY_MS as u64).unwrap(),
            vec![(Key32([1; 32]), 0x1d00_ffff, 3)]
        );
        assert!(s
            .upstream_work(at + 4_001, at + DAY_MS as u64)
            .unwrap()
            .is_empty());
        assert!(s
            .upstream_receipts(at + 4_001, at + DAY_MS as u64)
            .unwrap()
            .is_empty());
        for (seq, ms) in [(1, at - 5), (2, at + 10), (3, at + DAY_MS as u64 + 1)] {
            s.put_snapshot(
                &bare_snapshot(Path::Upstream, seq, ms),
                &ledger,
                seq + 1,
                Meta::default(),
            )
            .unwrap();
        }
        assert_eq!(
            s.snapshot_before(Path::Upstream, at + DAY_MS as u64)
                .unwrap(),
            Some(2)
        );
        assert_eq!(s.snapshot_before(Path::Upstream, at).unwrap(), Some(1));
        assert_eq!(s.snapshot_before(Path::Federation, at).unwrap(), None);

        // A settled day.
        let rate = DayRate {
            day,
            source: RateSource::Previous,
            from_day: day - 1,
            blocks: 0,
            first_height: None,
            last_height: Some(9),
            subsidy_sats: 0,
            fees_sats: 0,
            reward_sats: 312_500_123,
            bits: 0x1d00_ffff,
        };
        let row = UpstreamDayRow {
            day,
            npub: Key32([1; 32]),
            terms_seq: 1,
            work: u128::MAX - 5,
            receipts: 3,
            snapshot_seq: Some(2),
            donation_bps: 100,
            value_sats: 1_000,
            gross_sats: 990,
            donation_sats: 10,
            fee_sats: 9,
            net_sats: 981,
            settled_ms: at + 2 * DAY_MS as u64,
        };
        let entry = LedgerEntry {
            path: Path::Upstream,
            sats: 1_000,
            snapshot_seq: Some(2),
            period_day: Some(day),
            ..old_entry.clone()
        };
        s.settle_upstream_day(
            &rate,
            std::slice::from_ref(&row),
            &[entry],
            &[(Key32([1; 32]), vec![0x51])],
            row.settled_ms,
        )
        .unwrap();
        assert!(
            s.settle_upstream_day(&rate, &[], &[], &[], 0).is_err(),
            "a day is settled once"
        );
        assert_eq!(s.last_settled_day().unwrap(), Some(day));
        assert_eq!(
            s.upstream_rates(0, u64::MAX).unwrap(),
            vec![(rate, row.settled_ms)]
        );
        assert_eq!(
            s.upstream_days(Some(&row.npub), day, day).unwrap(),
            vec![row.clone()]
        );
        assert!(s
            .upstream_days(Some(&Key32([2; 32])), 0, u64::MAX)
            .unwrap()
            .is_empty());
        assert_eq!(s.upstream_days(None, day + 1, u64::MAX).unwrap(), vec![]);
        let (st, _) = s.load(fresh()).unwrap();
        assert_eq!(st.ledger_entries[1].period_day, Some(day));
        assert_eq!(st.path_balance(&Key32([1; 32]), Path::Upstream), 1_000);
        assert_eq!(st.pay_scripts[&Key32([1; 32])].0, vec![0x51]);

        // The pool's payments and the scan's position.
        assert_eq!(s.upstream_scan().unwrap(), None);
        let pay = |h: u32, vout: u32| UpstreamPaymentRow {
            txid: Key32([h as u8; 32]),
            vout,
            sats: 50_000,
            height: h,
            block_hash: Key32([0xb0 + h as u8; 32]),
            block_time: (at / 1000) as u32 + h,
            day,
            seen_ms: at,
        };
        s.put_upstream_payments(&[pay(5, 0), pay(5, 1)], &[], 6, Some(&Key32([0xb5; 32])))
            .unwrap();
        s.put_upstream_payments(&[pay(7, 0)], &[], 8, Some(&Key32([0xb7; 32])))
            .unwrap();
        assert_eq!(
            s.upstream_scan().unwrap(),
            Some((8, Some(Key32([0xb7; 32]))))
        );
        assert_eq!(s.upstream_payments(day, day).unwrap().len(), 3);
        assert_eq!(s.rewind_upstream_payments(6, None).unwrap(), 1);
        assert_eq!(s.upstream_scan().unwrap(), Some((6, None)));
        assert_eq!(
            s.upstream_payments(0, u64::MAX).unwrap(),
            vec![pay(5, 0), pay(5, 1)]
        );

        // Upstream receipts are pruned by time; federation receipts stay.
        assert_eq!(s.prune_upstream_receipts(at + 2_001, 1).unwrap(), 1);
        assert_eq!(s.prune_upstream_receipts(at + 2_001, 10).unwrap(), 1);
        assert_eq!(s.upstream_receipts(0, u64::MAX).unwrap().len(), 1);
        assert_eq!(
            s.receipts_after(Path::Federation, &Key32([1; 32]), 0, 100)
                .unwrap()
                .len(),
            3
        );
        drop(s);
        for x in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{x}"));
        }
    }

    /// Schema 7 (TDR 06 step 6): a schema-6 database gains `split_auto` on
    /// open; a day's value round-trips (with and without shares, a mean past
    /// 128 bits), is stored once, and the newest and a range read back.
    #[test]
    fn schema_7_split_auto_round_trips() {
        use hubledger::split_auto::{AutoDay, AutoParams, ShareRef};
        let p = std::env::temp_dir().join(format!(
            "hb-store-v6-{}-{}.sqlite",
            std::process::id(),
            hubledger::util::now_ms()
        ));
        let path = p.to_string_lossy().into_owned();
        let hub = Key32([7; 32]);
        let fresh = || ScoreLedger::new(hubledger::scoring::DEFAULT_ALPHA_FP, 32);
        {
            let mut s = Store::open(Some(&path), "full", hub).unwrap();
            s.load(fresh()).unwrap();
            s.conn
                .execute_batch(
                    "UPDATE hub_meta SET value = '6' WHERE key = 'schema_version';
                     DROP TABLE split_auto;",
                )
                .unwrap();
        }
        let mut s = Store::open(Some(&path), "full", hub).unwrap();
        assert_eq!(
            Store::schema_version(&s.conn).unwrap(),
            Some(SCHEMA_VERSION)
        );
        assert_eq!(s.split_auto_latest().unwrap(), None);
        let params = AutoParams {
            share_interval_s: 10,
            target_blocks_per_month: 10,
            floor_bps: 1_000,
        };
        let empty = AutoDayRow {
            auto: AutoDay {
                day: 20_001,
                from_day: 20_000,
                params,
                lo: 0,
                hi: 0,
                shares: 0,
                left_out: 0,
                first: None,
                last: None,
                mean_q64: None,
                expected_milli: None,
                f_bps: 1_000,
                upstream_bps: 9_000,
            },
            terms_seq: 1,
            computed_ms: 1_728_000_100_000,
        };
        let big = (primitive_types::U512::one() << 300).to_string();
        let full = AutoDayRow {
            auto: AutoDay {
                day: 20_002,
                from_day: 20_001,
                params: AutoParams {
                    target_blocks_per_month: 4_000,
                    ..params
                },
                lo: 8_000,
                hi: 17_000,
                shares: 8_639,
                left_out: 1,
                first: Some(ShareRef {
                    height: 8_100,
                    time: 1_728_086_405,
                }),
                last: Some(ShareRef {
                    height: 16_990,
                    time: 1_728_172_795,
                }),
                mean_q64: Some(big),
                expected_milli: Some(u64::MAX),
                f_bps: 10_000,
                upstream_bps: 0,
            },
            terms_seq: 2,
            computed_ms: 1_728_172_900_000,
        };
        s.put_split_auto(&empty).unwrap();
        s.put_split_auto(&full).unwrap();
        assert!(s.put_split_auto(&full).is_err(), "a day is stored once");
        assert_eq!(s.split_auto_latest().unwrap(), Some(full.clone()));
        assert_eq!(
            s.split_auto_days(0, u64::MAX / 2).unwrap(),
            vec![empty.clone(), full.clone()]
        );
        assert_eq!(s.split_auto_days(20_002, 20_002).unwrap(), vec![full]);
        assert!(s.split_auto_days(20_003, 20_009).unwrap().is_empty());
        drop(s);
        for x in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{x}"));
        }
    }

    /// The engine-lock work a large day's settlement does (TDR 06 step 5):
    /// summing a day of a million upstream receipts among two days of both
    /// paths', and the settlement transaction. A timing, run by hand:
    /// `scripts/cargo.sh test -p hub-api --lib -- --ignored --nocapture upstream_day_timing`.
    #[test]
    #[ignore]
    fn upstream_day_timing() {
        let p = std::env::temp_dir().join(format!(
            "hb-store-timing-{}-{}.sqlite",
            std::process::id(),
            hubledger::util::now_ms()
        ));
        let path = p.to_string_lossy().into_owned();
        let mut s = Store::open(Some(&path), "normal", Key32([7; 32])).unwrap();
        s.load(ScoreLedger::new(hubledger::scoring::DEFAULT_ALPHA_FP, 32))
            .unwrap();
        let day = 20_000u64;
        let at = day * DAY_MS as u64;
        let (miners, per_day, days) = (1_000u64, 1_000_000u64, 2u64);
        let t = std::time::Instant::now();
        {
            let tx = s.conn.transaction().unwrap();
            {
                let mut st = tx
                    .prepare(
                        "INSERT INTO receipts (seq, share_hash, npub, path, snapshot_seq, scale_gen,
                           local_target, d_fp_after, stored_score_after, total_stored_after,
                           unix_ms, sig) VALUES (?1, ?2, ?3, ?4, 1, 0, ?5, '1', '1', '1', ?6, ?7)",
                    )
                    .unwrap();
                let mut seq = 0u64;
                for d in 0..days {
                    // A million receipts a day on each path.
                    for path in ["federation", "upstream"] {
                        for i in 0..per_day {
                            seq += 1;
                            let mut h = [0u8; 32];
                            h[..8].copy_from_slice(&seq.to_le_bytes());
                            let mut m = [0u8; 32];
                            m[..8].copy_from_slice(&(i % miners).to_le_bytes());
                            let ms = at - (days - 1 - d) * DAY_MS as u64 + i * 80;
                            st.execute(params![
                                seq as i64,
                                &h[..],
                                &m[..],
                                path,
                                [0x1d00_ffffu32, 0x1c7f_ffff][((i / miners) % 2) as usize],
                                ms as i64,
                                &[0u8; 64][..]
                            ])
                            .unwrap();
                        }
                    }
                }
            }
            tx.commit().unwrap();
        }
        eprintln!(
            "inserted {} receipts in {:?}",
            s.count("receipts").unwrap(),
            t.elapsed()
        );
        let t = std::time::Instant::now();
        let work = s.upstream_work(at, at + DAY_MS as u64).unwrap();
        let summed = t.elapsed();
        assert_eq!(work.len() as u64, miners * 2);
        assert_eq!(work.iter().map(|w| w.2).sum::<u64>(), per_day);
        let rate = DayRate {
            day,
            source: RateSource::Day,
            from_day: day,
            blocks: 144,
            first_height: Some(1),
            last_height: Some(144),
            subsidy_sats: 1,
            fees_sats: 1,
            reward_sats: 1,
            bits: 0x1d00_ffff,
        };
        let rows: Vec<UpstreamDayRow> = (0..miners)
            .map(|i| {
                let mut m = [0u8; 32];
                m[..8].copy_from_slice(&i.to_le_bytes());
                UpstreamDayRow {
                    day,
                    npub: Key32(m),
                    terms_seq: 1,
                    work: 1,
                    receipts: 1,
                    snapshot_seq: Some(1),
                    donation_bps: 100,
                    value_sats: 1_000,
                    gross_sats: 990,
                    donation_sats: 10,
                    fee_sats: 9,
                    net_sats: 981,
                    settled_ms: 0,
                }
            })
            .collect();
        let entries: Vec<LedgerEntry> = rows
            .iter()
            .flat_map(|r| {
                [EntryKind::Credit, EntryKind::Donation, EntryKind::HubFee].map(|kind| {
                    LedgerEntry {
                        npub: r.npub,
                        path: Path::Upstream,
                        kind,
                        sats: 1,
                        block_hash: None,
                        snapshot_seq: Some(1),
                        txid: None,
                        created_ms: 0,
                        period_day: Some(day),
                    }
                })
            })
            .collect();
        let scripts: Vec<(Key32, Vec<u8>)> = rows.iter().map(|r| (r.npub, vec![0x51])).collect();
        let t = std::time::Instant::now();
        s.settle_upstream_day(&rate, &rows, &entries, &scripts, 0)
            .unwrap();
        eprintln!(
            "one day of {per_day} upstream receipts of {miners} miners among {} receipts: \
             summed in {summed:?}, settled ({} rows, {} entries) in {:?}",
            s.count("receipts").unwrap(),
            rows.len(),
            entries.len(),
            t.elapsed()
        );
        drop(s);
        for x in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{x}"));
        }
    }

    /// TDR 06b §4.8: a period opens when a pool takes its first custom job
    /// and closes when the hub leaves it; the window lists those that overlap
    /// it, and closing every open one leaves the closed ones alone.
    #[test]
    fn pool_periods_round_trip() {
        let mut s = Store::open(None, "full", Key32([7; 32])).unwrap();
        let a = s.open_pool_period("primary", 1_000).unwrap();
        assert_eq!(
            s.close_pool_period(Some(a), 2_000, "failing over to b1")
                .unwrap(),
            1
        );
        let b = s.open_pool_period("b1", 2_500).unwrap();
        assert_eq!(s.pool_periods(0, u64::MAX).unwrap().len(), 2);
        let open = s.pool_periods(2_100, 3_000).unwrap();
        assert_eq!(
            open,
            vec![PoolPeriodRow {
                id: b,
                pool: "b1".into(),
                start_ms: 2_500,
                end_ms: None,
                end_reason: None
            }]
        );
        assert_eq!(s.close_pool_period(None, 4_000, "hub stopped").unwrap(), 1);
        let all = s.pool_periods(0, u64::MAX).unwrap();
        assert_eq!(
            (all[0].end_ms, all[0].end_reason.as_deref()),
            (Some(2_000), Some("failing over to b1"))
        );
        assert_eq!(
            (all[1].end_ms, all[1].end_reason.as_deref()),
            (Some(4_000), Some("hub stopped"))
        );
    }

    /// A pool share names the pool it was sent to, and the day's counts are
    /// per pool.
    #[test]
    fn a_pool_share_names_its_pool() {
        let mut s = Store::open(None, "full", Key32([7; 32])).unwrap();
        let day = 20_000u64 * DAY_MS as u64;
        let row = PoolShareRow {
            share_hash: Key32([1; 32]),
            job_id: 9,
            pool_job_id: 3,
            channel_id: 1,
            target: 0x1e00_ffff,
            seq: Some(1),
            verdict: PoolVerdict::Accepted,
            code: None,
            ack_seq: Some(1),
            block: false,
            created_ms: day + 5,
            updated_ms: day + 5,
            pool: Some("b1".into()),
        };
        s.put_pool_share(&row).unwrap();
        s.put_pool_share(&PoolShareRow {
            share_hash: Key32([2; 32]),
            pool: Some("primary".into()),
            ..row.clone()
        })
        .unwrap();
        assert_eq!(
            s.pool_shares(0, u64::MAX, 10).unwrap()[0].pool.as_deref(),
            Some("b1")
        );
        let mut pools: Vec<_> = s
            .pool_share_counts(0, u64::MAX)
            .unwrap()
            .into_iter()
            .map(|c| (c.pool, c.count))
            .collect();
        pools.sort();
        assert_eq!(
            pools,
            vec![(Some("b1".into()), 1), (Some("primary".into()), 1)]
        );
    }

    /// A schema-10 database gains `pool_shares.pool` and
    /// `upstream_pool_periods` on open, and a period left open by a stopped
    /// hub is closed by the engine's start, as an outage is.
    #[test]
    fn version_10_migrates_to_11() {
        let p = std::env::temp_dir().join(format!(
            "hb-store-v10-{}-{}.sqlite",
            std::process::id(),
            hubledger::util::now_ms()
        ));
        let path = p.to_string_lossy().into_owned();
        let hub = Key32([7; 32]);
        {
            let s = Store::open(Some(&path), "full", hub).unwrap();
            s.conn
                .execute_batch(
                    "UPDATE hub_meta SET value = '10' WHERE key = 'schema_version';
                     DROP TABLE upstream_pool_periods;
                     ALTER TABLE pool_shares DROP COLUMN pool;",
                )
                .unwrap();
        }
        let mut s = Store::open(Some(&path), "full", hub).unwrap();
        assert_eq!(
            Store::schema_version(&s.conn).unwrap(),
            Some(SCHEMA_VERSION)
        );
        let id = s.open_pool_period("primary", 5).unwrap();
        assert!(id > 0);
        assert_eq!(s.pool_share_counts(0, u64::MAX).unwrap(), vec![]);
        drop(s);
        for x in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{x}"));
        }
    }

    /// Schema 13 (amendment 47): a version-12 database, whose `distributions` CHECK has no
    /// `psbt`, is rebuilt in place with its rows in their order. A fee bump recorded for a
    /// distribution is its newest candidate and what it is sent from; confirmed as the bump,
    /// the distribution, its outputs and its ledger entries take the bump's txid.
    #[test]
    fn version_12_migrates_to_13_and_a_bump_confirms_as_itself() {
        let p = std::env::temp_dir().join(format!(
            "hb-store-v12-{}-{}.sqlite",
            std::process::id(),
            hubledger::util::now_ms()
        ));
        let path = p.to_string_lossy().into_owned();
        let hub = Key32([7; 32]);
        let fresh = || ScoreLedger::new(hubledger::scoring::DEFAULT_ALPHA_FP, 32);
        let miner = Key32([3; 32]);
        let distribution = |id: u8| Distribution {
            txid: Key32([id; 32]),
            created_ms: id as u64,
            outputs: vec![DistributionOutput {
                vout: 0,
                npub: miner,
                script: vec![0x51],
                sats: 5_000,
            }],
        };
        let payout = |id: u8| LedgerEntry {
            npub: miner,
            path: Path::Federation,
            kind: EntryKind::Payout,
            sats: -5_000,
            block_hash: None,
            snapshot_seq: None,
            txid: Some(Key32([id; 32])),
            created_ms: id as u64,
            period_day: None,
        };
        {
            let mut s = Store::open(Some(&path), "full", hub).unwrap();
            s.load(fresh()).unwrap();
            s.put_distribution(
                &distribution(1),
                &[payout(1)],
                Some(DistributionTx::Bitcoind(&[0xaa])),
                Meta::default(),
            )
            .unwrap();
            s.put_distribution(&distribution(2), &[payout(2)], None, Meta::default())
                .unwrap();
            // Back to version 12: the old CHECK, and neither new table.
            s.conn
                .execute_batch(
                    "UPDATE hub_meta SET value = '12' WHERE key = 'schema_version';
                     DROP TABLE tx_candidates;
                     DROP TABLE wallet_psbts;
                     ALTER TABLE distributions RENAME TO d13;
                     CREATE TABLE distributions (
                       txid            BLOB PRIMARY KEY,
                       created_ms      INTEGER NOT NULL,
                       broadcast_ms    INTEGER,
                       confirmed_height INTEGER,
                       fee_sats        INTEGER NOT NULL,
                       status          TEXT NOT NULL CHECK (status IN
                         ('built','broadcast','confirmed','replaced')),
                       raw             BLOB
                     );
                     INSERT INTO distributions SELECT * FROM d13;
                     DROP TABLE d13;",
                )
                .unwrap();
            assert!(s
                .conn
                .execute(
                    "INSERT INTO distributions (txid, created_ms, fee_sats, status)
                     VALUES (x'09', 0, 0, 'psbt')",
                    [],
                )
                .is_err());
        }
        let mut s = Store::open(Some(&path), "full", hub).unwrap();
        assert_eq!(
            Store::schema_version(&s.conn).unwrap(),
            Some(SCHEMA_VERSION)
        );
        let (st, _) = s.load(fresh()).unwrap();
        assert_eq!(st.distributions.len(), 2, "rows kept");
        assert_eq!(st.balance(&miner), -10_000);
        let pending = |s: &Store| {
            s.unconfirmed_distributions(10)
                .unwrap()
                .into_iter()
                .map(|d| (d.txid.0[0], d.sent, d.raw))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            pending(&s),
            vec![(1, false, Some(vec![0xaa])), (2, true, None)]
        );

        // A distribution waiting for its external signer is now allowed, and is no
        // `bitcoind` distribution to send.
        s.put_distribution_with(
            &distribution(3),
            &[payout(3)],
            &[],
            Some(DistributionTx::Psbt(&[0x70])),
            Meta::default(),
            Some(CandidateMeta {
                feerate_sat_vb: Some(2.0),
                fee_sats: Some(400),
                created_height: Some(5),
            }),
        )
        .unwrap();
        let psbts = s.pending_psbts().unwrap();
        assert_eq!(psbts.len(), 1);
        assert_eq!(
            (psbts[0].kind.as_str(), psbts[0].origin),
            ("distribution", Key32([3; 32]))
        );
        assert_eq!(pending(&s).len(), 2);
        s.finish_psbt(&psbts[0], &[0x71], 9).unwrap();
        assert!(s.pending_psbts().unwrap().is_empty());
        assert_eq!(
            s.unconfirmed_wallet_txs().unwrap(),
            vec![(Key32([3; 32]), vec![0x71])]
        );
        assert_eq!(s.candidates(&Key32([3; 32])).unwrap().len(), 1);

        // A fee bump of the first, a transaction paying the miner at output 3 (the first paid it
        // at 0): its newest candidate, and what it is sent from.
        let bump_raw = {
            let mut t = vec![2, 0, 0, 0, 1];
            t.extend([0u8; 36]);
            t.extend([0, 0xfd, 0xff, 0xff, 0xff, 4]);
            for (sats, script) in [
                (1_000u64, 0x52u8),
                (1_000, 0x53),
                (1_000, 0x54),
                (5_000, 0x51),
            ] {
                t.extend(sats.to_le_bytes());
                t.extend([1, script]);
            }
            t.extend([0; 4]);
            t
        };
        let bumped = CandidateMeta {
            feerate_sat_vb: Some(3.0),
            fee_sats: Some(600),
            created_height: Some(11),
        };
        s.put_bump(
            &Key32([1; 32]),
            "distribution",
            &Key32([5; 32]),
            &bump_raw,
            bumped,
            10,
        )
        .unwrap();
        let c = s.candidates(&Key32([1; 32])).unwrap();
        assert_eq!(
            c.len(),
            1,
            "the first was recorded before schema 13 kept candidates"
        );
        assert_eq!(
            (c[0].txid, c[0].seq, c[0].meta),
            (Key32([5; 32]), 1, bumped)
        );
        assert_eq!(pending(&s)[0], (1, false, Some(bump_raw.clone())));
        // A bump of it waiting for the external signer.
        s.put_psbt(
            &Key32([6; 32]),
            "bump",
            &Key32([1; 32]),
            &[0x70],
            bumped,
            10,
        )
        .unwrap();

        // Confirmed as the bump: re-keyed to it, its output where the bump pays it, watched
        // until final, and the bump waiting for its signer dropped.
        let dropped = s
            .set_payment(
                &Key32([1; 32]),
                &Key32([1; 32]),
                &Key32([5; 32]),
                &bump_raw,
                &bump_raw,
                Some(7),
            )
            .unwrap();
        assert_eq!(dropped, vec![("bump".to_string(), Key32([6; 32]))]);
        assert!(s.pending_psbts().unwrap().iter().all(|p| p.kind != "bump"));
        assert_eq!(
            s.watched_payments().unwrap(),
            vec![(
                Key32([1; 32]),
                Key32([5; 32]),
                "distribution".to_string(),
                Some(7)
            )]
        );
        assert_eq!(
            s.miner_payouts(&miner).unwrap()[0],
            (Key32([5; 32]), 3, 5_000, Some(7))
        );
        let entry_txid: Vec<u8> = s
            .conn
            .query_row(
                "SELECT txid FROM ledger_entries WHERE created_ms = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(entry_txid, vec![5; 32]);
        assert_eq!(pending(&s), vec![(2, true, None)]);
        let fee: i64 = s
            .conn
            .query_row(
                "SELECT fee_sats FROM distributions WHERE txid = ?1",
                params![blob(&Key32([5; 32]))],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(fee, 600, "the bump's fee");

        // A reorganisation takes its block: back under its first txid, to send again.
        s.set_payment(
            &Key32([1; 32]),
            &Key32([5; 32]),
            &Key32([1; 32]),
            &[0xaa],
            &bump_raw,
            None,
        )
        .unwrap();
        assert_eq!(pending(&s)[0], (1, true, Some(bump_raw.clone())));
        assert!(s.watched_payments().unwrap().is_empty());
        assert_eq!(s.miner_payouts(&miner).unwrap()[0].0, Key32([1; 32]));
        for x in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{x}"));
        }
    }

    /// Schema v11 -> v12 in-place migration populates `account_balances` from existing
    /// `ledger_entries` (including zero-sum paid-out accounts and both paths), and reloading
    /// with more than `MAX_IN_MEMORY_LEDGER_ENTRIES` rows keeps all rows on disk while
    /// bounding RAM and reconstructing exact balances from `account_balances`.
    #[test]
    fn version_11_migrates_to_12_and_preserves_balances() {
        let p = std::env::temp_dir().join(format!(
            "hb-store-v11-{}-{}.sqlite",
            std::process::id(),
            hubledger::util::now_ms()
        ));
        let path = p.to_string_lossy().into_owned();
        let hub = Key32([7; 32]);
        let fresh = || ScoreLedger::new(hubledger::scoring::DEFAULT_ALPHA_FP, 32);
        let m1 = Key32([1; 32]);
        let m2 = Key32([2; 32]);
        let project = Key32([0; 32]);
        let day = DAY_MS as u64;
        {
            let mut s = Store::open(Some(&path), "full", hub).unwrap();
            s.load(fresh()).unwrap();
            s.conn
                .execute_batch(
                    "UPDATE hub_meta SET value = '11' WHERE key = 'schema_version';
                     DROP TABLE account_balances;
                     DROP TABLE pool_share_day_counts;",
                )
                .unwrap();
            // Simulate a v11 database with entries on both paths, including a paid-out 0-balance miner.
            for (npub, p_str, kind, sats, created_ms, period_day) in [
                (&m1, "federation", "credit", 5_000i64, day, None::<i64>),
                (&m1, "federation", "hub_fee", -50, day, None),
                (&m1, "upstream", "credit", 2_000, day, Some(1)),
                (&m2, "federation", "credit", 1_000, day, None),
                (&m2, "federation", "payout", -1_000, day + 100, None),
                (&project, "federation", "donation", 250, day, None),
            ] {
                s.conn
                    .execute(
                        "INSERT INTO ledger_entries (npub, path, kind, sats, created_ms, period_day)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        params![blob(npub), p_str, kind, sats, created_ms as i64, period_day],
                    )
                    .unwrap();
            }
        }
        let mut s = Store::open(Some(&path), "full", hub).unwrap();
        assert_eq!(
            Store::schema_version(&s.conn).unwrap(),
            Some(SCHEMA_VERSION)
        );
        let (st, _) = s.load(fresh()).unwrap();
        assert_eq!(st.path_balance(&m1, Path::Federation), 4_950);
        assert_eq!(st.path_balance(&m1, Path::Upstream), 2_000);
        assert_eq!(st.balance(&m1), 6_950);
        assert_eq!(st.path_balance(&m2, Path::Federation), 0);
        assert!(
            st.balances.contains_key(&(m2, Path::Federation)),
            "zero-balance account key preserved for binding work check"
        );
        assert_eq!(st.balance(&project), 250);

        // Append more than MAX_IN_MEMORY_LEDGER_ENTRIES rows via write_entries; disk keeps
        // every row while reload bounds RAM and reads exact balances from account_balances.
        let extra = crate::state::MAX_IN_MEMORY_LEDGER_ENTRIES + 50;
        let tx = s.conn.transaction().unwrap();
        let bulk: Vec<LedgerEntry> = (0..extra)
            .map(|i| LedgerEntry {
                npub: m1,
                path: Path::Federation,
                kind: EntryKind::Credit,
                sats: 1,
                block_hash: None,
                snapshot_seq: None,
                txid: None,
                created_ms: 2 * day + i as u64,
                period_day: None,
            })
            .collect();
        Store::write_entries(&tx, &bulk).unwrap();
        tx.commit().unwrap();
        assert_eq!(s.count("ledger_entries").unwrap(), (6 + extra) as u64);
        drop(s);

        let mut s = Store::open(Some(&path), "full", hub).unwrap();
        let (st2, _) = s.load(fresh()).unwrap();
        assert_eq!(
            st2.ledger_entries.len(),
            crate::state::MAX_IN_MEMORY_LEDGER_ENTRIES
        );
        assert_eq!(
            st2.path_balance(&m1, Path::Federation),
            4_950 + extra as i64
        );
        assert_eq!(st2.path_balance(&m1, Path::Upstream), 2_000);
        assert_eq!(st2.balance(&m1), 6_950 + extra as i64);
        assert_eq!(st2.balance(&m2), 0);
        assert!(st2.balances.contains_key(&(m2, Path::Federation)));
        assert_eq!(st2.balance(&project), 250);
        drop(s);
        for x in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{x}"));
        }
    }

    /// Bounded pruning of ancient `pool_shares` (preserving day counts in
    /// `pool_share_day_counts` with exact full-day edge semantics), closed
    /// `upstream_outages` / `upstream_pool_periods`, expired referenced snapshots
    /// (with persistent cursor and upstream block protection), and index-backed query plans.
    #[test]
    fn ancient_upstream_and_referenced_snapshot_pruning() {
        let mut s = store();
        let ledger = ScoreLedger::new(hubledger::scoring::DEFAULT_ALPHA_FP, 32);
        s.init(&HubState::new(ledger.clone())).unwrap();
        let day = DAY_MS as u64;
        let d_old = 20_000u64;
        let d_new = 20_100u64;
        let cut_ms = 20_010u64 * day;

        // 1. pool_shares: 3 finalized on d_old, 1 pending on d_old, 1 finalized on d_new.
        let mk_ps =
            |id: u8, verdict: PoolVerdict, code: Option<&str>, ms: u64, pool: Option<&str>| {
                PoolShareRow {
                    share_hash: Key32([id; 32]),
                    job_id: 1,
                    pool_job_id: 1,
                    channel_id: 1,
                    target: 0x1e00_ffff,
                    seq: Some(id as u32),
                    verdict,
                    code: code.map(str::to_string),
                    ack_seq: (verdict == PoolVerdict::Accepted).then_some(id as u32),
                    block: false,
                    created_ms: ms,
                    updated_ms: ms,
                    pool: pool.map(str::to_string),
                }
            };
        for row in [
            mk_ps(1, PoolVerdict::Accepted, None, d_old * day + 10, Some("p1")),
            mk_ps(2, PoolVerdict::Accepted, None, d_old * day + 20, Some("p1")),
            mk_ps(
                3,
                PoolVerdict::Rejected,
                Some("stale"),
                d_old * day + 30,
                Some("p1"),
            ),
            mk_ps(4, PoolVerdict::Pending, None, d_old * day + 40, Some("p1")),
            mk_ps(5, PoolVerdict::Accepted, None, d_new * day + 10, Some("p1")),
        ] {
            s.put_pool_share(&row).unwrap();
        }
        let counts_before = s.pool_share_counts(0, u64::MAX).unwrap();
        assert_eq!(s.first_pool_share_ms().unwrap(), Some(d_old * day + 10));
        // Batch of 2 prunes 2 finalized rows, then batch of 2 prunes the 3rd; pending + d_new stay.
        assert_eq!(s.prune_pool_shares(cut_ms, 2).unwrap(), 2);
        assert_eq!(
            s.pool_share_counts(0, u64::MAX).unwrap(),
            counts_before,
            "mid-prune totals match"
        );
        assert_eq!(s.prune_pool_shares(cut_ms, 2).unwrap(), 1);
        assert_eq!(s.prune_pool_shares(cut_ms, 2).unwrap(), 0);
        assert_eq!(s.count("pool_shares").unwrap(), 2); // pending + d_new
        assert_eq!(
            s.pool_share_counts(0, u64::MAX).unwrap(),
            counts_before,
            "post-prune totals match via pool_share_day_counts"
        );
        assert_eq!(s.first_pool_share_ms().unwrap(), Some(d_old * day));
        // Mid-day edge windows over rolled-up d_old must NOT include the whole-day rollup
        // (only live rows within [from_ms, to_ms) apply).
        assert_eq!(
            s.pool_share_counts(d_old * day + 1_000, (d_old + 1) * day)
                .unwrap(),
            vec![],
            "mid-day start must not overcount rolled-up day"
        );
        let early = s
            .pool_share_counts(d_old * day, d_old * day + 1_000)
            .unwrap();
        assert_eq!(
            early.len(),
            1,
            "mid-day end must only return live pending row, not rolled-up finalized rows"
        );
        assert_eq!(early[0].verdict, PoolVerdict::Pending);
        assert_eq!(
            s.pool_share_counts(d_old * day, (d_old + 1) * day)
                .unwrap()
                .iter()
                .map(|c| c.count)
                .sum::<u64>(),
            4,
            "exact whole-day range includes rolled-up + live rows"
        );

        // 2. upstream_outages & upstream_pool_periods: closed old pruned; open & recent kept.
        let o_old = s.open_outage(d_old * day, "old").unwrap();
        s.close_outage(Some(o_old), d_old * day + 5_000).unwrap();
        let o_open = s.open_outage(d_old * day + 10_000, "still open").unwrap();
        let o_new = s.open_outage(d_new * day, "recent").unwrap();
        s.close_outage(Some(o_new), d_new * day + 1_000).unwrap();
        assert_eq!(s.prune_upstream_outages(cut_ms, 10).unwrap(), 1);
        let rem_o: Vec<i64> = s
            .outages(0, u64::MAX)
            .unwrap()
            .into_iter()
            .map(|o| o.id)
            .collect();
        assert_eq!(rem_o, vec![o_open, o_new]);

        let p_old = s.open_pool_period("p1", d_old * day).unwrap();
        s.close_pool_period(Some(p_old), d_old * day + 5_000, "done")
            .unwrap();
        let p_open = s.open_pool_period("p2", d_old * day + 10_000).unwrap();
        let p_new = s.open_pool_period("p1", d_new * day).unwrap();
        s.close_pool_period(Some(p_new), d_new * day + 1_000, "done")
            .unwrap();
        assert_eq!(s.prune_upstream_pool_periods(cut_ms, 10).unwrap(), 1);
        let rem_p: Vec<i64> = s
            .pool_periods(0, u64::MAX)
            .unwrap()
            .into_iter()
            .map(|p| p.id)
            .collect();
        assert_eq!(rem_p, vec![p_open, p_new]);

        // 3. Expired referenced snapshots with persistent cursor + upstream block protection:
        // Federation:
        //   seq 1: old block hub-share -> PERMANENTLY KEPT (cursor advances past 1)
        //   seq 2: old non-block referenced, matured before cut -> PRUNED (cursor advances past 2)
        //   seq 3: old fallback snapshot -> PERMANENTLY KEPT (cursor advances past 3)
        //   seq 4: old non-block hub-share still present -> TEMPORARILY KEPT (cursor freezes at 3)
        //   seq 5: old payout matured AFTER cut -> TEMPORARILY KEPT
        //   seq 6: old unpaid standalone_block -> TEMPORARILY KEPT
        //   seq 7: old non-block referenced, no blockers -> PRUNED (same sweep via next_scan_seq)
        //   seq 8: newest (keep_seq) -> KEPT
        for seq in 1..=8u32 {
            let at = if seq == 8 {
                d_new * day
            } else {
                d_old * day + seq as u64
            };
            s.put_snapshot(
                &bare_snapshot(Path::Federation, seq, at),
                &ledger,
                seq + 1,
                Meta::default(),
            )
            .unwrap();
            s.set_snapshot_referenced(Path::Federation, seq, &Key32([seq as u8; 32]))
                .unwrap();
        }
        // seq 1 block hub-share
        s.put_hub_share(&HubShareRow {
            share_hash: Key32([1; 32]),
            snapshot_seq: 1,
            height: 10,
            sent_ms: d_old * day,
            accepted: Some(true),
            reason: None,
            block: true,
        })
        .unwrap();
        // seq 2 matured before cut_ms
        s.put_window_payout(
            &WindowPayoutRow {
                block_hash: Key32([0xa2; 32]),
                height: 10,
                total_sats: 100,
                donation_sats: 0,
                received_ms: d_old * day + 1_000,
                shares: vec![PaidShareRow {
                    share_hash: Key32([2; 32]),
                    snapshot_seq: 2,
                    sats: 100,
                }],
            },
            &[],
            &[],
        )
        .unwrap();
        // seq 3 referenced by fallback
        let fb = s.open_fallback(d_old * day, "down").unwrap();
        s.add_fallback_snapshot(fb, 3).unwrap();
        // seq 4 non-block hub-share
        s.put_hub_share(&HubShareRow {
            share_hash: Key32([4; 32]),
            snapshot_seq: 4,
            height: 11,
            sent_ms: d_old * day,
            accepted: Some(true),
            reason: None,
            block: false,
        })
        .unwrap();
        // seq 5 matured AFTER cut_ms
        s.put_window_payout(
            &WindowPayoutRow {
                block_hash: Key32([0xa5; 32]),
                height: 12,
                total_sats: 100,
                donation_sats: 0,
                received_ms: cut_ms + 1_000,
                shares: vec![PaidShareRow {
                    share_hash: Key32([5; 32]),
                    snapshot_seq: 5,
                    sats: 100,
                }],
            },
            &[],
            &[],
        )
        .unwrap();
        // seq 6 unpaid standalone block
        s.put_standalone_block(&StandaloneBlock {
            block_hash: Key32([0xa6; 32]),
            height: 13,
            value: 100,
            snapshot_seq: 6,
            paid: false,
            path: Path::Federation,
        })
        .unwrap();

        let mut scan = 0u32;
        let mut total_deleted = 0usize;
        loop {
            let step = s
                .prune_old_referenced_snapshots(
                    Path::Federation,
                    100,
                    &[8],
                    cut_ms,
                    scan,
                    1,
                    50,
                    false,
                )
                .unwrap();
            total_deleted += step.deleted;
            match step.next_scan_seq {
                Some(next) => scan = next,
                None => break,
            }
        }
        assert_eq!(total_deleted, 2);
        assert!(s.snapshot(Path::Federation, 2).unwrap().is_none());
        assert!(s.snapshot(Path::Federation, 7).unwrap().is_none());
        for kept_seq in [1, 3, 4, 5, 6, 8] {
            assert!(
                s.snapshot(Path::Federation, kept_seq).unwrap().is_some(),
                "federation snapshot {kept_seq} should be kept"
            );
        }
        assert_eq!(
            s.meta_u64("snapshots_ancient_cursor:federation").unwrap(),
            Some(3),
            "persistent cursor advances past permanently kept seq 1 & 3 and freezes before temp seq 4"
        );

        // Once seq 4's non-block hub-share is pruned and cut_ms passes seq 5's maturity,
        // a new sweep (scan_after_seq = 0) picks up at cursor 3, prunes 4 & 5, and advances to 5.
        assert_eq!(s.prune_hub_shares(cut_ms, None, 10).unwrap(), (1, None));
        let later_cut = cut_ms + 10_000;
        let mut scan = 0u32;
        let mut deleted_later = 0usize;
        loop {
            let step = s
                .prune_old_referenced_snapshots(
                    Path::Federation,
                    100,
                    &[8],
                    later_cut,
                    scan,
                    5,
                    50,
                    false,
                )
                .unwrap();
            deleted_later += step.deleted;
            match step.next_scan_seq {
                Some(next) => scan = next,
                None => break,
            }
        }
        assert_eq!(deleted_later, 2);
        assert!(s.snapshot(Path::Federation, 4).unwrap().is_none());
        assert!(s.snapshot(Path::Federation, 5).unwrap().is_none());
        assert!(s.snapshot(Path::Federation, 6).unwrap().is_some());
        assert_eq!(
            s.meta_u64("snapshots_ancient_cursor:federation").unwrap(),
            Some(5)
        );

        // Upstream:
        //   seq 1: old day-close -> PRUNED
        //   seq 2: old solo upstream block (standalone_blocks) -> PERMANENTLY KEPT
        //   seq 3: old SV2 custom-job block (referenced_by set) -> PERMANENTLY KEPT
        //   seq 4: old day-close -> PRUNED
        //   seq 5: newest (keep_seq) -> KEPT
        for seq in 1..=5u32 {
            let at = if seq == 5 {
                d_new * day
            } else {
                d_old * day + seq as u64
            };
            s.put_snapshot(
                &bare_snapshot(Path::Upstream, seq, at),
                &ledger,
                seq + 1,
                Meta::default(),
            )
            .unwrap();
        }
        s.put_standalone_block(&StandaloneBlock {
            block_hash: Key32([0xb2; 32]),
            height: 20,
            value: 500,
            snapshot_seq: 2,
            paid: false,
            path: Path::Upstream,
        })
        .unwrap();
        s.set_snapshot_referenced(Path::Upstream, 3, &Key32([0xb3; 32]))
            .unwrap();

        let step = s
            .prune_old_referenced_snapshots(Path::Upstream, 100, &[5], cut_ms, 0, 10, 50, false)
            .unwrap();
        assert_eq!(step.deleted, 2);
        assert_eq!(step.next_scan_seq, None);
        assert!(s.snapshot(Path::Upstream, 1).unwrap().is_none());
        assert!(s.snapshot(Path::Upstream, 2).unwrap().is_some());
        assert!(s.snapshot(Path::Upstream, 3).unwrap().is_some());
        assert!(s.snapshot(Path::Upstream, 4).unwrap().is_none());
        assert!(s.snapshot(Path::Upstream, 5).unwrap().is_some());
        assert_eq!(
            s.meta_u64("snapshots_ancient_cursor:upstream").unwrap(),
            Some(4),
            "upstream cursor advances past permanently kept block snapshots"
        );

        // 4. Verify index-backed query plans for the new pruning queries.
        let plan = |sql: &str| -> String {
            let mut q = s
                .conn
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap();
            let n = q.parameter_count();
            let args: Vec<i64> = vec![0; n];
            let rows = q
                .query_map(rusqlite::params_from_iter(args), |r| r.get::<_, String>(3))
                .unwrap();
            rows.map(|r| r.unwrap()).collect::<Vec<_>>().join("; ")
        };
        for (sql, idx) in [
            (
                "SELECT rowid FROM pool_shares WHERE created_ms < ?1 AND verdict NOT IN ('pending','submitted') ORDER BY created_ms, rowid LIMIT ?2",
                "pool_shares_created",
            ),
            (
                "SELECT id FROM upstream_outages WHERE end_ms IS NOT NULL AND end_ms < ?1 ORDER BY end_ms LIMIT ?2",
                "upstream_outages_end",
            ),
            (
                "SELECT id FROM upstream_pool_periods WHERE end_ms IS NOT NULL AND end_ms < ?1 ORDER BY end_ms LIMIT ?2",
                "upstream_pool_periods_end",
            ),
            (
                "SELECT snapshot_seq FROM snapshots WHERE path = 'federation' AND snapshot_seq > ?1 ORDER BY snapshot_seq LIMIT ?2",
                "snapshots_path_seq",
            ),
        ] {
            let p = plan(sql);
            assert!(p.contains(idx), "{sql}: {p}");
        }
    }

    /// Schema 13 -> 14 in-place upgrade adds the Arrangement 2 account tables
    /// (`miner_accounts`, `account_receipts`, `account_pool_shares`,
    /// `account_outages`), preserves existing rows, round-trips account data
    /// and `known_share`, and rejects future schema versions.
    fn ehash_entry(npub: Key32, path: Path, kind: EntryKind, sats: i64, at: u64) -> LedgerEntry {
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

    fn blind(
        b: u8,
        day: u32,
        amount: u64,
        origin: Key32,
        idx: u32,
        listed: bool,
    ) -> crate::ehash::BlindRow {
        crate::ehash::BlindRow {
            seq: 0,
            b: [b; 33],
            keyset_day: day,
            amount,
            c: [b ^ 0xff; 33],
            dleq_e: [1; 32],
            dleq_s: [2; 32],
            origin,
            output_idx: idx,
            unix_ms: 5_000,
            listed,
        }
    }

    /// Schema 15's mint records: a mint moves a balance to the eHash account with its
    /// signatures, a swap burns and signs, a redemption burns, debits the eHash account
    /// and credits its own account with the script it pays; every reuse is refused, and
    /// the counters agree with the account.
    #[test]
    fn ehash_mint_swap_and_redeem_records() {
        let mut s = Store::open(None, "normal", Key32([0x42; 32])).unwrap();
        let _ = s.load(ScoreLedger::new(1u128 << 63, 40)).unwrap();
        let miner = Key32([0x11; 32]);
        let ehash = hubledger::ehash::ehash_account();
        s.ehash_put_keyset(7, "01aa").unwrap();
        s.ehash_put_keyset(7, "01aa").unwrap();
        // The miner's balance, before it mints.
        s.durably(|tx| {
            Store::write_entries_ids(
                tx,
                &[ehash_entry(
                    miner,
                    Path::Federation,
                    EntryKind::Credit,
                    1_000,
                    10,
                )],
            )?;
            Ok(())
        })
        .unwrap();
        let iss_id = Key32([0x33; 32]);
        let iss = crate::ehash::IssuanceRow {
            seq: 0,
            id: iss_id,
            npub: miner,
            keyset_day: 7,
            sats: 12,
            ledger_entry_ids: vec![],
            auth_event: serde_json::json!({ "event": {}, "body": "{}" }),
            unix_ms: 20,
        };
        let entries = [
            ehash_entry(miner, Path::Federation, EntryKind::EhashMint, -12, 20),
            ehash_entry(ehash, Path::Federation, EntryKind::EhashMint, 12, 20),
        ];
        let outs = [
            blind(1, 7, 4, iss_id, 0, true),
            blind(2, 7, 8, iss_id, 1, true),
        ];
        let ids = s.ehash_mint(&iss, &outs, &entries).unwrap().unwrap();
        assert_eq!(ids.len(), 2);
        assert_eq!(
            s.ehash_issuance(&iss_id).unwrap().unwrap().ledger_entry_ids,
            ids
        );
        assert_eq!(s.entry_parts(&ids, &miner).unwrap(), (12, 0));
        assert_eq!(s.account_balance(&ehash).unwrap(), 12);
        assert_eq!(s.ehash_minted_by(&miner).unwrap(), 12);
        // An output signed before is refused, and nothing of the mint is written.
        let again = crate::ehash::IssuanceRow {
            id: Key32([0x34; 32]),
            ..iss.clone()
        };
        assert_eq!(
            s.ehash_mint(&again, &[blind(2, 7, 8, again.id, 0, true)], &entries)
                .unwrap(),
            Err(crate::ehash::Conflict::OutputSigned)
        );
        assert_eq!(s.account_balance(&ehash).unwrap(), 12);
        assert!(s.ehash_issuance(&again.id).unwrap().is_none());
        // A swap: 4 in, 4 out, the second output hidden (as the cheat would).
        let burn = |y: u8, amount: u64| crate::ehash::Burn {
            y: [y; 33],
            keyset_day: 7,
            amount,
        };
        let origin = Key32([0x44; 32]);
        s.ehash_swap(
            &origin,
            &[burn(9, 4)],
            &[
                blind(3, 7, 2, origin, 0, true),
                blind(4, 7, 2, origin, 1, false),
            ],
            30,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            s.ehash_swap(
                &Key32([0x45; 32]),
                &[burn(9, 4)],
                &[blind(5, 7, 4, origin, 0, true)],
                31,
                true
            )
            .unwrap(),
            Err(crate::ehash::Conflict::Spent)
        );
        assert_eq!(s.ehash_blinded_of(&origin).unwrap().len(), 2);
        let ks = s.ehash_keysets().unwrap();
        assert_eq!(
            ks,
            vec![crate::ehash::KeysetRow {
                day: 7,
                id: "01aa".into(),
                issued_sats: 14,
                burned_sats: 4
            }]
        );
        assert_eq!(
            s.ehash_issued_page(7, 0, 500).unwrap().len(),
            3,
            "the hidden one is not listed"
        );
        assert_eq!(s.ehash_issued_page(7, 0, 1).unwrap().len(), 1);
        let first = s.ehash_issued_page(7, 0, 1).unwrap()[0].seq;
        assert_eq!(s.ehash_issued_page(7, first, 500).unwrap().len(), 2);
        assert_eq!(s.ehash_spent_page(7, 0, 500).unwrap().len(), 1);
        let found = s.ehash_blinded(&[[3; 33], [6; 33]]).unwrap();
        assert!(found[0].is_some() && found[1].is_none());
        // A redemption of 8.
        let rid = Key32([0x55; 32]);
        let account = hubledger::ehash::redemption_account(&rid);
        let r = crate::ehash::RedemptionRow {
            id: rid,
            script: vec![0x51],
            sats: 8,
            unix_ms: 40,
            queued_sats: 8,
        };
        let entries = [
            ehash_entry(ehash, Path::Federation, EntryKind::EhashRedeem, -8, 40),
            ehash_entry(account, Path::Federation, EntryKind::Credit, 8, 40),
        ];
        s.ehash_redeem(&r, &[burn(2, 8)], &entries, true)
            .unwrap()
            .unwrap();
        // Proofs worth more than the keyset has outstanding (14 issued, 12 burned):
        // refused, whatever their signatures.
        assert_eq!(
            s.ehash_redeem(
                &crate::ehash::RedemptionRow {
                    id: Key32([0x57; 32]),
                    ..r.clone()
                },
                &[burn(0x66, 4)],
                &entries,
                true
            )
            .unwrap(),
            Err(crate::ehash::Conflict::Uncovered)
        );
        assert!(s.ehash_spent(&[[0x66; 33]]).unwrap()[0].is_none());
        assert_eq!(
            s.ehash_redeem(
                &crate::ehash::RedemptionRow {
                    id: Key32([0x56; 32]),
                    ..r.clone()
                },
                &[burn(2, 8)],
                &entries,
                true
            )
            .unwrap(),
            Err(crate::ehash::Conflict::Spent)
        );
        // Proofs the keyset covers (2 of 14 left), for more than the eHash account holds
        // (4): refused in the same transaction.
        assert_eq!(
            s.ehash_redeem(
                &crate::ehash::RedemptionRow {
                    id: Key32([0x58; 32]),
                    sats: 5,
                    ..r.clone()
                },
                &[burn(0x67, 2)],
                &entries,
                true
            )
            .unwrap(),
            Err(crate::ehash::Conflict::Uncovered)
        );
        assert!(s.ehash_spent(&[[0x67; 33]]).unwrap()[0].is_none());
        let got = s.ehash_redemption(&rid).unwrap().unwrap();
        assert_eq!((got.sats, got.queued_sats, got.script), (8, 8, vec![0x51]));
        assert_eq!(s.account_balance(&ehash).unwrap(), 4);
        let ks = &s.ehash_keysets().unwrap()[0];
        // Issued 14 listed of 16 signed: the account (4) is not issued less burned (2).
        assert_eq!((ks.issued_sats, ks.burned_sats), (14, 12));
        assert!(s.ehash_redemption_payment(&account).unwrap().is_none());
        let sums = s.ehash_day_sums().unwrap();
        assert_eq!(
            (sums[&7].listed, sums[&7].unlisted, sums[&7].burned),
            (14, 2, 12)
        );
        let snap = s.ehash_liabilities_snapshot().unwrap();
        assert_eq!(snap.balance, 4);
        assert_eq!(snap.keysets[0].0, *ks);
        assert!(snap.keysets[0].1 > 0 && snap.keysets[0].2 > 0);
        assert_eq!(s.ehash_redemption_ids().unwrap(), vec![rid]);
        // Reloaded: the redemption's account is paid to its script; positive_since kept.
        let (st, _) = s.load(ScoreLedger::new(1u128 << 63, 40)).unwrap();
        assert_eq!(st.pay_scripts[&account].0, vec![0x51]);
        assert_eq!(st.balance(&account), 8);
        assert_eq!(
            st.positive_since.get(&miner),
            Some(&10),
            "a partial mint keeps it"
        );
        assert_eq!(st.positive_since.get(&account), Some(&40));
    }

    /// `account_positive_since` follows each account's total: set when it rises above
    /// zero, kept while it stays there, cleared at zero, as the state's own rule.
    #[test]
    fn positive_since_follows_the_balance() {
        let mut s = Store::open(None, "normal", Key32([0x42; 32])).unwrap();
        let _ = s.load(ScoreLedger::new(1u128 << 63, 40)).unwrap();
        let m = Key32([0x11; 32]);
        let write = |s: &mut Store, e: Vec<LedgerEntry>| {
            s.durably(|tx| {
                Store::write_entries_ids(tx, &e)?;
                Ok(())
            })
            .unwrap();
        };
        let since = |s: &mut Store| {
            s.load(ScoreLedger::new(1u128 << 63, 40))
                .unwrap()
                .0
                .positive_since
                .get(&m)
                .copied()
        };
        write(
            &mut s,
            vec![ehash_entry(m, Path::Federation, EntryKind::Credit, 5, 100)],
        );
        assert_eq!(since(&mut s), Some(100));
        write(
            &mut s,
            vec![ehash_entry(m, Path::Upstream, EntryKind::Credit, 5, 200)],
        );
        assert_eq!(since(&mut s), Some(100));
        write(
            &mut s,
            vec![
                ehash_entry(m, Path::Federation, EntryKind::Payout, -5, 300),
                ehash_entry(m, Path::Upstream, EntryKind::Payout, -5, 300),
            ],
        );
        assert_eq!(since(&mut s), None);
        write(
            &mut s,
            vec![
                ehash_entry(m, Path::Federation, EntryKind::Credit, 3, 400),
                ehash_entry(m, Path::Federation, EntryKind::HubFee, -3, 400),
                ehash_entry(m, Path::Federation, EntryKind::Credit, 1, 401),
            ],
        );
        assert_eq!(since(&mut s), Some(401));
        let mut map = HashMap::new();
        next_positive_since(&mut map, &m, 0, 3, 400);
        next_positive_since(&mut map, &m, 3, 0, 400);
        next_positive_since(&mut map, &m, 0, 1, 401);
        assert_eq!(map.get(&m), Some(&401));
    }

    /// A version-14 database upgrades in place: `ledger_entries` is rebuilt with its rows
    /// under their ids and takes the new kinds, a binding is mode A, every account above
    /// zero has a `positive_since`; a database from a newer build is refused.
    #[test]
    fn schema_v14_to_v15_migration() {
        let dir = std::env::temp_dir().join(format!(
            "hb-store-v15-{}-{}",
            std::process::id(),
            hubledger::util::now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("hub.db");
        let db_str = db.to_str().unwrap();
        let hub = Key32([0x42; 32]);
        let m = Key32([0x11; 32]);
        {
            let mut s = Store::open(Some(db_str), "normal", hub).unwrap();
            let _ = s.load(ScoreLedger::new(1u128 << 63, 40)).unwrap();
            s.durably(|tx| {
                Store::write_entries_ids(
                    tx,
                    &[
                        ehash_entry(m, Path::Federation, EntryKind::Credit, 700, 10),
                        ehash_entry(m, Path::Federation, EntryKind::HubFee, -7, 10),
                    ],
                )?;
                Ok(())
            })
            .unwrap();
            s.conn
                .execute(
                    "INSERT INTO bindings (event_id, npub, payout_script, donation_bps, alias,
                       created_ms, effective_block, raw_event) VALUES (?1, ?2, x'51', NULL, NULL,
                       1000, 1, 'null')",
                    params![&[0xeeu8; 32][..], &m.0[..]],
                )
                .unwrap();
            s.conn
                .execute(
                    "INSERT INTO binding_state (npub, active_event, pending_event) VALUES (?1, ?2, NULL)",
                    params![&m.0[..], &[0xeeu8; 32][..]],
                )
                .unwrap();
            // Back to version 14: the old CHECK, no mint tables, no mode.
            s.conn
                .execute_batch(
                    "ALTER TABLE ledger_entries RENAME TO le15;
                     CREATE TABLE ledger_entries (
                       id INTEGER PRIMARY KEY, npub BLOB NOT NULL, path TEXT NOT NULL,
                       kind TEXT NOT NULL CHECK (kind IN ('credit','hub_fee','donation','payout','dust_carry')),
                       sats INTEGER NOT NULL, block_hash BLOB, snapshot_seq INTEGER, txid BLOB,
                       created_ms INTEGER NOT NULL, period_day INTEGER);
                     INSERT INTO ledger_entries SELECT id, npub, path, kind, sats, block_hash,
                       snapshot_seq, txid, created_ms, period_day FROM le15;
                     DROP TABLE le15;
                     DROP TABLE ehash_issuances; DROP TABLE ehash_blinded; DROP TABLE ehash_spent;
                     DROP TABLE ehash_redemptions; DROP TABLE ehash_keysets;
                     DROP TABLE account_positive_since;
                     DROP INDEX bindings_npub_eff;
                     ALTER TABLE bindings DROP COLUMN payout_mode;
                     CREATE INDEX IF NOT EXISTS bindings_npub_eff ON bindings (npub, effective_block);
                     UPDATE hub_meta SET value = '14' WHERE key = 'schema_version';",
                )
                .unwrap();
            assert!(s
                .conn
                .execute(
                    "INSERT INTO ledger_entries (npub, path, kind, sats, created_ms) VALUES (?1, 'federation', 'ehash_mint', 1, 1)",
                    [&m.0[..]],
                )
                .is_err());
        }
        let mut s = Store::open(Some(db_str), "normal", hub).unwrap();
        let ver: String = s
            .conn
            .query_row(
                "SELECT value FROM hub_meta WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ver, SCHEMA_VERSION.to_string());
        let ids: Vec<(i64, i64)> = s
            .conn
            .prepare("SELECT id, sats FROM ledger_entries ORDER BY id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(ids, vec![(1, 700), (2, -7)]);
        let (st, _) = s.load(ScoreLedger::new(1u128 << 63, 40)).unwrap();
        assert_eq!(st.balance(&m), 693);
        assert!(st.positive_since.contains_key(&m));
        let b = st.bindings[&m].active.as_ref().unwrap();
        assert_eq!(b.payout_mode, hubledger::nostr::PayoutMode::A);
        s.conn
            .execute(
                "INSERT INTO ledger_entries (npub, path, kind, sats, created_ms) VALUES (?1, 'federation', 'ehash_mint', 1, 1)",
                [&m.0[..]],
            )
            .unwrap();
        s.ehash_put_keyset(1, "01bb").unwrap();
        drop(s);
        // A newer build's database is refused.
        {
            let c = rusqlite::Connection::open(db_str).unwrap();
            c.execute(
                "UPDATE hub_meta SET value = ?1 WHERE key = 'schema_version'",
                [(SCHEMA_VERSION + 1).to_string()],
            )
            .unwrap();
        }
        let e = Store::open(Some(db_str), "normal", hub)
            .err()
            .unwrap()
            .to_string();
        assert!(
            e.contains(&format!("schema version {}", SCHEMA_VERSION + 1)),
            "{e}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Version 16 adds its tables in place and counts what each account was paid, so that
    /// obligations go on from there.
    #[test]
    fn schema_v15_to_v16_migration() {
        let dir = std::env::temp_dir().join(format!(
            "hb-store-v16-{}-{}",
            std::process::id(),
            hubledger::util::now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("hub.db");
        let db_str = db.to_str().unwrap();
        let hub = Key32([0x42; 32]);
        let m = Key32([0x11; 32]);
        let tables = [
            "pending_blocks",
            "spend_journal",
            "spend_allocations",
            "account_settled",
            "upstream_open_work",
            "upstream_luck",
            "upstream_forwarding",
        ];
        {
            let mut s = Store::open(Some(db_str), "normal", hub).unwrap();
            let _ = s.load(ScoreLedger::new(1u128 << 63, 40)).unwrap();
            s.durably(|tx| {
                Store::write_entries_ids(
                    tx,
                    &[
                        ehash_entry(m, Path::Federation, EntryKind::Credit, 900, 10),
                        ehash_entry(m, Path::Federation, EntryKind::Payout, -300, 20),
                        ehash_entry(m, Path::Federation, EntryKind::Payout, -200, 30),
                    ],
                )?;
                Ok(())
            })
            .unwrap();
            // Back to version 15.
            for t in tables {
                s.conn.execute(&format!("DROP TABLE {t}"), []).unwrap();
            }
            s.conn
                .execute(
                    "UPDATE hub_meta SET value = '15' WHERE key = 'schema_version'",
                    [],
                )
                .unwrap();
        }
        let mut s = Store::open(Some(db_str), "full", hub).unwrap();
        for t in tables {
            s.conn
                .query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap_or_else(|e| panic!("{t}: {e}"));
        }
        let (st, _) = s.load(ScoreLedger::new(1u128 << 63, 40)).unwrap();
        assert_eq!(st.balance(&m), 400);
        let next = Store::allocate(&s.conn, &[(m, Path::Federation, 400)]).unwrap();
        assert_eq!(
            next[0].obligation_id,
            v16::obligation_id(&m, Path::Federation, 500)
        );
        assert_eq!(s.frozen().unwrap(), (None, None));
        assert_eq!(s.anchor_outpoint().unwrap(), None);
        assert!(!s.open_work_counted().unwrap());
        drop(s);
        // Opened again, nothing is counted twice.
        let s = Store::open(Some(db_str), "full", hub).unwrap();
        let next = Store::allocate(&s.conn, &[(m, Path::Federation, 400)]).unwrap();
        assert_eq!(
            next[0].obligation_id,
            v16::obligation_id(&m, Path::Federation, 500)
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn schema_v13_to_v14_migration_and_account_tables() {
        let dir = std::env::temp_dir().join(format!(
            "hb-store-v14-{}-{}",
            std::process::id(),
            hubledger::util::now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("hub.db");
        let db_str = db.to_str().unwrap();
        let hub = Key32([0x42; 32]);

        // Seed a v13 database by opening fresh, inserting a miner, then dropping
        // the four v14 tables and resetting schema_version to 13.
        {
            let mut s = Store::open(Some(db_str), "normal", hub).unwrap();
            let _ = s.load(ScoreLedger::new(1u128 << 63, 40)).unwrap();
            let miner = Key32([0x11; 32]);
            s.conn
                .execute(
                    "INSERT INTO miners (npub, alias, first_seen_ms, last_seen_ms) VALUES (?1, ?2, ?3, ?4)",
                    params![&miner.0[..], "keep-me", 1_000i64, 2_000i64],
                )
                .unwrap();
            s.conn
                .execute_batch(
                    "DROP TABLE miner_accounts;
                     DROP TABLE account_receipts;
                     DROP TABLE account_pool_shares;
                     DROP TABLE account_outages;
                     DELETE FROM hub_meta WHERE key = 'next_account_receipt_seq';
                     UPDATE hub_meta SET value = '13' WHERE key = 'schema_version';",
                )
                .unwrap();
        }

        // Re-open: upgrades v13 -> v14 in place, preserving existing rows.
        let mut s = Store::open(Some(db_str), "normal", hub).unwrap();
        let ver: String = s
            .conn
            .query_row(
                "SELECT value FROM hub_meta WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ver, SCHEMA_VERSION.to_string());
        let (st, meta) = s.load(ScoreLedger::new(1u128 << 63, 40)).unwrap();
        assert_eq!(
            st.miners
                .get(&Key32([0x11; 32]))
                .and_then(|m| m.alias.as_deref()),
            Some("keep-me")
        );
        assert_eq!(meta.next_account_receipt_seq, 1);

        // Round-trip Arrangement 2 tables: miner_accounts, account_receipts,
        // account_pool_shares, account_outages, and known_share dedup.
        let miner = Key32([0x22; 32]);
        let aid = hubledger::account::pool_account_id("pool1", "Alice.S21");
        s.touch_miner_account(&miner, &aid, "pool1", 10_000)
            .unwrap();
        let accts = s.miner_accounts(&miner).unwrap();
        assert_eq!(accts.len(), 1);
        assert_eq!(accts[0].account_id, aid);
        assert_eq!(accts[0].pool, "pool1");

        let share_hash = Key32([0x00; 32]);
        let key = hubledger::keys::SigningKey::from_secret_bytes(&[7u8; 32]).unwrap();
        let mut ar = hubledger::account::AccountReceipt::new(
            key.pubkey(),
            miner,
            share_hash,
            0x1f00_ffff,
            aid,
            0x1e00_ffff,
            true,
            10_500,
        );
        ar.sign(&key);
        let worker = WorkerId {
            npub: miner,
            name: "rig0".into(),
            path: Path::Upstream,
        };
        let sar = StoredAccountReceipt {
            seq: 1,
            receipt: ar.clone(),
        };
        let row = AccountPoolShareRow {
            share_hash,
            account_id: aid,
            npub: miner,
            job_id: 9,
            pool_job_id: 42,
            channel_id: 1,
            target: 0x1e00_ffff,
            seq: Some(3),
            verdict: PoolVerdict::Accepted,
            code: None,
            ack_seq: Some(3),
            block: false,
            created_ms: 10_500,
            updated_ms: 10_600,
            pool: "pool1".into(),
        };
        let batch_item = BatchShareWrite {
            route: None,
            share: ShareWrite {
                worker: &worker,
                job_id: 9,
                template_id: 0,
                version: 0x2000_0000,
                ntime: 10,
                nonce: 1,
                extranonce: &[0; 8],
                share_hash,
                local_target: 0x1f00_ffff,
                weight: 1,
                snapshot_seq: 0,
                meets_federation: false,
                meets_bitcoin: false,
                accepted_ms: 10_500,
            },
            rescale: None,
            receipt: None,
            account_receipt: Some(&sar),
            account_pool_share: Some(&row),
            address_binding: None,
            new_miner: None,
            pending_block: None,
        };
        s.record_shares_batch(&[batch_item], &[], &[]).unwrap();
        assert!(s.known_share(&share_hash).unwrap().is_some());
        let (page, next) = s.account_receipts(&miner, 0, 10).unwrap();
        assert!(next.is_none());
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].seq, 1);
        assert_eq!(page[0].receipt.to_bytes(), ar.to_bytes());

        let ps = s.account_pool_shares(&miner, 0, i64::MAX as u64).unwrap();
        assert_eq!(ps.len(), 1);
        assert_eq!(ps[0].verdict, PoolVerdict::Accepted);

        let oid = s.open_account_outage(&aid, 20_000, "link lost").unwrap();
        assert_eq!(s.close_account_outage(Some(oid), 25_000).unwrap(), 1);
        let outs = s
            .account_outages_for_ids(&[aid], 0, i64::MAX as u64)
            .unwrap();
        assert_eq!(outs.len(), 1);
        assert_eq!((outs[0].start_ms, outs[0].end_ms), (20_000, Some(25_000)));

        // A future schema version must be refused by this build.
        s.conn
            .execute(
                "UPDATE hub_meta SET value = ?1 WHERE key = 'schema_version'",
                [(SCHEMA_VERSION + 1).to_string()],
            )
            .unwrap();
        drop(s);
        let err = Store::open(Some(db_str), "normal", hub).err().unwrap();
        assert!(
            err.to_string().contains("schema version"),
            "unexpected error: {err:#}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn account_tables_prune_page_and_recover_stale_on_restart() {
        let dir = std::env::temp_dir().join(format!(
            "hb-acct-prune-{}-{}",
            std::process::id(),
            hubledger::util::now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("hub.db");
        let db_str = db.to_str().unwrap();
        let hub = Key32([0x55; 32]);
        let key = hubledger::keys::SigningKey::from_secret_bytes(&[9u8; 32]).unwrap();
        let miner = Key32([0x33; 32]);
        let aid_old = hubledger::account::pool_account_id("pool1", "old.acct");
        let aid_new = hubledger::account::pool_account_id("pool1", "new.acct");
        let day_ms = DAY_MS as u64;
        let old_ms = 10 * day_ms + 1_000;
        let new_ms = 50 * day_ms + 1_000;
        let cutoff_ms = 30 * day_ms;

        {
            let mut s = Store::open(Some(db_str), "normal", hub).unwrap();
            s.touch_miner_account(&miner, &aid_old, "pool1", old_ms)
                .unwrap();
            s.touch_miner_account(&miner, &aid_new, "pool1", new_ms)
                .unwrap();

            let worker = WorkerId {
                npub: miner,
                name: "r0".into(),
                path: Path::Upstream,
            };
            let make_ar = |seq: u64, hbyte: u8, aid: Key32, ts: u64| {
                let mut ar = hubledger::account::AccountReceipt::new(
                    key.pubkey(),
                    miner,
                    Key32([hbyte; 32]),
                    0x1f00_ffff,
                    aid,
                    0x1e00_ffff,
                    true,
                    ts,
                );
                ar.sign(&key);
                StoredAccountReceipt { seq, receipt: ar }
            };
            let ar_old = make_ar(1, 0x01, aid_old, old_ms);
            let ar_new = make_ar(2, 0x02, aid_new, new_ms);
            let ps_old = AccountPoolShareRow {
                share_hash: Key32([0x01; 32]),
                account_id: aid_old,
                npub: miner,
                job_id: 1,
                pool_job_id: 1,
                channel_id: 1,
                target: 0x1e00_ffff,
                seq: Some(1),
                verdict: PoolVerdict::Accepted,
                code: None,
                ack_seq: Some(1),
                block: false,
                created_ms: old_ms,
                updated_ms: old_ms + 100,
                pool: "pool1".into(),
            };
            let ps_new = AccountPoolShareRow {
                share_hash: Key32([0x02; 32]),
                account_id: aid_new,
                npub: miner,
                job_id: 2,
                pool_job_id: 2,
                channel_id: 1,
                target: 0x1e00_ffff,
                seq: Some(2),
                verdict: PoolVerdict::Accepted,
                code: None,
                ack_seq: Some(2),
                block: false,
                created_ms: new_ms,
                updated_ms: new_ms + 100,
                pool: "pool1".into(),
            };
            let ps_pending = AccountPoolShareRow {
                share_hash: Key32([0x03; 32]),
                account_id: aid_new,
                npub: miner,
                job_id: 3,
                pool_job_id: 3,
                channel_id: 1,
                target: 0x1e00_ffff,
                seq: None,
                verdict: PoolVerdict::Pending,
                code: None,
                ack_seq: None,
                block: false,
                created_ms: new_ms + 50,
                updated_ms: new_ms + 50,
                pool: "pool1".into(),
            };
            let ps_submitted = AccountPoolShareRow {
                share_hash: Key32([0x04; 32]),
                account_id: aid_new,
                npub: miner,
                job_id: 4,
                pool_job_id: 4,
                channel_id: 1,
                target: 0x1e00_ffff,
                seq: Some(4),
                verdict: PoolVerdict::Submitted,
                code: None,
                ack_seq: None,
                block: false,
                created_ms: new_ms + 60,
                updated_ms: new_ms + 60,
                pool: "pool1".into(),
            };
            let items = [
                BatchShareWrite {
                    route: None,
                    share: ShareWrite {
                        worker: &worker,
                        job_id: 1,
                        template_id: 0,
                        version: 0x2000_0000,
                        ntime: 1,
                        nonce: 1,
                        extranonce: &[0; 8],
                        share_hash: Key32([0x01; 32]),
                        local_target: 0x1f00_ffff,
                        weight: 1,
                        snapshot_seq: 0,
                        meets_federation: false,
                        meets_bitcoin: false,
                        accepted_ms: old_ms,
                    },
                    rescale: None,
                    receipt: None,
                    account_receipt: Some(&ar_old),
                    account_pool_share: Some(&ps_old),
                    address_binding: None,
                    new_miner: None,
                    pending_block: None,
                },
                BatchShareWrite {
                    route: None,
                    share: ShareWrite {
                        worker: &worker,
                        job_id: 2,
                        template_id: 0,
                        version: 0x2000_0000,
                        ntime: 2,
                        nonce: 2,
                        extranonce: &[0; 8],
                        share_hash: Key32([0x02; 32]),
                        local_target: 0x1f00_ffff,
                        weight: 1,
                        snapshot_seq: 0,
                        meets_federation: false,
                        meets_bitcoin: false,
                        accepted_ms: new_ms,
                    },
                    rescale: None,
                    receipt: None,
                    account_receipt: Some(&ar_new),
                    account_pool_share: Some(&ps_new),
                    address_binding: None,
                    new_miner: None,
                    pending_block: None,
                },
            ];
            s.record_shares_batch(&items, &[], &[]).unwrap();
            // A verdict alone adds no row.
            let without_receipts = [ps_pending, ps_submitted];
            s.set_account_pool_verdicts(&without_receipts).unwrap();
            assert_eq!(s.count("account_pool_shares").unwrap(), 2);
            for row in &without_receipts {
                Store::write_account_pool_share(&s.conn, row).unwrap();
            }

            // Paging across 4 pool shares with limit=2.
            let (p1, n1) = s
                .account_pool_shares_paged(&miner, 0, 0, u64::MAX, 2)
                .unwrap();
            assert_eq!(p1.len(), 2);
            let after1 = n1.expect("next cursor");
            let (p2, n2) = s
                .account_pool_shares_paged(&miner, after1, 0, u64::MAX, 2)
                .unwrap();
            assert_eq!(p2.len(), 2);
            assert!(n2.is_none());

            // Closed old outage (prunable), recent closed outage, and open old outage (kept).
            let o_old = s.open_account_outage(&aid_old, old_ms, "old").unwrap();
            s.close_account_outage(Some(o_old), old_ms + 5_000).unwrap();
            let o_new = s.open_account_outage(&aid_new, new_ms, "new").unwrap();
            s.close_account_outage(Some(o_new), new_ms + 5_000).unwrap();
            let _o_open = s
                .open_account_outage(&aid_new, old_ms, "still-open")
                .unwrap();

            // Prune at cutoff_ms: old rows deleted, recent & open rows preserved.
            assert_eq!(s.prune_account_receipts(cutoff_ms, 100).unwrap(), 1);
            assert_eq!(s.prune_account_pool_shares(cutoff_ms, 100).unwrap(), 1);
            assert_eq!(s.prune_account_outages(cutoff_ms, 100).unwrap(), 1);
            assert_eq!(s.prune_idle_miner_accounts(cutoff_ms, 100).unwrap(), 1);

            assert_eq!(s.account_receipts(&miner, 0, 100).unwrap().0.len(), 1);
            assert_eq!(s.account_pool_shares(&miner, 0, u64::MAX).unwrap().len(), 3);
            assert_eq!(
                s.account_outages_for_ids(&[aid_old, aid_new], 0, u64::MAX)
                    .unwrap()
                    .len(),
                2
            );
            let remaining_accts = s.miner_accounts(&miner).unwrap();
            assert_eq!(remaining_accts.len(), 1);
            assert_eq!(remaining_accts[0].account_id, aid_new);
        }

        // Re-open Store: leftover `pending` and `submitted` rows become `unconfirmed`/`hub-restart`.
        {
            let s = Store::open(Some(db_str), "normal", hub).unwrap();
            let rows = s.account_pool_shares(&miner, 0, u64::MAX).unwrap();
            assert_eq!(rows.len(), 3);
            let accepted = rows
                .iter()
                .filter(|r| r.verdict == PoolVerdict::Accepted)
                .count();
            let restarted = rows
                .iter()
                .filter(|r| {
                    r.verdict == PoolVerdict::Unconfirmed
                        && r.code.as_deref() == Some("hub-restart")
                })
                .count();
            assert_eq!(accepted, 1);
            assert_eq!(restarted, 2);

            let summary = s
                .account_pool_share_summary_by_day(&miner, 0, u64::MAX)
                .unwrap();
            assert_eq!(summary.len(), 2);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
