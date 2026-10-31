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
//! database is upgraded in place).

use crate::state::*;
use anyhow::{bail, Context, Result};
use hubledger::nostr::Event;
use hubledger::scoring::{ScoreLedger, StoredScore};
use hubledger::types::{
    leaves_from_bytes, leaves_to_bytes, Path, Receipt, Rescale, SnapshotHeader,
};
use hubledger::util::Key32;
use hubledger::Hash32;
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use std::collections::{BTreeMap, HashMap, HashSet};

const SCHEMA_VERSION: i64 = 2;
const PATH: &str = "federation";

const SCHEMA: &str = r#"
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
  raw_event       TEXT NOT NULL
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
CREATE TABLE IF NOT EXISTS scores (
  npub            BLOB NOT NULL,
  path            TEXT NOT NULL,
  stored_score    TEXT NOT NULL,
  PRIMARY KEY (npub, path)
);
CREATE TABLE IF NOT EXISTS ledger_state (
  path            TEXT PRIMARY KEY,
  d_fp            TEXT NOT NULL,
  scale_gen       INTEGER NOT NULL,
  total_stored    TEXT NOT NULL,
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
CREATE INDEX IF NOT EXISTS receipts_npub_seq ON receipts (npub, seq);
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
  PRIMARY KEY (snapshot_seq, path)
);
CREATE INDEX IF NOT EXISTS snapshots_prunable ON snapshots (template_id) WHERE referenced_by IS NULL;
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
-- ADR-005: what a hub-share forwarded to a P2Poolv2 node committed. The node's
-- API gives the share's header but not its coinbase, so the hub keeps both for
-- auditors (/hubshare). Added without a schema bump: older databases gain the
-- empty table on open. Never pruned, like hub_shares.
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
CREATE TABLE IF NOT EXISTS ledger_entries (
  id              INTEGER PRIMARY KEY,
  npub            BLOB NOT NULL,
  path            TEXT NOT NULL,
  kind            TEXT NOT NULL CHECK (kind IN ('credit','hub_fee','donation','payout','dust_carry')),
  sats            INTEGER NOT NULL,
  block_hash      BLOB,
  snapshot_seq    INTEGER,
  txid            BLOB,
  created_ms      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS entries_npub ON ledger_entries (npub, created_ms);
CREATE TABLE IF NOT EXISTS distributions (
  txid            BLOB PRIMARY KEY,
  created_ms      INTEGER NOT NULL,
  broadcast_ms    INTEGER,
  confirmed_height INTEGER,
  fee_sats        INTEGER NOT NULL,
  status          TEXT NOT NULL CHECK (status IN ('built','broadcast','confirmed','replaced'))
);
CREATE TABLE IF NOT EXISTS distribution_outputs (
  txid            BLOB NOT NULL,
  vout            INTEGER NOT NULL,
  npub            BLOB NOT NULL,
  script          BLOB NOT NULL,
  sats            INTEGER NOT NULL,
  PRIMARY KEY (txid, vout)
);
CREATE TABLE IF NOT EXISTS standalone_blocks (
  block_hash      BLOB PRIMARY KEY,
  height          INTEGER NOT NULL,
  value           INTEGER NOT NULL,
  snapshot_seq    INTEGER NOT NULL,
  paid            INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS pay_scripts (
  npub            BLOB PRIMARY KEY,
  script          BLOB NOT NULL
);
"#;

/// Counters kept in `hub_meta` that the reference schema has no column for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Meta {
    pub next_template_id: u64,
    pub next_receipt_seq: u64,
    pub next_job_id: u64,
    pub last_distribution_ms: u64,
}

/// What one accepted share writes, beside the ledger itself.
pub struct ShareWrite<'a> {
    pub worker_key: &'a str,
    pub npub: Key32,
    pub worker: &'a str,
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

/// Bytes on disk per table and index (from SQLite's `dbstat`, when compiled in).
#[derive(Debug, Clone, Default)]
pub struct SizeReport {
    pub total_bytes: u64,
    /// `(object, table it belongs to, bytes)`.
    pub by_object: Vec<(String, String, u64)>,
}

pub struct Store {
    conn: Connection,
    hub: Key32,
    worker_ids: HashMap<String, i64>,
    dirty_workers: HashSet<String>,
    dirty_miners: HashSet<Key32>,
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
    }
}

fn kind_of(s: &str) -> rusqlite::Result<EntryKind> {
    Ok(match s {
        "credit" => EntryKind::Credit,
        "hub_fee" => EntryKind::HubFee,
        "donation" => EntryKind::Donation,
        "payout" => EntryKind::Payout,
        "dust_carry" => EntryKind::DustCarry,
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
            // Version 2 adds address bindings (`raw_event` may be `null`); the
            // tables are unchanged, so a version-1 database only needs the
            // version raised, which stops an older build from misreading it.
            Some(v) if v == "1" => {
                conn.execute(
                    "UPDATE hub_meta SET value = ?1 WHERE key = 'schema_version'",
                    [SCHEMA_VERSION.to_string()],
                )?;
            }
            Some(v) => bail!("database schema version {v}, this build reads {SCHEMA_VERSION}"),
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
            Some(h) => bail!("database belongs to hub {h}, not {}", hub.hex()),
        }
        let mut worker_ids = HashMap::new();
        {
            let mut st = conn.prepare("SELECT id, npub, name FROM workers")?;
            let rows = st.query_map([], |r| {
                Ok((r.get::<_, i64>(0)?, key(r.get(1)?)?, r.get::<_, String>(2)?))
            })?;
            for row in rows {
                let (id, npub, name) = row?;
                worker_ids.insert(format!("{}.{}", npub.hex(), name), id);
            }
        }
        Ok(Self {
            conn,
            hub,
            worker_ids,
            dirty_workers: HashSet::new(),
            dirty_miners: HashSet::new(),
        })
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    fn meta_get(&self, k: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM hub_meta WHERE key = ?1", [k], |r| {
                r.get(0)
            })
            .optional()?)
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

    /// Write the initial ledger row for a fresh database.
    pub fn init(&mut self, state: &HubState) -> Result<()> {
        let tx = self.conn.transaction()?;
        Self::write_ledger_state(&tx, &state.ledger, state.next_snapshot_seq)?;
        Self::put_meta_tx(&tx, "alpha_fp", state.ledger.alpha_fp.to_string())?;
        Self::put_meta_tx(
            &tx,
            "rescale_log2_threshold",
            state.ledger.rescale_log2_threshold.to_string(),
        )?;
        tx.commit()?;
        Ok(())
    }

    fn write_ledger_state(
        tx: &Transaction<'_>,
        l: &ScoreLedger,
        next_snapshot_seq: u32,
    ) -> rusqlite::Result<()> {
        tx.execute(
            "INSERT INTO ledger_state (path, d_fp, scale_gen, total_stored, next_snapshot_seq)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (path) DO UPDATE SET d_fp = excluded.d_fp, scale_gen = excluded.scale_gen,
               total_stored = excluded.total_stored, next_snapshot_seq = excluded.next_snapshot_seq",
            params![
                PATH,
                l.d_fp.to_string(),
                l.scale_gen,
                l.total_stored.to_string(),
                next_snapshot_seq
            ],
        )?;
        Ok(())
    }

    fn write_score(tx: &Transaction<'_>, npub: &Key32, score: u128) -> rusqlite::Result<()> {
        tx.prepare_cached(
            "INSERT INTO scores (npub, path, stored_score) VALUES (?1, ?2, ?3)
             ON CONFLICT (npub, path) DO UPDATE SET stored_score = excluded.stored_score",
        )?
        .execute(params![blob(npub), PATH, score.to_string()])?;
        Ok(())
    }

    fn worker_id(&mut self, wkey: &str, npub: &Key32, name: &str) -> rusqlite::Result<i64> {
        if let Some(id) = self.worker_ids.get(wkey) {
            return Ok(*id);
        }
        self.conn.execute(
            "INSERT INTO workers (npub, name, path) VALUES (?1, ?2, ?3)
             ON CONFLICT (npub, name, path) DO NOTHING",
            params![blob(npub), name, PATH],
        )?;
        let id: i64 = self.conn.query_row(
            "SELECT id FROM workers WHERE npub = ?1 AND name = ?2 AND path = ?3",
            params![blob(npub), name, PATH],
            |r| r.get(0),
        )?;
        self.worker_ids.insert(wkey.to_string(), id);
        Ok(id)
    }

    /// The hot path: one transaction per accepted share. `receipt` is `None` only
    /// when the withhold-receipt cheat is on; `rescale` carries a rescale this
    /// share triggered (all scores are rewritten with it).
    pub fn record_share(
        &mut self,
        s: &ShareWrite<'_>,
        ledger: &ScoreLedger,
        next_snapshot_seq: u32,
        rescale: Option<&Rescale>,
        receipt: Option<&StoredReceipt>,
        new_miner: Option<&MinerRow>,
    ) -> Result<()> {
        let worker_id = self.worker_id(s.worker_key, &s.npub, s.worker)?;
        self.dirty_workers.insert(s.worker_key.to_string());
        self.dirty_miners.insert(s.npub);
        let tx = self.conn.transaction()?;
        tx.prepare_cached(
            "INSERT INTO shares (worker_id, path, job_id, template_id, version, ntime, nonce,
               extranonce2, share_hash, local_target, weight, snapshot_seq, meets_federation,
               meets_bitcoin, accepted_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        )?
        .execute(params![
            worker_id,
            PATH,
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
        if let Some(sr) = receipt {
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
        if let Some(ev) = rescale {
            tx.execute(
                "INSERT INTO rescales (path, scale_gen_new, scale_gen_old, factor_fp, at_snapshot_seq, sig)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    PATH,
                    ev.scale_gen_new,
                    ev.scale_gen_old,
                    ev.factor_fp.to_string(),
                    ev.at_snapshot_seq,
                    &ev.sig[..]
                ],
            )?;
            for (npub, sc) in &ledger.scores {
                Self::write_score(&tx, npub, sc.0)?;
            }
        } else {
            Self::write_score(&tx, &s.npub, ledger.stored(&s.npub))?;
        }
        tx.prepare_cached(
            "UPDATE ledger_state SET d_fp = ?2, scale_gen = ?3, total_stored = ?4,
               next_snapshot_seq = ?5 WHERE path = ?1",
        )?
        .execute(params![
            PATH,
            ledger.d_fp.to_string(),
            ledger.scale_gen,
            ledger.total_stored.to_string(),
            next_snapshot_seq
        ])?;
        if let Some(m) = new_miner {
            Self::write_miner(&tx, &s.npub, m)?;
        }
        tx.commit()?;
        Ok(())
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

    pub fn note_worker(&mut self, wkey: &str) {
        self.dirty_workers.insert(wkey.to_string());
    }

    /// Write worker counters and miner last-seen times changed since the last flush,
    /// plus the counters in `hub_meta`. Runs on every template refresh.
    pub fn flush(&mut self, state: &HubState, meta: Meta) -> Result<()> {
        let workers: Vec<String> = self.dirty_workers.drain().collect();
        let mut ids = Vec::with_capacity(workers.len());
        for wk in &workers {
            if let Some((npub_hex, name)) = wk.split_once('.') {
                if let Ok(npub) = Key32::from_hex(npub_hex) {
                    ids.push((wk, self.worker_id(wk, &npub, name)?));
                }
            }
        }
        let tx = self.conn.transaction()?;
        for (wk, id) in ids {
            if let Some(w) = state.workers.get(wk) {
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
        Ok(())
    }

    fn write_meta(tx: &Transaction<'_>, m: Meta) -> rusqlite::Result<()> {
        Self::put_meta_tx(tx, "next_template_id", m.next_template_id.to_string())?;
        Self::put_meta_tx(tx, "next_receipt_seq", m.next_receipt_seq.to_string())?;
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
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO snapshots (snapshot_seq, path, scale_gen, d_at_snapshot, total_stored,
               leaf_count, tree_root, hub_ledger_root, donation_bps_committed, template_id,
               taken_at_ms, leaves, referenced_by)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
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
            ],
        )?;
        Self::write_ledger_state(&tx, ledger, next_snapshot_seq)?;
        Self::write_meta(&tx, meta)?;
        tx.commit()?;
        Ok(())
    }

    pub fn set_snapshot_referenced(&mut self, seq: u32, by: &Key32) -> Result<()> {
        self.conn.execute(
            "UPDATE snapshots SET referenced_by = ?3 WHERE snapshot_seq = ?1 AND path = ?2",
            params![seq, PATH, blob(by)],
        )?;
        Ok(())
    }

    pub fn snapshot(&self, seq: u32) -> Result<Option<StoredSnapshot>> {
        let hub = self.hub;
        let row = self
            .conn
            .query_row(
                "SELECT scale_gen, d_at_snapshot, total_stored, leaf_count, tree_root,
                   donation_bps_committed, template_id, taken_at_ms, leaves, referenced_by
                 FROM snapshots WHERE snapshot_seq = ?1 AND path = ?2",
                params![seq, PATH],
                |r| {
                    Ok((
                        SnapshotHeader {
                            hub_npub: hub,
                            path: Path::Federation,
                            snapshot_seq: seq,
                            scale_gen: r.get(0)?,
                            d_at_snapshot: u128_of(r.get(1)?)?,
                            total_stored: u128_of(r.get(2)?)?,
                            leaf_count: r.get(3)?,
                            tree_root: key(r.get(4)?)?,
                            donation_bps_committed: r.get(5)?,
                            taken_at_ms: r.get::<_, i64>(7)? as u64,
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
            header,
            leaves: leaves_from_bytes(&leaves)
                .map_err(|e| anyhow::anyhow!("snapshot {seq} leaves: {e:?}"))?,
            template_id,
            referenced_by: referenced_by.map(key).transpose()?,
        }))
    }

    pub fn put_hub_share(&mut self, r: &HubShareRow) -> Result<()> {
        self.conn.execute(
            "INSERT INTO hub_shares (share_hash, snapshot_seq, height, sent_ms, acked, accepted,
               reason, block_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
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
        self.conn.execute(
            "INSERT INTO standalone_blocks (block_hash, height, value, snapshot_seq, paid)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (block_hash) DO UPDATE SET paid = excluded.paid",
            params![
                blob(&b.block_hash),
                b.height,
                b.value as i64,
                b.snapshot_seq,
                b.paid
            ],
        )?;
        Ok(())
    }

    /// A window payout, its per-share split, the ledger entries it credits and the
    /// payout scripts it commits, in one transaction.
    pub fn put_window_payout(
        &mut self,
        w: &WindowPayoutRow,
        entries: &[LedgerEntry],
        scripts: &[(Key32, Vec<u8>)],
    ) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO window_payouts (block_hash, path, height, total_sats, donation_sats,
               received_ms, matured_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
            params![
                blob(&w.block_hash),
                PATH,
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
        Self::write_entries(&tx, entries)?;
        for (npub, script) in scripts {
            tx.execute(
                "INSERT INTO pay_scripts (npub, script) VALUES (?1, ?2)
                 ON CONFLICT (npub) DO UPDATE SET script = excluded.script",
                params![blob(npub), script],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    fn write_entries(tx: &Transaction<'_>, entries: &[LedgerEntry]) -> rusqlite::Result<()> {
        let mut st = tx.prepare_cached(
            "INSERT INTO ledger_entries (npub, path, kind, sats, block_hash, snapshot_seq, txid,
               created_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;
        for e in entries {
            st.execute(params![
                blob(&e.npub),
                PATH,
                kind_str(e.kind),
                e.sats,
                e.block_hash.map(|k| k.0.to_vec()),
                e.snapshot_seq,
                e.txid.map(|k| k.0.to_vec()),
                e.created_ms as i64
            ])?;
        }
        Ok(())
    }

    pub fn put_distribution(
        &mut self,
        d: &Distribution,
        entries: &[LedgerEntry],
        meta: Meta,
    ) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO distributions (txid, created_ms, broadcast_ms, fee_sats, status)
             VALUES (?1, ?2, ?2, 0, 'broadcast')",
            params![blob(&d.txid), d.created_ms as i64],
        )?;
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
        Self::write_entries(&tx, entries)?;
        Self::write_meta(&tx, meta)?;
        tx.commit()?;
        Ok(())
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
               created_ms, effective_block, raw_event) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                hex::decode(&b.event_id)?,
                blob(npub),
                b.payout_script,
                b.donation_bps,
                b.alias,
                (b.created_at * 1000) as i64,
                b.effective_block,
                serde_json::to_string(&b.raw_event)?,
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

    fn write_binding_state(tx: &Transaction<'_>, npub: &Key32, st: &BindingState) -> Result<()> {
        let id = |b: &Option<Binding>| -> Result<Option<Vec<u8>>> {
            Ok(match b {
                Some(b) => Some(hex::decode(&b.event_id)?),
                None => None,
            })
        };
        tx.execute(
            "INSERT INTO binding_state (npub, active_event, pending_event) VALUES (?1, ?2, ?3)
             ON CONFLICT (npub) DO UPDATE SET active_event = excluded.active_event,
               pending_event = excluded.pending_event",
            params![blob(npub), id(&st.active)?, id(&st.pending)?],
        )?;
        Ok(())
    }

    pub fn put_binding_state(&mut self, npub: &Key32, st: &BindingState) -> Result<()> {
        let tx = self.conn.transaction()?;
        Self::write_binding_state(&tx, npub, st)?;
        tx.commit()?;
        Ok(())
    }

    fn receipt_row(hub: Key32, r: &rusqlite::Row<'_>) -> rusqlite::Result<StoredReceipt> {
        let path: String = r.get(3)?;
        Ok(StoredReceipt {
            seq: r.get::<_, i64>(0)? as u64,
            receipt: Receipt {
                hub_npub: hub,
                path: Path::parse(&path).unwrap_or(Path::Federation),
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

    /// Receipts for `npub` with `seq > since`, oldest first, up to `limit`.
    pub fn receipts_after(
        &self,
        npub: &Key32,
        since: u64,
        limit: usize,
    ) -> Result<Vec<StoredReceipt>> {
        let hub = self.hub;
        let mut st = self.conn.prepare_cached(&format!(
            "SELECT {} FROM receipts WHERE npub = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3",
            Self::RECEIPT_COLS
        ))?;
        let rows = st.query_map(
            params![blob(npub), since.min(i64::MAX as u64) as i64, limit as i64],
            |r| Self::receipt_row(hub, r),
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The newest `limit` receipts for `npub`, newest first.
    pub fn receipts_recent(&self, npub: &Key32, limit: usize) -> Result<Vec<StoredReceipt>> {
        let hub = self.hub;
        let mut st = self.conn.prepare_cached(&format!(
            "SELECT {} FROM receipts WHERE npub = ?1 ORDER BY seq DESC LIMIT ?2",
            Self::RECEIPT_COLS
        ))?;
        let rows = st.query_map(params![blob(npub), limit as i64], |r| {
            Self::receipt_row(hub, r)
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

    /// The `accepted_ms` of the share `n` places from the newest, or `None` when
    /// fewer than `n` shares are stored. Used for "keep two windows".
    pub fn share_time_at_depth(&self, n: u64) -> Result<Option<u64>> {
        Ok(self
            .conn
            .query_row(
                "SELECT accepted_ms FROM shares ORDER BY id DESC LIMIT 1 OFFSET ?1",
                [n.min(i64::MAX as u64) as i64],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .map(|v| v as u64))
    }

    /// Delete up to `batch` shares accepted before `cutoff_ms` that no hub-share
    /// references. Shares are inserted in time order, so the expired rows are a
    /// prefix of the id order and both statements stop at the boundary.
    pub fn prune_shares(&mut self, cutoff_ms: u64, batch: usize) -> Result<usize> {
        let boundary: i64 = self.conn.query_row(
            "SELECT COALESCE(
               (SELECT id FROM shares WHERE accepted_ms >= ?1 ORDER BY id LIMIT 1),
               (SELECT IFNULL(MAX(id), 0) + 1 FROM shares))",
            [cutoff_ms as i64],
            |r| r.get(0),
        )?;
        let n = self.conn.execute(
            "DELETE FROM shares WHERE id IN (
               SELECT s.id FROM shares s WHERE s.id < ?1
                 AND NOT EXISTS (SELECT 1 FROM hub_shares h WHERE h.share_hash = s.share_hash)
               ORDER BY s.id LIMIT ?2)",
            params![boundary, batch as i64],
        )?;
        Ok(n)
    }

    /// Delete unreferenced snapshots whose job set is stale (template older than
    /// `min_live_template`), never `keep_seq` (the newest). Referenced snapshots stay.
    pub fn prune_snapshots(&mut self, min_live_template: u64, keep_seq: u32) -> Result<usize> {
        Ok(self.conn.execute(
            "DELETE FROM snapshots WHERE referenced_by IS NULL AND template_id < ?1
               AND snapshot_seq <> ?2",
            params![min_live_template as i64, keep_seq],
        )?)
    }

    /// The receipt cutoff for `days` of retention at `now_ms`: receipts whose credit
    /// a matured paying block committed (snapshot_seq below the newest snapshot paid
    /// by a block that matured at least `days` ago) and that are themselves that old.
    /// `None` when no block has matured that long ago.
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

    /// Delete up to `batch` receipts below the cutoff from `receipt_cutoff`. Receipts
    /// are issued in seq order with non-decreasing snapshot_seq and time, so the
    /// deletable rows are a prefix.
    pub fn prune_receipts(
        &mut self,
        below_snapshot: u32,
        cut_ms: u64,
        batch: usize,
    ) -> Result<usize> {
        let boundary: i64 = self.conn.query_row(
            "SELECT COALESCE(
               (SELECT seq FROM receipts WHERE snapshot_seq >= ?1 OR unix_ms > ?2 ORDER BY seq LIMIT 1),
               (SELECT IFNULL(MAX(seq), 0) + 1 FROM receipts))",
            params![below_snapshot, cut_ms as i64],
            |r| r.get(0),
        )?;
        Ok(self.conn.execute(
            "DELETE FROM receipts WHERE seq IN (
               SELECT seq FROM receipts WHERE seq < ?1 ORDER BY seq LIMIT ?2)",
            params![boundary, batch as i64],
        )?)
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
            self.init(&st)?;
            return Ok((
                st,
                Meta {
                    next_template_id: 1,
                    next_receipt_seq: 1,
                    next_job_id: 1,
                    last_distribution_ms: 0,
                },
            ));
        }
        let c = &self.conn;
        if let Some(a) = self.meta_get("alpha_fp")? {
            st.ledger.alpha_fp = a.parse().context("hub_meta alpha_fp")?;
        }
        if let Some(t) = self.meta_u64("rescale_log2_threshold")? {
            st.ledger.rescale_log2_threshold = t as u32;
        }
        let (d, gen, total, next_seq) = c.query_row(
            "SELECT d_fp, scale_gen, total_stored, next_snapshot_seq FROM ledger_state WHERE path = ?1",
            [PATH],
            |r| {
                Ok((
                    u128_of(r.get(0)?)?,
                    r.get::<_, u16>(1)?,
                    u128_of(r.get(2)?)?,
                    r.get::<_, u32>(3)?,
                ))
            },
        )?;
        st.ledger.d_fp = d;
        st.ledger.scale_gen = gen;
        st.ledger.total_stored = total;
        st.next_snapshot_seq = next_seq;
        {
            let mut q = c.prepare("SELECT npub, stored_score FROM scores WHERE path = ?1")?;
            for row in q.query_map([PATH], |r| Ok((key(r.get(0)?)?, u128_of(r.get(1)?)?)))? {
                let (k, v) = row?;
                st.ledger.scores.insert(k, StoredScore(v));
            }
        }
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
            let mut by_id: HashMap<Vec<u8>, Binding> = HashMap::new();
            let mut q = c.prepare(
                "SELECT event_id, payout_script, donation_bps, alias, created_ms, effective_block,
                   raw_event FROM bindings",
            )?;
            let rows = q.query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Option<u16>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, u32>(5)?,
                    r.get::<_, String>(6)?,
                ))
            })?;
            for row in rows {
                let (id, script, bps, alias, created_ms, eff, raw) = row?;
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
                "SELECT npub, name, last_share_ms, accepted, stale, rejected, best_share_diff
                 FROM workers WHERE path = ?1",
            )?;
            let rows = q.query_map([PATH], |r| {
                Ok((
                    key(r.get(0)?)?,
                    r.get::<_, String>(1)?,
                    WorkerStats {
                        last_share_ms: r.get::<_, Option<i64>>(2)?.unwrap_or(0) as u64,
                        accepted: r.get::<_, i64>(3)? as u64,
                        stale: r.get::<_, i64>(4)? as u64,
                        rejected: r.get::<_, i64>(5)? as u64,
                        best_share_diff: r.get(6)?,
                        recent: Default::default(),
                    },
                ))
            })?;
            for row in rows {
                let (npub, name, w) = row?;
                st.workers.insert(format!("{}.{}", npub.hex(), name), w);
            }
        }
        {
            let hub = self.hub;
            let mut q = c.prepare(
                "SELECT scale_gen_old, scale_gen_new, factor_fp, at_snapshot_seq, sig
                 FROM rescales WHERE path = ?1 ORDER BY scale_gen_new",
            )?;
            for row in q.query_map([PATH], |r| {
                Ok(Rescale {
                    hub_npub: hub,
                    path: Path::Federation,
                    scale_gen_old: r.get(0)?,
                    scale_gen_new: r.get(1)?,
                    factor_fp: u128_of(r.get(2)?)?,
                    at_snapshot_seq: r.get(3)?,
                    sig: sig64(r.get(4)?)?,
                })
            })? {
                st.rescales.push(row?);
            }
        }
        {
            let mut q = c.prepare(
                "SELECT share_hash, snapshot_seq, height, sent_ms, accepted, reason, block_hash
                 FROM hub_shares ORDER BY sent_ms, rowid",
            )?;
            for row in q.query_map([], |r| {
                Ok(HubShareRow {
                    share_hash: key(r.get(0)?)?,
                    snapshot_seq: r.get(1)?,
                    height: r.get(2)?,
                    sent_ms: r.get::<_, i64>(3)? as u64,
                    accepted: r.get(4)?,
                    reason: r.get(5)?,
                    block: r.get::<_, Option<Vec<u8>>>(6)?.is_some(),
                })
            })? {
                st.hub_shares.push(row?);
            }
        }
        {
            let mut shares: HashMap<Key32, Vec<PaidShareRow>> = HashMap::new();
            let mut q = c.prepare(
                "SELECT block_hash, share_hash, snapshot_seq, sats FROM payout_shares
                 ORDER BY rowid",
            )?;
            for row in q.query_map([], |r| {
                Ok((
                    key(r.get(0)?)?,
                    PaidShareRow {
                        share_hash: key(r.get(1)?)?,
                        snapshot_seq: r.get(2)?,
                        sats: r.get::<_, i64>(3)? as u64,
                    },
                ))
            })? {
                let (b, s) = row?;
                shares.entry(b).or_default().push(s);
            }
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
                let mut w = row?;
                w.shares = shares.remove(&w.block_hash).unwrap_or_default();
                st.window_payouts.push(w);
            }
        }
        {
            let mut q = c.prepare(
                "SELECT npub, kind, sats, block_hash, snapshot_seq, txid, created_ms
                 FROM ledger_entries ORDER BY id",
            )?;
            for row in q.query_map([], |r| {
                Ok(LedgerEntry {
                    npub: key(r.get(0)?)?,
                    kind: kind_of(&r.get::<_, String>(1)?)?,
                    sats: r.get(2)?,
                    block_hash: r.get::<_, Option<Vec<u8>>>(3)?.map(key).transpose()?,
                    snapshot_seq: r.get(4)?,
                    txid: r.get::<_, Option<Vec<u8>>>(5)?.map(key).transpose()?,
                    created_ms: r.get::<_, i64>(6)? as u64,
                })
            })? {
                st.push_entries([row?]);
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
                "SELECT block_hash, height, value, snapshot_seq, paid FROM standalone_blocks
                 ORDER BY height, rowid",
            )?;
            for row in q.query_map([], |r| {
                Ok(StandaloneBlock {
                    block_hash: key(r.get(0)?)?,
                    height: r.get(1)?,
                    value: r.get::<_, i64>(2)? as u64,
                    snapshot_seq: r.get(3)?,
                    paid: r.get(4)?,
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
        let meta = Meta {
            next_template_id: self.meta_u64("next_template_id")?.unwrap_or(1),
            next_receipt_seq: self
                .meta_u64("next_receipt_seq")?
                .unwrap_or(1)
                .max(max_receipt as u64 + 1),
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
        st.last_distribution_ms = meta.last_distribution_ms;
        Ok((st, meta))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> Store {
        Store::open(None, "full", Key32([7; 32])).unwrap()
    }

    fn share(s: &mut Store, i: u64, ms: u64) -> Key32 {
        let mut h = [0u8; 32];
        h[..8].copy_from_slice(&i.to_le_bytes());
        let hash = Key32(h);
        let mut ledger = ScoreLedger::new(hubledger::scoring::DEFAULT_ALPHA_FP, 32);
        ledger.credit(Key32([1; 32]), 1);
        let w = ShareWrite {
            worker_key: &format!("{}.w", Key32([1; 32]).hex()),
            npub: Key32([1; 32]),
            worker: "w",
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
                path: Path::Federation,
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
        s.record_share(&w, &ledger, 1, None, Some(&r), None)
            .unwrap();
        hash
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
            let d = s.prune_shares(1_500, 7).unwrap();
            n += d;
            if d < 7 {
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
        assert_eq!(s.share_time_at_depth(0).unwrap(), Some(1_990));
        assert_eq!(s.share_time_at_depth(49).unwrap(), Some(1_500));
        assert_eq!(s.share_time_at_depth(51).unwrap(), None);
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
        let left = s.receipts_after(&Key32([1; 32]), 0, 1).unwrap();
        assert_eq!(left[0].receipt.snapshot_seq, 5);
        assert_eq!(s.count("window_payouts").unwrap(), 1);
    }

    /// An address miner's binding has no event and reloads as public; a
    /// version-1 database opens as version 2 and a newer one is refused.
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
                .execute(
                    "UPDATE hub_meta SET value = '1' WHERE key = 'schema_version'",
                    [],
                )
                .unwrap();
        }
        let mut s = Store::open(Some(&path), "full", hub).unwrap();
        assert_eq!(s.meta_get("schema_version").unwrap().as_deref(), Some("2"));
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
        s.conn
            .execute(
                "UPDATE hub_meta SET value = '3' WHERE key = 'schema_version'",
                [],
            )
            .unwrap();
        drop(s);
        let err = Store::open(Some(&path), "full", hub).err().unwrap();
        assert!(err.to_string().contains("schema version 3"), "{err}");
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
                },
                leaves: vec![],
                template_id: seq as u64,
                referenced_by: None,
            };
            s.put_snapshot(&snap, &ledger, seq + 1, Meta::default())
                .unwrap();
        }
        s.set_snapshot_referenced(2, &Key32([3; 32])).unwrap();
        // templates 8.. are live; snapshot 10 is newest
        let n = s.prune_snapshots(8, 10).unwrap();
        assert_eq!(n, 6); // 1,3,4,5,6,7
        assert!(s.snapshot(2).unwrap().unwrap().referenced_by.is_some());
        assert!(s.snapshot(3).unwrap().is_none());
        assert!(s.snapshot(8).unwrap().is_some());
        let n = s.prune_snapshots(100, 10).unwrap();
        assert_eq!(n, 2); // 8, 9
        assert!(s.snapshot(10).unwrap().is_some());
        assert!(s.snapshot(2).unwrap().is_some());
    }
}
