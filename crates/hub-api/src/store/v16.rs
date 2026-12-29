//! Schema 16 (amendment 62): the blocks still to be given to `bitcoind` (`pending_blocks`,
//! ADR-0010), the hash-chained journal of everything the hub's wallet signed
//! (`spend_journal`, B9) with what the payment guard keeps in `hub_meta`, and the open FPPS
//! work and per-miner luck the exposure guardrails read (B11).

use super::*;
use crate::chain::{anchor_outputs, tx_inputs, unsigned_tx_of_psbt, OutPoint};
use hubledger::hash::{sha256, tagged_hash};
use std::io::Write as _;

pub(super) const SCHEMA_V16: &str = r#"
-- ADR-0010: a block a miner found on a job the hub assembled, written in the transaction that
-- credits its share and kept until `bitcoind` has answered for it. A finished row's block is
-- dropped, the row kept.
CREATE TABLE IF NOT EXISTS pending_blocks (
  block_hash      BLOB PRIMARY KEY,
  prev_hash       BLOB NOT NULL,
  height          INTEGER NOT NULL,
  path            TEXT NOT NULL,
  job_id          INTEGER NOT NULL,
  snapshot_seq    INTEGER NOT NULL,
  raw_block       BLOB NOT NULL,
  dispatches      TEXT NOT NULL,
  submit_only     INTEGER NOT NULL,
  state           TEXT NOT NULL CHECK (state IN ('queued','accepted','rejected','superseded')),
  reason          TEXT,
  released_ms     INTEGER,
  created_ms      INTEGER NOT NULL,
  updated_ms      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS pending_blocks_queued ON pending_blocks (created_ms)
  WHERE state = 'queued';
CREATE INDEX IF NOT EXISTS pending_blocks_seq ON pending_blocks (path, snapshot_seq)
  WHERE state = 'queued';
-- B9: each transaction the hub's wallet signed, or built for the external signer, before it
-- left. Each row's digest covers the one before it.
CREATE TABLE IF NOT EXISTS spend_journal (
  seq             INTEGER PRIMARY KEY,
  prev_digest     BLOB NOT NULL,
  kind            TEXT NOT NULL,
  origin_txid     BLOB NOT NULL,
  candidate_txid  BLOB NOT NULL,
  anchor_in       TEXT,
  anchor_out      TEXT,
  raw_sha256      BLOB NOT NULL,
  created_ms      INTEGER NOT NULL,
  digest          BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS spend_journal_candidate ON spend_journal (candidate_txid);
CREATE INDEX IF NOT EXISTS spend_journal_origin ON spend_journal (origin_txid);
-- What each payment settles, per miner and path: the rows of the payment's first journal
-- entry. A fee bump settles what the transaction it replaces did.
CREATE TABLE IF NOT EXISTS spend_allocations (
  origin_txid     BLOB NOT NULL,
  idx             INTEGER NOT NULL,
  npub            BLOB NOT NULL,
  path            TEXT NOT NULL,
  obligation_id   BLOB NOT NULL,
  sats            INTEGER NOT NULL,
  PRIMARY KEY (origin_txid, idx)
);
CREATE INDEX IF NOT EXISTS spend_allocations_npub ON spend_allocations (npub, origin_txid);
-- What distributions have settled of each account and path: an obligation's id commits it.
CREATE TABLE IF NOT EXISTS account_settled (
  npub            BLOB NOT NULL,
  path            TEXT NOT NULL,
  settled_sats    INTEGER NOT NULL,
  PRIMARY KEY (npub, path)
);
-- B11: receipted upstream work of days not settled yet, which the hub will owe FPPS for.
CREATE TABLE IF NOT EXISTS upstream_open_work (
  day             INTEGER NOT NULL,
  terms_seq       INTEGER NOT NULL,
  npub            BLOB NOT NULL,
  work            TEXT NOT NULL,
  PRIMARY KEY (day, terms_seq, npub)
);
-- B11: pool-target shares expected of a miner (Q32) and seen from it, since `since_ms`.
CREATE TABLE IF NOT EXISTS upstream_luck (
  npub            BLOB PRIMARY KEY,
  expected_q32    TEXT NOT NULL,
  hits            INTEGER NOT NULL,
  since_ms        INTEGER NOT NULL,
  suspended_ms    INTEGER,
  suspended_ip    TEXT
);
-- B11: work credited on pools' jobs by the hour, and the pool shares expected of it (Q32).
CREATE TABLE IF NOT EXISTS upstream_forwarding (
  hour            INTEGER PRIMARY KEY,
  credited        TEXT NOT NULL,
  expected_q32    TEXT NOT NULL
);
"#;

/// `hub_meta` keys of the payment guard.
const ANCHOR_SCRIPT: &str = "anchor_script";
const ANCHOR_OUTPOINT: &str = "anchor_outpoint";
const ANCHOR_BASELINE: &str = "anchor_baseline";
const PAYMENTS_FROZEN: &str = "payments_frozen";
const LEDGER_FROZEN: &str = "ledger_frozen";
const RECONCILED_HEIGHT: &str = "reconciled_height";
/// Since when the pool shares a pool accepted are held to the work credited
/// (`upstream_forwarding`): the day's count started over then.
const FORWARDING_SINCE: &str = "forwarding_since_ms";

/// A block still to be given to `bitcoind`, or answered for (`pending_blocks`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingBlockRow {
    pub block_hash: Key32,
    pub prev_hash: Key32,
    pub height: u32,
    pub path: Path,
    pub job_id: u64,
    pub snapshot_seq: u32,
    pub raw_block: Vec<u8>,
    /// What waits for the block's first submission to be released, as JSON.
    pub dispatches: String,
    /// The share was stale: the block is submitted and nobody is credited.
    pub submit_only: bool,
    /// Whether its downstream dispatches were released.
    pub released: bool,
    pub created_ms: u64,
}

/// How a pending block ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingBlockState {
    Accepted,
    Rejected,
    /// The chain moved past its parent before `bitcoind` could answer.
    Superseded,
}

impl PendingBlockState {
    pub fn as_str(self) -> &'static str {
        match self {
            PendingBlockState::Accepted => "accepted",
            PendingBlockState::Rejected => "rejected",
            PendingBlockState::Superseded => "superseded",
        }
    }
}

/// What a payment settles of one account on one path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allocation {
    pub npub: Key32,
    pub path: Path,
    /// [`obligation_id`].
    pub obligation_id: Key32,
    pub sats: i64,
}

/// A row of the spend journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalRow {
    pub seq: u64,
    pub prev_digest: Key32,
    pub kind: String,
    pub origin: Key32,
    pub candidate: Key32,
    pub anchor_in: Option<OutPoint>,
    pub anchor_out: Option<OutPoint>,
    pub raw_sha256: Key32,
    pub created_ms: u64,
    pub digest: Key32,
}

/// The obligation a payment settles: what takes an account's settled total on a path on from
/// `settled_before`. A hub restored from an old database settles from the old total again, so
/// its second payment carries the same id, which rule 5 reads as the same obligation paid twice.
pub fn obligation_id(npub: &Key32, path: Path, settled_before: i64) -> Key32 {
    let mut m = Vec::with_capacity(41);
    m.extend_from_slice(&npub.0);
    m.push(path.byte());
    m.extend_from_slice(&settled_before.to_le_bytes());
    Key32(tagged_hash("hashbridge/obligation/1", &m))
}

/// A journal row's digest, over the row before it.
fn journal_digest(r: &JournalRow, allocations: &[Allocation]) -> Key32 {
    let mut m = Vec::with_capacity(256 + allocations.len() * 73);
    m.extend_from_slice(&r.seq.to_le_bytes());
    m.extend_from_slice(&r.prev_digest.0);
    m.push(r.kind.len() as u8);
    m.extend_from_slice(r.kind.as_bytes());
    m.extend_from_slice(&r.origin.0);
    m.extend_from_slice(&r.candidate.0);
    for a in [&r.anchor_in, &r.anchor_out] {
        match a {
            Some(o) => {
                m.push(1);
                m.extend_from_slice(&o.txid);
                m.extend_from_slice(&o.vout.to_le_bytes());
            }
            None => m.push(0),
        }
    }
    m.extend_from_slice(&r.raw_sha256.0);
    m.extend_from_slice(&r.created_ms.to_le_bytes());
    m.extend_from_slice(&(allocations.len() as u32).to_le_bytes());
    for a in allocations {
        m.extend_from_slice(&a.npub.0);
        m.push(a.path.byte());
        m.extend_from_slice(&a.obligation_id.0);
        m.extend_from_slice(&a.sats.to_le_bytes());
    }
    Key32(tagged_hash("hashbridge/spend-journal/1", &m))
}

/// Held while a hub, or a command that rewrites its database, runs on it: a second would keep
/// its own copy of the ledger in memory and write over the first's.
#[derive(Debug)]
pub struct DbLock(#[allow(dead_code)] Option<std::fs::File>);

/// Take the lock of the database at `path` (`<path>.lock`), released when the process ends.
/// An error if another process has it.
#[cfg(unix)]
pub fn lock_database(path: &str) -> Result<DbLock> {
    use std::os::fd::AsRawFd;
    let name = format!("{path}.lock");
    let f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&name)
        .with_context(|| format!("opening {name}"))?;
    // SAFETY: `flock` on a descriptor this function owns.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(DbLock(Some(f)));
    }
    let e = std::io::Error::last_os_error();
    if e.kind() == std::io::ErrorKind::WouldBlock {
        bail!("another hb-hub runs on {path}: stop it first");
    }
    tracing::warn!("{name} cannot be locked: {e}");
    Ok(DbLock(None))
}

/// Take the lock of the database at `path` (`<path>.lock`): opened to share with no other handle,
/// the file is Windows' to keep from a second process until this one ends.
#[cfg(windows)]
pub fn lock_database(path: &str) -> Result<DbLock> {
    use std::os::windows::fs::OpenOptionsExt;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    let name = format!("{path}.lock");
    match std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .share_mode(0)
        .open(&name)
    {
        Ok(f) => Ok(DbLock(Some(f))),
        Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => {
            bail!("another hb-hub runs on {path}: stop it first")
        }
        Err(e) => Err(e).with_context(|| format!("opening {name}")),
    }
}

/// Where no file can be locked, two hubs on one database cannot be told apart: none runs.
#[cfg(not(any(unix, windows)))]
pub fn lock_database(path: &str) -> Result<DbLock> {
    bail!("{path} cannot be locked on this platform")
}

fn meta_in(c: &Connection, k: &str) -> rusqlite::Result<Option<String>> {
    c.query_row("SELECT value FROM hub_meta WHERE key = ?1", [k], |r| {
        r.get(0)
    })
    .optional()
}

fn outpoint_col(s: Option<String>) -> rusqlite::Result<Option<OutPoint>> {
    s.map(|s| {
        OutPoint::parse(&s).ok_or_else(|| {
            rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                format!("not an outpoint: {s}").into(),
            )
        })
    })
    .transpose()
}

/// What `Store::migrate_v16` fills the new tables with: what distributions had settled.
pub(super) fn migrate(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    tx.execute_batch(
        "INSERT OR REPLACE INTO account_settled (npub, path, settled_sats)
         SELECT npub, path, -SUM(sats) FROM ledger_entries
         WHERE kind = 'payout' GROUP BY npub, path;",
    )?;
    // The work credited is counted from here: the pool shares accepted before it are not.
    Store::put_meta_tx(tx, FORWARDING_SINCE, hubledger::util::now_ms().to_string())
}

/// One of the wallet's own transfers: `(txid, raw, created_ms, confirmed)`.
pub type WalletTxRow = (Key32, Vec<u8>, u64, bool);

impl Store {
    // ---- pending blocks (ADR-0010) ----

    pub(super) fn write_pending_block(
        tx: &Transaction<'_>,
        b: &PendingBlockRow,
    ) -> rusqlite::Result<()> {
        tx.prepare_cached(
            "INSERT OR IGNORE INTO pending_blocks (block_hash, prev_hash, height, path, job_id,
               snapshot_seq, raw_block, dispatches, submit_only, state, created_ms, updated_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'queued', ?10, ?10)",
        )?
        .execute(params![
            blob(&b.block_hash),
            blob(&b.prev_hash),
            b.height,
            b.path.as_str(),
            b.job_id as i64,
            b.snapshot_seq,
            b.raw_block,
            b.dispatches,
            b.submit_only,
            ms_i64(b.created_ms),
        ])?;
        // The snapshot it committed stays for as long as the block may be paid by it.
        tx.prepare_cached(
            "UPDATE snapshots SET referenced_by = COALESCE(referenced_by, ?3)
             WHERE snapshot_seq = ?1 AND path = ?2",
        )?
        .execute(params![
            b.snapshot_seq,
            b.path.as_str(),
            blob(&b.block_hash)
        ])?;
        Ok(())
    }

    /// Record blocks to submit whose shares are credited nothing (stale ones), durably.
    pub fn put_pending_blocks(&mut self, blocks: &[PendingBlockRow]) -> Result<()> {
        if blocks.is_empty() {
            return Ok(());
        }
        self.durably(|tx| {
            for b in blocks {
                Self::write_pending_block(tx, b)?;
            }
            Ok(())
        })
    }

    /// The blocks still to be answered for, oldest first, without their bytes
    /// ([`Self::pending_block_raw`]).
    pub fn queued_blocks(&self) -> Result<Vec<PendingBlockRow>> {
        let mut q = self.conn.prepare_cached(
            "SELECT block_hash, prev_hash, height, path, job_id, snapshot_seq, dispatches,
               submit_only, released_ms IS NOT NULL, created_ms
             FROM pending_blocks WHERE state = 'queued' ORDER BY created_ms, rowid",
        )?;
        let rows = q.query_map([], |r| {
            Ok(PendingBlockRow {
                block_hash: key(r.get(0)?)?,
                prev_hash: key(r.get(1)?)?,
                height: r.get(2)?,
                path: path_of(&r.get::<_, String>(3)?)?,
                job_id: r.get::<_, i64>(4)? as u64,
                snapshot_seq: r.get(5)?,
                raw_block: Vec::new(),
                dispatches: r.get(6)?,
                submit_only: r.get(7)?,
                released: r.get(8)?,
                created_ms: r.get::<_, i64>(9)? as u64,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The bytes of a block still to be answered for.
    pub fn pending_block_raw(&self, hash: &Key32) -> Result<Option<Vec<u8>>> {
        Ok(self
            .conn
            .query_row(
                "SELECT raw_block FROM pending_blocks WHERE block_hash = ?1 AND state = 'queued'",
                params![blob(hash)],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// How many bytes the blocks still to be answered for take.
    pub fn queued_block_bytes(&self) -> Result<u64> {
        Ok(self.conn.query_row(
            "SELECT COALESCE(SUM(LENGTH(raw_block)), 0) FROM pending_blocks WHERE state = 'queued'",
            [],
            |r| r.get::<_, i64>(0),
        )? as u64)
    }

    /// The pool shares of blocks whose dispatches the hub had yet to release when it stopped
    /// were never sent: `dropped`, not `unconfirmed`.
    pub(super) fn drop_unreleased(conn: &Connection, now_ms: i64) -> rusqlite::Result<()> {
        for table in ["pool_shares", "account_pool_shares"] {
            conn.execute(
                &format!(
                    "UPDATE {table} SET verdict = 'dropped', code = 'hub-restart',
                       updated_ms = MAX(updated_ms, ?1)
                     WHERE verdict IN ('pending', 'submitted', 'unconfirmed')
                       AND share_hash IN (SELECT block_hash FROM pending_blocks
                                          WHERE state = 'queued' AND released_ms IS NULL)"
                ),
                params![now_ms],
            )?;
        }
        Ok(())
    }

    /// How many blocks are still to be answered for.
    pub fn queued_block_count(&self) -> Result<u64> {
        Ok(self.conn.query_row(
            "SELECT COUNT(*) FROM pending_blocks WHERE state = 'queued'",
            [],
            |r| r.get::<_, i64>(0),
        )? as u64)
    }

    /// A pending block's state and, once it ended, why.
    pub fn pending_block_state(&self, hash: &Key32) -> Result<Option<(String, Option<String>)>> {
        Ok(self
            .conn
            .query_row(
                "SELECT state, reason FROM pending_blocks WHERE block_hash = ?1",
                params![blob(hash)],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    /// What waited for the block's first submission was released, or dropped.
    pub fn pending_block_released(&mut self, hash: &Key32, now_ms: u64) -> Result<()> {
        self.durably(|tx| {
            tx.execute(
                "UPDATE pending_blocks SET released_ms = ?2, updated_ms = ?2
                 WHERE block_hash = ?1 AND released_ms IS NULL",
                params![blob(hash), ms_i64(now_ms)],
            )?;
            Ok(())
        })
    }

    /// `bitcoind` answered for a block: its bytes go, the row stays.
    pub fn finish_pending_block(
        &mut self,
        hash: &Key32,
        state: PendingBlockState,
        reason: Option<&str>,
        now_ms: u64,
    ) -> Result<()> {
        self.durably(|tx| {
            tx.execute(
                "UPDATE pending_blocks SET state = ?2, reason = ?3, raw_block = x'', updated_ms = ?4
                 WHERE block_hash = ?1 AND state = 'queued'",
                params![blob(hash), state.as_str(), reason, ms_i64(now_ms)],
            )?;
            Ok(())
        })
    }

    // ---- the payment guard (B9) ----

    /// The script the wallet's anchor output pays (`Internal, 0`), once the wallet named it.
    pub fn anchor_script(&self) -> Result<Option<Vec<u8>>> {
        self.meta_get(ANCHOR_SCRIPT)?
            .map(|s| hex::decode(s).context("hub_meta anchor_script"))
            .transpose()
    }

    pub fn put_anchor_script(&mut self, script: &[u8]) -> Result<()> {
        self.durably(|tx| Ok(Self::put_meta_tx(tx, ANCHOR_SCRIPT, hex::encode(script))?))
    }

    /// The anchor output the next distribution must spend. `None`: no distribution may be made.
    pub fn anchor_outpoint(&self) -> Result<Option<OutPoint>> {
        self.meta_get(ANCHOR_OUTPOINT)?
            .map(|s| OutPoint::parse(&s).with_context(|| format!("hub_meta anchor_outpoint: {s}")))
            .transpose()
    }

    pub fn put_anchor_outpoint(&mut self, o: &OutPoint) -> Result<()> {
        let v = o.to_string();
        self.durably(|tx| Ok(Self::put_meta_tx(tx, ANCHOR_OUTPOINT, v)?))
    }

    /// The anchor was spent, at `height` or before, by a transaction accounted for that made no
    /// other: the wallet is to make a first one again.
    pub fn lose_anchor(&mut self, height: u32) -> Result<()> {
        self.durably(|tx| {
            tx.execute("DELETE FROM hub_meta WHERE key = ?1", [ANCHOR_OUTPOINT])?;
            tx.execute(
                "UPDATE wallet_txs SET kind = 'consolidation' WHERE kind = 'anchor_init'",
                [],
            )?;
            Self::put_meta_tx(tx, ANCHOR_BASELINE, height.to_string())?;
            Ok(())
        })
    }

    /// Whether an operator took the wallet's history before its first anchor as accounted for
    /// (`hb-hub reconcile --adopt`), so that a hub that paid before anchors may make one.
    pub fn anchor_baseline(&self) -> Result<bool> {
        Ok(self.meta_get(ANCHOR_BASELINE)?.is_some())
    }

    pub fn put_anchor_baseline(&mut self, height: u32) -> Result<()> {
        self.durably(|tx| Ok(Self::put_meta_tx(tx, ANCHOR_BASELINE, height.to_string())?))
    }

    /// Why payments are frozen, when they are, and why the ledger is.
    pub fn frozen(&self) -> Result<(Option<String>, Option<String>)> {
        Ok((
            self.meta_get(PAYMENTS_FROZEN)?,
            self.meta_get(LEDGER_FROZEN)?,
        ))
    }

    /// Freeze payments, and the ledger too when `ledger`: until an operator reconciles them.
    pub fn freeze(&mut self, reason: &str, ledger: bool) -> Result<()> {
        self.durably(|tx| {
            if meta_in(tx, PAYMENTS_FROZEN)?.is_none() {
                Self::put_meta_tx(tx, PAYMENTS_FROZEN, reason.to_string())?;
            }
            if ledger && meta_in(tx, LEDGER_FROZEN)?.is_none() {
                Self::put_meta_tx(tx, LEDGER_FROZEN, reason.to_string())?;
            }
            Ok(())
        })
    }

    /// Lift both freezes: `hb-hub reconcile` accounted for what caused them.
    pub fn unfreeze(&mut self) -> Result<()> {
        self.durably(|tx| {
            tx.execute(
                "DELETE FROM hub_meta WHERE key IN (?1, ?2)",
                [PAYMENTS_FROZEN, LEDGER_FROZEN],
            )?;
            Ok(())
        })
    }

    /// The height up to which every spend of the wallet's coins is accounted for.
    pub fn reconciled_height(&self) -> Result<Option<u32>> {
        Ok(self
            .meta_u64(RECONCILED_HEIGHT)?
            .map(|h| h.min(u32::MAX as u64) as u32))
    }

    pub fn put_reconciled_height(&mut self, h: u32) -> Result<()> {
        self.durably(|tx| Ok(Self::put_meta_tx(tx, RECONCILED_HEIGHT, h.to_string())?))
    }

    /// Whether the hub recorded `txid` as its own, or an operator accounted for it.
    pub fn knows_spend(&self, txid: &Key32) -> Result<bool> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT EXISTS (SELECT 1 FROM distributions WHERE txid = ?1)
                   OR EXISTS (SELECT 1 FROM tx_candidates WHERE txid = ?1)
                   OR EXISTS (SELECT 1 FROM wallet_txs WHERE txid = ?1)
                   OR EXISTS (SELECT 1 FROM wallet_psbts WHERE txid = ?1)
                   OR EXISTS (SELECT 1 FROM spend_journal WHERE candidate_txid = ?1)",
            )?
            .query_row(params![blob(txid)], |r| r.get(0))?)
    }

    /// The payment (its first transaction) the hub journaled `txid` for: a fee bump it built
    /// for an external signer is one even once its PSBT is gone.
    pub fn journal_origin(&self, txid: &Key32) -> Result<Option<Key32>> {
        Ok(Self::journal_origin_in(&self.conn, txid)?)
    }

    fn journal_origin_in(c: &Connection, txid: &Key32) -> rusqlite::Result<Option<Key32>> {
        c.prepare_cached(
            "SELECT origin_txid FROM spend_journal
             WHERE candidate_txid = ?1 AND kind NOT IN ('operator_spend', 'ignored_spend')
             ORDER BY seq LIMIT 1",
        )?
        .query_row(params![blob(txid)], |r| key(r.get(0)?))
        .optional()
    }

    /// The first transaction of the payment (or transfer) `txid` is one of: itself, unless it is
    /// a fee bump, sent or written out for an external signer.
    pub(super) fn origin_of(c: &Connection, txid: &Key32) -> rusqlite::Result<Key32> {
        for table in ["tx_candidates", "wallet_psbts"] {
            let origin = c
                .prepare_cached(&format!("SELECT origin FROM {table} WHERE txid = ?1"))?
                .query_row(params![blob(txid)], |r| key(r.get(0)?))
                .optional()?;
            if let Some(o) = origin {
                return Ok(o);
            }
        }
        Ok(Self::journal_origin_in(c, txid)?.unwrap_or(*txid))
    }

    /// The txid the payment of `origin` is recorded under, `txid` one of its transactions: that
    /// of the one that confirmed, once one has. `None` when it is no payment to miners.
    pub(super) fn payment_row(
        c: &Connection,
        txid: &Key32,
        origin: &Key32,
    ) -> rusqlite::Result<Option<Key32>> {
        c.prepare_cached(
            "SELECT txid FROM distributions WHERE txid IN
               (SELECT ?1 UNION SELECT ?2
                UNION SELECT txid FROM tx_candidates WHERE origin = ?2
                UNION SELECT candidate_txid FROM spend_journal WHERE origin_txid = ?2
                  AND kind NOT IN ('operator_spend', 'ignored_spend'))
             ORDER BY rowid LIMIT 1",
        )?
        .query_row(params![blob(txid), blob(origin)], |r| key(r.get(0)?))
        .optional()
    }

    /// Every transaction that could still be the payment `payment`, one as it was signed or as
    /// the external signer has yet to sign it: `(txid, network bytes)`. Each is one of its own:
    /// a fee bump may spend coins the first does not.
    pub fn payment_variants(&self, payment: &Key32) -> Result<Vec<(Key32, Vec<u8>)>> {
        let mut raws: Vec<Vec<u8>> = Vec::new();
        {
            let mut q = self.conn.prepare_cached(
                "WITH payment (id) AS (SELECT ?1 UNION SELECT ?2)
                 SELECT raw FROM tx_candidates WHERE origin IN payment
                 UNION ALL SELECT raw FROM wallet_txs WHERE txid IN payment
                 UNION ALL SELECT raw FROM distributions WHERE txid IN payment AND raw IS NOT NULL
                 UNION ALL SELECT psbt FROM wallet_psbts
                   WHERE origin IN payment OR txid IN payment",
            )?;
            let origin = Self::origin_of(&self.conn, payment)?;
            let ids = params![blob(payment), blob(&origin)];
            for raw in q.query_map(ids, |r| r.get::<_, Vec<u8>>(0))? {
                raws.push(raw?);
            }
        }
        let mut out: Vec<(Key32, Vec<u8>)> = Vec::new();
        for raw in raws {
            let raw = unsigned_tx_of_psbt(&raw).unwrap_or(raw);
            let Some(tx) = crate::chain::tx_of(&raw) else {
                continue;
            };
            let txid = Key32(tx.txid);
            if !out.iter().any(|(t, _)| *t == txid) {
                out.push((txid, raw));
            }
        }
        Ok(out)
    }

    /// The transactions recorded as making the wallet's first anchor, fee bumps included: where
    /// the chain of anchors starts.
    pub fn anchor_roots(&self) -> Result<Vec<Key32>> {
        let mut q = self.conn.prepare_cached(
            "SELECT txid FROM wallet_txs WHERE kind = 'anchor_init'
             UNION SELECT candidate_txid FROM spend_journal WHERE origin_txid IN
               (SELECT origin_txid FROM spend_journal WHERE kind = 'anchor_init')",
        )?;
        let rows = q.query_map([], |r| key(r.get(0)?))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Distributions ever recorded.
    pub fn distribution_count(&self) -> Result<u64> {
        self.count("distributions")
    }

    /// The highest snapshot sequence the hub signed on `path`; 0 for none.
    pub fn max_snapshot_seq(&self, path: Path) -> Result<u32> {
        let next: Option<u32> = self
            .conn
            .query_row(
                "SELECT next_snapshot_seq FROM ledger_state WHERE path = ?1",
                [path.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        Ok(next.unwrap_or(1).saturating_sub(1))
    }

    /// Number the next snapshot on each path past `seq`, one this hub signed already.
    pub fn skip_snapshots_past(&mut self, seq: u32) -> Result<()> {
        self.durably(|tx| {
            tx.execute(
                "UPDATE ledger_state SET next_snapshot_seq = MAX(next_snapshot_seq, ?1)",
                params![seq.saturating_add(1)],
            )?;
            Ok(())
        })
    }

    /// The transaction (or PSBT) kept for the payment `txid`, if one is.
    pub fn payment_raw(&self, txid: &Key32) -> Result<Option<Vec<u8>>> {
        Ok(Self::kept_raw(&self.conn, txid)?)
    }

    /// The wallet's own transfers of `kind` (`anchor_init`): `(txid, raw, created, confirmed)`.
    pub fn wallet_txs_of(&self, kind: &str) -> Result<Vec<WalletTxRow>> {
        let mut q = self.conn.prepare_cached(
            "SELECT txid, raw, created_ms, confirmed FROM wallet_txs WHERE kind = ?1
             ORDER BY created_ms, rowid",
        )?;
        let rows = q.query_map([kind], |r| {
            Ok((
                key(r.get(0)?)?,
                r.get(1)?,
                r.get::<_, i64>(2)? as u64,
                r.get(3)?,
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// `[wallet] witness_file`: where each journal row is appended too, before the transaction
    /// it records leaves.
    pub fn set_witness_file(&mut self, path: Option<std::path::PathBuf>) {
        self.witness_file = path;
    }

    /// Whether the witness file can be appended to, when one is set: a payment that could not
    /// be witnessed is not made.
    pub fn witness_ready(&self) -> Result<()> {
        if let Some(p) = &self.witness_file {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
                .with_context(|| format!("opening the witness file {}", p.display()))?;
        }
        Ok(())
    }

    /// Append a row to the journal, within the transaction that records what it is about.
    /// `tx_bytes` is the signed transaction, or the PSBT.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn journal(
        tx: &Transaction<'_>,
        witness: Option<&std::path::Path>,
        kind: &str,
        origin: &Key32,
        candidate: &Key32,
        tx_bytes: &[u8],
        allocations: &[Allocation],
        at_ms: u64,
    ) -> Result<()> {
        let unsigned = unsigned_tx_of_psbt(tx_bytes);
        let raw = unsigned.as_deref().unwrap_or(tx_bytes);
        let (mut anchor_in, mut anchor_out) = (None, None);
        if let Some(script) = meta_in(tx, ANCHOR_SCRIPT)?.and_then(|s| hex::decode(s).ok()) {
            anchor_out = anchor_outputs(raw, &script).first().map(|v| OutPoint {
                txid: candidate.0,
                vout: *v,
            });
            // The anchor it spends: one an earlier transaction of the journal made, or the
            // one the hub holds now.
            let now = outpoint_col(meta_in(tx, ANCHOR_OUTPOINT)?)?;
            for i in tx_inputs(raw).unwrap_or_default() {
                let made: bool = tx
                    .prepare_cached(
                        "SELECT EXISTS (SELECT 1 FROM spend_journal
                         WHERE candidate_txid = ?1 AND anchor_out = ?2)",
                    )?
                    .query_row(params![&i.txid[..], i.to_string()], |r| r.get(0))?;
                if made || Some(i) == now {
                    anchor_in = Some(i);
                    break;
                }
            }
        }
        let last: Option<(i64, Vec<u8>)> = tx
            .query_row(
                "SELECT seq, digest FROM spend_journal ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (seq, prev_digest) = match last {
            Some((s, d)) => (s as u64 + 1, key(d)?),
            None => (1, Key32([0; 32])),
        };
        let mut row = JournalRow {
            seq,
            prev_digest,
            kind: kind.to_string(),
            origin: *origin,
            candidate: *candidate,
            anchor_in,
            anchor_out,
            raw_sha256: Key32(sha256(tx_bytes)),
            created_ms: at_ms,
            digest: Key32([0; 32]),
        };
        row.digest = journal_digest(&row, allocations);
        tx.prepare_cached(
            "INSERT INTO spend_journal (seq, prev_digest, kind, origin_txid, candidate_txid,
               anchor_in, anchor_out, raw_sha256, created_ms, digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )?
        .execute(params![
            row.seq as i64,
            blob(&row.prev_digest),
            row.kind,
            blob(&row.origin),
            blob(&row.candidate),
            row.anchor_in.map(|o| o.to_string()),
            row.anchor_out.map(|o| o.to_string()),
            blob(&row.raw_sha256),
            ms_i64(at_ms),
            blob(&row.digest),
        ])?;
        for (i, a) in allocations.iter().enumerate() {
            tx.prepare_cached(
                "INSERT OR IGNORE INTO spend_allocations
                   (origin_txid, idx, npub, path, obligation_id, sats)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?
            .execute(params![
                blob(origin),
                i as i64,
                blob(&a.npub),
                a.path.as_str(),
                blob(&a.obligation_id),
                a.sats,
            ])?;
        }
        // Written and synced before the commit: a line for a row that was then not kept
        // witnesses a transaction that never left, which does no harm; the other way round
        // would.
        if let Some(p) = witness {
            let mut scripts: Vec<Option<Vec<u8>>> = Vec::with_capacity(allocations.len());
            for a in allocations {
                scripts.push(
                    tx.prepare_cached(
                        "SELECT script FROM distribution_outputs WHERE txid = ?1 AND npub = ?2",
                    )?
                    .query_row(params![blob(origin), blob(&a.npub)], |r| r.get(0))
                    .optional()?,
                );
            }
            let line = witness_line(&row, allocations, &scripts);
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
                .with_context(|| format!("opening the witness file {}", p.display()))?;
            f.write_all(line.as_bytes())
                .and_then(|()| f.sync_data())
                .with_context(|| format!("writing the witness file {}", p.display()))?;
        }
        Ok(())
    }

    /// What an origin's payment settles.
    pub(super) fn allocations_in(c: &Connection, origin: &Key32) -> Result<Vec<Allocation>> {
        let mut q = c.prepare_cached(
            "SELECT npub, path, obligation_id, sats FROM spend_allocations
             WHERE origin_txid = ?1 ORDER BY idx",
        )?;
        let rows = q.query_map(params![blob(origin)], |r| {
            Ok(Allocation {
                npub: key(r.get(0)?)?,
                path: path_of(&r.get::<_, String>(1)?)?,
                obligation_id: key(r.get(2)?)?,
                sats: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn allocations(&self, origin: &Key32) -> Result<Vec<Allocation>> {
        Self::allocations_in(&self.conn, origin)
    }

    /// The obligations `parts` settle, by what each account has had settled so far.
    pub(super) fn allocate(
        c: &Connection,
        parts: &[(Key32, Path, i64)],
    ) -> rusqlite::Result<Vec<Allocation>> {
        parts
            .iter()
            .map(|(npub, path, sats)| {
                let before: Option<i64> = c
                    .prepare_cached(
                        "SELECT settled_sats FROM account_settled WHERE npub = ?1 AND path = ?2",
                    )?
                    .query_row(params![blob(npub), path.as_str()], |r| r.get(0))
                    .optional()?;
                Ok(Allocation {
                    npub: *npub,
                    path: *path,
                    obligation_id: obligation_id(npub, *path, before.unwrap_or(0)),
                    sats: *sats,
                })
            })
            .collect()
    }

    /// Ledger entries moved what distributions have settled: `payout` entries on, a
    /// replaced payment's credits (`undo`) back.
    pub(super) fn settle_accounts(
        c: &Connection,
        entries: &[LedgerEntry],
        undo: bool,
    ) -> rusqlite::Result<()> {
        for e in entries {
            if !undo && e.kind != EntryKind::Payout {
                continue;
            }
            c.prepare_cached(
                "INSERT INTO account_settled (npub, path, settled_sats) VALUES (?1, ?2, ?3)
                 ON CONFLICT (npub, path) DO UPDATE
                 SET settled_sats = settled_sats + excluded.settled_sats",
            )?
            .execute(params![blob(&e.npub), e.path.as_str(), -e.sats])?;
        }
        Ok(())
    }

    /// The whole journal, oldest first.
    pub fn spend_journal(&self) -> Result<Vec<JournalRow>> {
        let mut q = self.conn.prepare(
            "SELECT seq, prev_digest, kind, origin_txid, candidate_txid, anchor_in, anchor_out,
               raw_sha256, created_ms, digest FROM spend_journal ORDER BY seq",
        )?;
        let rows = q.query_map([], |r| {
            Ok(JournalRow {
                seq: r.get::<_, i64>(0)? as u64,
                prev_digest: key(r.get(1)?)?,
                kind: r.get(2)?,
                origin: key(r.get(3)?)?,
                candidate: key(r.get(4)?)?,
                anchor_in: outpoint_col(r.get(5)?)?,
                anchor_out: outpoint_col(r.get(6)?)?,
                raw_sha256: key(r.get(7)?)?,
                created_ms: r.get::<_, i64>(8)? as u64,
                digest: key(r.get(9)?)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Whether every journal row's digest covers it and the row before: the first `seq` that
    /// does not.
    pub fn check_journal(&self) -> Result<Option<u64>> {
        let mut prev = Key32([0; 32]);
        for (i, r) in self.spend_journal()?.iter().enumerate() {
            // A fee bump settles what its payment does, and its digest covers that too.
            let alloc = self.allocations(&r.origin)?;
            if r.seq != i as u64 + 1
                || r.prev_digest != prev
                || journal_digest(r, &alloc) != r.digest
            {
                return Ok(Some(r.seq));
            }
            prev = r.digest;
        }
        Ok(None)
    }

    /// The payment `txid` (one of its transactions, `raw`) is confirmed: the anchor output it
    /// made is the one the next distribution spends, unless a later distribution a block has
    /// spent it already.
    pub(super) fn advance_anchor(
        tx: &Transaction<'_>,
        txid: &Key32,
        raw: &[u8],
    ) -> rusqlite::Result<()> {
        let distribution: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM distributions WHERE txid = ?1)",
            params![blob(txid)],
            |r| r.get(0),
        )?;
        let Some(script) = meta_in(tx, ANCHOR_SCRIPT)?.and_then(|s| hex::decode(s).ok()) else {
            return Ok(());
        };
        let Some(vout) = anchor_outputs(raw, &script).first().copied() else {
            return Ok(());
        };
        if !distribution {
            return Ok(());
        }
        let made = OutPoint { txid: txid.0, vout }.to_string();
        let spent: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM spend_journal j
               JOIN distributions d ON d.txid = j.candidate_txid
               WHERE j.anchor_in = ?1 AND d.status = 'confirmed')",
            [&made],
            |r| r.get(0),
        )?;
        if !spent {
            Self::put_meta_tx(tx, ANCHOR_OUTPOINT, made)?;
        }
        Ok(())
    }

    /// The transaction kept for the payment keyed by `txid`, if any is.
    pub(super) fn kept_raw(c: &Connection, txid: &Key32) -> rusqlite::Result<Option<Vec<u8>>> {
        c.query_row(
            "SELECT COALESCE(
               (SELECT raw FROM tx_candidates WHERE txid = ?1),
               (SELECT raw FROM wallet_txs WHERE txid = ?1),
               (SELECT raw FROM distributions WHERE txid = ?1))",
            params![blob(txid)],
            |r| r.get(0),
        )
    }

    /// The obligations each payment to a miner settled, by the payment's txid now:
    /// `(txid, path, obligation id, sats)`.
    pub fn miner_obligations(&self, npub: &Key32) -> Result<Vec<(Key32, Path, Key32, i64)>> {
        let mut q = self.conn.prepare_cached(
            "SELECT DISTINCT d.txid, a.path, a.obligation_id, a.sats
             FROM spend_allocations a
             JOIN spend_journal j ON j.origin_txid = a.origin_txid
             JOIN distributions d ON d.txid = j.candidate_txid
             WHERE a.npub = ?1 ORDER BY d.created_ms, d.rowid, a.idx",
        )?;
        let rows = q.query_map(params![blob(npub)], |r| {
            Ok((
                key(r.get(0)?)?,
                path_of(&r.get::<_, String>(1)?)?,
                key(r.get(2)?)?,
                r.get(3)?,
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// An operator accounted for `txid`, a spend of the wallet's coins that is no payment of
    /// the hub's.
    pub fn put_operator_spend(&mut self, txid: &Key32, raw: &[u8], at_ms: u64) -> Result<()> {
        self.put_no_payment("operator_spend", txid, raw, at_ms)
    }

    /// The operator said that `txid` is their own and no hub's (`--ignore-operator-spend`), so that
    /// an anchor output it made begins no chain of anchors. Kept apart from the transactions
    /// adopted, whose anchors do.
    pub fn put_ignored_spend(&mut self, txid: &Key32, raw: &[u8], at_ms: u64) -> Result<()> {
        self.put_no_payment("ignored_spend", txid, raw, at_ms)
    }

    pub fn ignored_spends(&self) -> Result<Vec<Key32>> {
        let mut q = self.conn.prepare_cached(
            "SELECT DISTINCT candidate_txid FROM spend_journal WHERE kind = 'ignored_spend'",
        )?;
        let rows = q.query_map([], |r| key(r.get(0)?))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn put_no_payment(&mut self, kind: &str, txid: &Key32, raw: &[u8], at_ms: u64) -> Result<()> {
        let witness = self.witness_file.clone();
        self.durably(|tx| Self::journal(tx, witness.as_deref(), kind, txid, txid, raw, &[], at_ms))
    }

    /// Adopt `d`, a distribution the chain has and this database lost: its rows, confirmed at
    /// `height`, the entries that debit what it paid, and the anchor it made. A recorded payment
    /// that spends one of its coins can never confirm, and settled the same obligations: from here
    /// on they are numbered as if it had not been, those of payments adopted after `d` too, and
    /// whether or not the operator voids it. Two payments numbered from totals that count it for
    /// one and not for the other could come to one id, which rule 5 reads as a double payment.
    pub fn adopt_distribution(
        &mut self,
        d: &Distribution,
        entries: &[LedgerEntry],
        raw: &[u8],
        height: u32,
        meta: Meta,
    ) -> Result<()> {
        let witness = self.witness_file.clone();
        let displaced = self.payments_sharing_input(raw)?;
        self.durably(|tx| {
            for origin in &displaced {
                Self::displace(tx, origin, true)?;
            }
            Self::write_distribution(
                tx,
                witness.as_deref(),
                d,
                entries,
                &settled_by(entries),
                Some(DistributionTx::Bitcoind(raw)),
                meta,
                None,
                "adopted",
            )?;
            tx.execute(
                "UPDATE distributions SET status = 'confirmed', confirmed_height = ?2,
                   broadcast_ms = created_ms WHERE txid = ?1",
                params![blob(&d.txid), height],
            )?;
            // Its anchor is not taken for the hub's here: `reconcile` follows the chain of them
            // from the first, and takes its end.
            Ok(())
        })
    }

    /// Take the recorded payment `origin` out of what its accounts have had settled (`out`), or put
    /// it back. Whether it changed: a payment is taken out once.
    pub(super) fn displace(tx: &Transaction<'_>, origin: &Key32, out: bool) -> Result<bool> {
        let k = format!("displaced:{}", origin.hex());
        if meta_in(tx, &k)?.is_some() == out {
            return Ok(false);
        }
        if out {
            Self::put_meta_tx(tx, &k, "1".into())?;
        } else {
            tx.execute("DELETE FROM hub_meta WHERE key = ?1", [&k])?;
        }
        for a in Self::allocations_in(tx, origin)? {
            tx.execute(
                "UPDATE account_settled SET settled_sats = settled_sats + ?3
                 WHERE npub = ?1 AND path = ?2",
                params![
                    blob(&a.npub),
                    a.path.as_str(),
                    if out { -a.sats } else { a.sats }
                ],
            )?;
        }
        Ok(true)
    }

    /// The recorded payments, by their first transactions, that never can be in the chain
    /// `raw` is final in: every transaction of each spends a coin `raw` does. One whose fee bump
    /// alone does may still confirm as it was first signed. One recorded as confirmed was
    /// reorganised away.
    fn payments_sharing_input(&self, raw: &[u8]) -> Result<Vec<Key32>> {
        let spent = tx_inputs(raw).unwrap_or_default();
        let mut q = self
            .conn
            .prepare("SELECT txid FROM distributions WHERE status <> 'replaced'")?;
        let recorded = q
            .query_map([], |r| key(r.get(0)?))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut out = Vec::new();
        for row in recorded {
            let variants = self.payment_variants(&row)?;
            let displaced = variants.iter().all(|(_, r)| {
                tx_inputs(r).is_some_and(|inputs| inputs.iter().any(|i| spent.contains(i)))
            });
            if displaced && !variants.is_empty() {
                out.push(Self::origin_of(&self.conn, &row)?);
            }
        }
        Ok(out)
    }

    // ---- exposure (B11) ----

    pub(super) fn write_open_work(
        c: &Connection,
        day: u64,
        terms_seq: u32,
        npub: &Key32,
        work: u128,
    ) -> rusqlite::Result<()> {
        c.prepare_cached(
            "INSERT INTO upstream_open_work (day, terms_seq, npub, work) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (day, terms_seq, npub) DO UPDATE SET work = excluded.work",
        )?
        .execute(params![
            day_i64(day),
            terms_seq,
            blob(npub),
            work.to_string()
        ])?;
        Ok(())
    }

    /// Replace the open work kept with `rows` (a database from before schema 16, counted from
    /// its receipts once).
    pub fn replace_open_work(&mut self, rows: &[(u64, u32, Key32, u128)]) -> Result<()> {
        self.durably(|tx| {
            tx.execute("DELETE FROM upstream_open_work", [])?;
            for (day, seq, npub, work) in rows {
                Self::write_open_work(tx, *day, *seq, npub, *work)?;
            }
            Self::put_meta_tx(tx, "open_work_counted", "1".into())?;
            Ok(())
        })
    }

    /// Whether the open work was ever counted.
    pub fn open_work_counted(&self) -> Result<bool> {
        Ok(self.meta_get("open_work_counted")?.is_some())
    }

    /// Receipted upstream work of days not settled: `(day, terms seq, miner, work)`.
    pub fn open_work(&self) -> Result<Vec<(u64, u32, Key32, u128)>> {
        let mut q = self
            .conn
            .prepare("SELECT day, terms_seq, npub, work FROM upstream_open_work ORDER BY day")?;
        let rows = q.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)? as u64,
                r.get(1)?,
                key(r.get(2)?)?,
                u128_of(r.get(3)?)?,
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub(super) fn write_luck(c: &Connection, l: &LuckRow) -> rusqlite::Result<()> {
        c.prepare_cached(
            "INSERT OR REPLACE INTO upstream_luck
               (npub, expected_q32, hits, since_ms, suspended_ms, suspended_ip)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?
        .execute(params![
            blob(&l.npub),
            l.expected_q32.to_string(),
            l.hits as i64,
            ms_i64(l.since_ms),
            l.suspended_ms.map(ms_i64),
            l.suspended_ip,
        ])?;
        Ok(())
    }

    pub(super) fn write_forwarding(
        c: &Connection,
        hour: u64,
        credited: u128,
        expected_q32: u128,
    ) -> rusqlite::Result<()> {
        c.prepare_cached(
            "INSERT OR REPLACE INTO upstream_forwarding (hour, credited, expected_q32)
             VALUES (?1, ?2, ?3)",
        )?
        .execute(params![
            hour as i64,
            credited.to_string(),
            expected_q32.to_string()
        ])?;
        Ok(())
    }

    /// Work credited on pools' jobs since hour `from` (since the epoch), older hours dropped:
    /// `(hour, work, pool shares expected in Q32)`.
    pub fn forwarding(&mut self, from: u64) -> Result<Vec<(u64, u128, u128)>> {
        self.conn.execute(
            "DELETE FROM upstream_forwarding WHERE hour < ?1",
            [from as i64],
        )?;
        let mut q = self
            .conn
            .prepare("SELECT hour, credited, expected_q32 FROM upstream_forwarding")?;
        let rows = q.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)? as u64,
                u128_of(r.get(1)?)?,
                u128_of(r.get(2)?)?,
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Shares queued since `from_ms` that a pool accepted: `(hour, target, count)`. Only those
    /// whose work `upstream_forwarding` counts, as what they are held to: none from before the
    /// count started over ([`Self::reset_upstream`], schema 16), nor from an hour it lacks.
    pub fn pool_shares_accepted(&self, from_ms: u64) -> Result<Vec<(u64, u32, u64)>> {
        let from_ms = from_ms.max(self.meta_u64(FORWARDING_SINCE)?.unwrap_or(0));
        let mut q = self.conn.prepare(
            "SELECT created_ms / 3600000, target, COUNT(*) FROM pool_shares
             WHERE created_ms >= ?1 AND verdict = 'accepted'
               AND created_ms / 3600000 IN (SELECT hour FROM upstream_forwarding)
             GROUP BY 1, 2",
        )?;
        let rows = q.query_map([ms_i64(from_ms)], |r| {
            Ok((
                r.get::<_, i64>(0)? as u64,
                r.get(1)?,
                r.get::<_, i64>(2)? as u64,
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Lift `miner`'s suspension, or without one start the pool's 24 h over (`hb-hub
    /// upstream-reset`). Whether there was anything to change.
    pub fn reset_upstream(&mut self, miner: Option<&Key32>) -> Result<bool> {
        let n = match miner {
            Some(m) => self
                .conn
                .execute("DELETE FROM upstream_luck WHERE npub = ?1", [blob(m)])?,
            None => {
                let now = hubledger::util::now_ms();
                self.durably(|tx| {
                    Self::put_meta_tx(tx, FORWARDING_SINCE, now.to_string())?;
                    Ok(tx.execute("DELETE FROM upstream_forwarding", [])?)
                })?
            }
        };
        Ok(n > 0)
    }

    /// Every miner's pool-target luck.
    pub fn luck(&self) -> Result<Vec<LuckRow>> {
        let mut q = self.conn.prepare(
            "SELECT npub, expected_q32, hits, since_ms, suspended_ms, suspended_ip
             FROM upstream_luck",
        )?;
        let rows = q.query_map([], |r| {
            Ok(LuckRow {
                npub: key(r.get(0)?)?,
                expected_q32: u128_of(r.get(1)?)?,
                hits: r.get::<_, i64>(2)? as u64,
                since_ms: r.get::<_, i64>(3)? as u64,
                suspended_ms: r.get::<_, Option<i64>>(4)?.map(|m| m as u64),
                suspended_ip: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// What the hub was credited FPPS for and what upstream pools paid it, ever:
    /// `(obligations, received)` sats.
    pub fn upstream_realized(&self) -> Result<(u64, u64)> {
        let owed: i64 = self.conn.query_row(
            "SELECT COALESCE(SUM(net_sats + donation_sats), 0) FROM upstream_days",
            [],
            |r| r.get(0),
        )?;
        let got: i64 = self.conn.query_row(
            "SELECT COALESCE(SUM(sats), 0) FROM upstream_payments",
            [],
            |r| r.get(0),
        )?;
        Ok((owed.max(0) as u64, got.max(0) as u64))
    }
}

/// How a miner's receipted upstream shares met the pool's target (`upstream_luck`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LuckRow {
    pub npub: Key32,
    /// Pool-target shares expected of its receipted work, Q32.
    pub expected_q32: u128,
    pub hits: u64,
    pub since_ms: u64,
    pub suspended_ms: Option<u64>,
    /// The address it was suspended at.
    pub suspended_ip: Option<String>,
}

/// What `entries` settle, account by account.
pub(super) fn settled_by(entries: &[LedgerEntry]) -> Vec<(Key32, Path, i64)> {
    entries
        .iter()
        .filter(|e| e.kind == EntryKind::Payout)
        .map(|e| (e.npub, e.path, -e.sats))
        .collect()
}

/// A journal row as the witness file holds it: one JSON object a line, txids as explorers
/// show them.
fn witness_line(r: &JournalRow, allocations: &[Allocation], scripts: &[Option<Vec<u8>>]) -> String {
    let v = serde_json::json!({
        "seq": r.seq,
        "prev_digest": r.prev_digest.hex(),
        "kind": r.kind,
        "origin_txid": hubledger::btc::display_hex(&r.origin.0),
        "candidate_txid": hubledger::btc::display_hex(&r.candidate.0),
        "anchor_in": r.anchor_in.map(|o| o.to_string()),
        "anchor_out": r.anchor_out.map(|o| o.to_string()),
        "raw_sha256": r.raw_sha256.hex(),
        "created_ms": r.created_ms,
        "digest": r.digest.hex(),
        "allocations": allocations.iter().zip(scripts).map(|(a, script)| serde_json::json!({
            "npub": a.npub.hex(),
            "path": a.path.as_str(),
            "obligation_id": a.obligation_id.hex(),
            "sats": a.sats,
            "script": script.as_ref().map(hex::encode),
        })).collect::<Vec<_>>(),
    });
    format!("{v}\n")
}

/// Whether a witness line says what its journal row's digest is over: whom the payment settled
/// with, how much of what, in which transaction.
fn witness_intact(v: &serde_json::Value) -> bool {
    let k = |v: &serde_json::Value| v.as_str().and_then(|s| Key32::from_hex(s).ok());
    let txid = |v: &serde_json::Value| {
        let s = v.as_str()?;
        hubledger::btc::from_display_hex(s).ok().map(Key32)
    };
    let anchor = |v: &serde_json::Value| match v {
        serde_json::Value::Null => Some(None),
        v => v.as_str().and_then(OutPoint::parse).map(Some),
    };
    let row = || {
        Some(JournalRow {
            seq: v["seq"].as_u64()?,
            prev_digest: k(&v["prev_digest"])?,
            kind: v["kind"].as_str()?.to_string(),
            origin: txid(&v["origin_txid"])?,
            candidate: txid(&v["candidate_txid"])?,
            anchor_in: anchor(&v["anchor_in"])?,
            anchor_out: anchor(&v["anchor_out"])?,
            raw_sha256: k(&v["raw_sha256"])?,
            created_ms: v["created_ms"].as_u64()?,
            digest: k(&v["digest"])?,
        })
    };
    let allocations: Option<Vec<Allocation>> = v["allocations"].as_array().and_then(|list| {
        list.iter()
            .map(|a| {
                Some(Allocation {
                    npub: k(&a["npub"])?,
                    path: a["path"].as_str().and_then(Path::parse)?,
                    obligation_id: k(&a["obligation_id"])?,
                    sats: a["sats"].as_i64()?,
                })
            })
            .collect()
    });
    match (row(), allocations) {
        (Some(r), Some(a)) => journal_digest(&r, &a) == r.digest,
        _ => false,
    }
}

/// The line the hub would have written for the payment `txid` of `parts`.
#[cfg(test)]
pub(crate) fn witness_line_for(txid: &Key32, parts: &[Witnessed]) -> String {
    let allocations: Vec<Allocation> = parts
        .iter()
        .map(|w| Allocation {
            npub: w.npub,
            path: w.path,
            obligation_id: obligation_id(&w.npub, w.path, 0),
            sats: w.sats,
        })
        .collect();
    let scripts: Vec<_> = parts.iter().map(|w| w.script.clone()).collect();
    let mut row = JournalRow {
        seq: 1,
        prev_digest: Key32([0; 32]),
        kind: "distribution".into(),
        origin: *txid,
        candidate: *txid,
        anchor_in: None,
        anchor_out: Some(OutPoint {
            txid: txid.0,
            vout: 0,
        }),
        raw_sha256: Key32([7; 32]),
        created_ms: 1,
        digest: Key32([0; 32]),
    };
    row.digest = journal_digest(&row, &allocations);
    witness_line(&row, &allocations, &scripts)
}

/// What a witness file says a transaction settled of one account on one path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Witnessed {
    pub npub: Key32,
    pub path: Path,
    pub sats: i64,
    /// Where it was paid; not in the lines of a build before it was written there.
    pub script: Option<Vec<u8>>,
}

/// What a witness file says the transaction `txid` settles, if it names it.
pub fn witnessed_allocations(
    file: &std::path::Path,
    txid: &Key32,
) -> Result<Option<Vec<Witnessed>>> {
    let text = std::fs::read_to_string(file)
        .with_context(|| format!("reading the witness file {}", file.display()))?;
    let shown = hubledger::btc::display_hex(&txid.0);
    for line in text.lines().rev() {
        // A line cut short by a crash is not one.
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if v["candidate_txid"].as_str() != Some(&shown) {
            continue;
        }
        let Some(list) = v["allocations"].as_array() else {
            continue;
        };
        if !witness_intact(&v) {
            bail!(
                "the witness file's entry for {shown} was altered: it is not as the hub wrote it"
            );
        }
        return list
            .iter()
            .map(|a| {
                let npub = a["npub"].as_str().and_then(|s| Key32::from_hex(s).ok());
                let path = a["path"].as_str().and_then(Path::parse);
                let script = match a["script"].as_str() {
                    Some(s) => hex::decode(s).ok().map(Some),
                    None => Some(None),
                };
                match (npub, path, a["sats"].as_i64(), script) {
                    (Some(npub), Some(path), Some(sats), Some(script)) if sats >= 0 => {
                        Ok(Witnessed {
                            npub,
                            path,
                            sats,
                            script,
                        })
                    }
                    _ => bail!("the witness file's entry for {shown} is not readable"),
                }
            })
            .collect::<Result<Vec<_>>>()
            .map(Some);
    }
    Ok(None)
}
