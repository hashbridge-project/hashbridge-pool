# Operator guide: hub storage

This covers the hub's database: what it stores, how to configure and back it up,
the retention jobs, the load-test results and how to size the disk. The rest of
the operator guide (install, keys, Compose) is Phase plan 1.11 and is not
written yet.

## The database

The hub keeps its state in one SQLite file (`[storage] db_path`), in WAL mode.
The schema is the hub DDL from `03 - Reference Schemas.md` ("Database schema"),
created on first start; `hub_meta.schema_version` is `2`. Version 2 lets a
binding have no event (a miner that mines as its address, ADR-006 §6); a
version-1 database is upgraded in place when the hub opens it.

- **Hot path in memory, every share durable.** The score ledger, bindings,
  payouts and the snapshots of the live job sets are held in memory and loaded
  at startup. Each accepted share is committed in one transaction before
  `mining.submit` is answered: the `shares` row, the signed `receipts` row, the
  miner's `scores` row and `ledger_state`. A new snapshot is committed before
  the job that commits to its root is issued. Window payouts, ledger entries,
  distributions and bindings are written when they happen.
- **Not durable:** worker counters (`workers.accepted/stale/rejected`,
  `best_share_diff`) and miners' `last_seen_ms` are flushed on every template
  refresh, so a crash loses at most one refresh interval of those counters.
  Hashrate estimates restart from zero.
- **Fail-stop.** If a write fails (disk full, I/O error) the hub stops
  accepting shares and stops issuing jobs, raises an alert and reports
  `ok: false` on `GET /health`. It never hands out a receipt it did not store.
  Fix the disk and restart the hub.
- **Bound to one hub key.** `hub_meta.hub_npub` records the key that created
  the file; the hub refuses to open a database that belongs to another key.
- **`ledger.alpha_fp`** is stored with the ledger. Changing it in `hub.toml`
  after the first start has no effect (the hub logs a warning); the published
  value must not change under miners' feet.

Departures from the reference DDL, all forced by retention or the engine:

| Table | Change | Why |
|---|---|---|
| `receipts` | keyed by integer `seq` (the API paging cursor), `share_hash` UNIQUE; adds `local_target`, `d_fp_after` | the signed receipt must be rebuilt byte for byte for `GET /receipts` |
| all | no `REFERENCES` clauses | `shares` is pruned after 24 h while `receipts` and `hub_shares` that point at it are kept for weeks |
| `shares` | `local_target` is the compact nBits integer, `extranonce2` holds extranonce1‖extranonce2 | matches the receipt; the dedupe key needs both extranonces |
| `distribution_outputs` | adds `script` | the payout script paid |
| new | `hub_meta`, `binding_state`, `aliases`, `pay_scripts`, `standalone_blocks` | engine state the reference schema has no table for |

All u128 values (scores, `D`, totals, rescale factors) are decimal strings.

### Configuration

```toml
[storage]
db_path = "/data/hub/hub.sqlite"
synchronous = "normal"                     # or "full"
retention_shares = "max(2 windows, 24h)"
receipts_days_after_maturity = 30
```

- `db_path` unset gives an in-memory database (tests and devnets only).
- `synchronous = "normal"` (the default) makes every share's commit survive a
  hub crash or kill; the WAL is fsynced at checkpoints, so a power loss can
  lose the last commits. `"full"` also fsyncs every commit. Commits are
  serialised behind the engine lock, so `full` caps the hub at about
  `1 / fsync latency` shares/s: fine on a datacenter NVMe (fsync well under
  1 ms), not on a slow or virtualised disk. On the test machine below, `full`
  sustained the average rate but with fsync stalls of up to 15 s that broke
  the snapshot-lag gate. Measure fsync on your disk (for example with
  `fio --fsync=1`) before choosing `full`. After a power loss with `normal`,
  receipts a miner fetched in the last seconds may be missing on restart and
  their auditors will flag them; the ledger itself reloads consistently.
- The reference `hub.toml` puts the two retention keys in a `[retention]`
  table; this build reads them from `[storage]` (`retention.shares` is
  `retention_shares`). `retention.snapshots = "referenced"` is the only
  behaviour and has no key.

### Backup

The database plus the hub's nsec are the whole hub. Back up the database with
SQLite's online backup, which is safe while the hub runs:

```bash
sqlite3 /data/hub/hub.sqlite ".backup /backup/hub-$(date +%F).sqlite"
```

Copying the file with `cp` while the hub runs can produce a torn copy; copy
`hub.sqlite`, `hub.sqlite-wal` and `hub.sqlite-shm` together only when the hub
is stopped. A restored backup loses every receipt issued after it was taken,
which auditors will report as withheld receipts, so back up often (hourly is
cheap) and keep the hub stopped until the restore is complete.

## Retention jobs

They run inside the hub (from the driver tick) and delete in batches of 10,000
rows per tick, so a large prune never holds the engine lock for long.

| Job | When | Deletes | Keeps |
|---|---|---|---|
| Shares | hourly | `shares` accepted before the cutoff | rows a `hub_shares` row references |
| Snapshots | hourly | snapshots with `referenced_by IS NULL` whose job set is stale (template older than every live job), except the newest | every referenced snapshot |
| Receipts | daily | receipts whose credit is in a snapshot paid by a block that matured at least `receipts_days_after_maturity` days ago, and that are themselves that old | everything else |

Never deleted: `ledger_entries`, `distributions`, `distribution_outputs`,
`window_payouts`, `payout_shares`, `rescales`, `hub_shares`, `bindings` and
referenced snapshots.

- **Share cutoff.** `"max(2 windows, 24h)"` keeps the longer of 24 h and the
  time spanned by the newest two decay windows of shares. One window is
  `1/(1 - alpha)` shares: 65,536 at the default `alpha_fp`, about 8 minutes at
  133 shares/s, so 24 h dominates at any realistic share rate. A plain duration
  (`"36h"`, `"2d"`) also works.
- **Receipt cutoff.** A receipt with `snapshot_seq = s` is first committed in
  snapshot `s + 1`. The daily job takes the newest snapshot paid by a block that
  matured at least N days ago and deletes the receipts committed in it or
  earlier, oldest first. Receipts that no matured block has paid yet are kept.
  The decaying ledger keeps a trace of every share in every later snapshot, so
  "the last block that paid their epoch" (Reference schemas) is read as the
  first matured block whose snapshot includes them; N days is the window
  auditors have to fetch and check them. `GET /hub` publishes N as
  `receipts_retention_days`.
- **Pruned snapshots** answer `410 Gone` on `GET /ledger/{seq}` and
  `GET /proof/{seq}/{npub}`. Unreferenced snapshots stay readable for up to an
  hour after their job set goes stale, which covers late `SnapshotReferenced`
  messages from the sidecar.

## Load test

`hb-loadtest` (and the ignored test `load_2000_workers_60s`) drives one hub's
`Engine` in process: simulated workers grind real proof of work at the minimum
share difficulty (1/65536, weight 1) against the hub's live jobs and submit
through `Engine::submit`, so every share takes the production path (dedupe,
PoW check, ledger credit, signed receipt, SQLite commit). A driver thread ticks
and refreshes as `stratum::run_driver` does. Stratum framing and TCP are not
in the loop; `01 - Build Spec.md` (hub sizing) cites Hydrapool holding 2,000
connections at about 1% CPU, so the engine and the database are the parts worth
measuring. The simulated chain never finds a block at the configured
difficulty, so no payouts run during the test.

At minimum difficulty a share costs 65,536 double-SHA256 hashes on average,
so 133 shares/s needs about 8.7 MH/s of CPU grinding. Without SHA-NI that is
more than an 8-thread desktop delivers even with midstate hashing, so the
short test **pre-grinds**: before the clock starts it grinds every worker's
shares against the first job, which stays live for 8 refreshes, then submits
them on schedule. The engine still checks each share's proof of work. Long
runs (`--duration` beyond about seven refreshes) grind live, and the achieved
rate is then this machine's hash rate.

```bash
scripts/cargo.sh test --release -p harness --test load -- --ignored --nocapture
scripts/cargo.sh run --release -p harness --bin hb-loadtest -- --duration 24h --db /target/load.sqlite
```

What it measures:

- **Shares/s** accepted, against the target `workers / share_interval`.
- **receipts == accepted**: receipt rows in the database, the engine's
  `receipts_issued` and `shares_accepted` and the generator's own count must
  all agree.
- **Snapshot commit lag**: for every accepted share, the time until the next
  snapshot (the first one whose leaves include its credit) is committed. The
  gate is p99 at most one refresh interval.
- **Submit latency**: lock wait plus `Engine::submit`, including the commit.
- **Bytes per row**: SQLite's `dbstat` per table including its indexes, after
  a WAL checkpoint.

### Results

Measured 2026-10-29 on a Windows 10 desktop, 8 logical cores, in the
`hashbridge-dev:1.88` container under Docker Desktop (WSL2 VM disk), release
build, database in the container's `/tmp`.

**2,000 workers, 60 s, pre-ground, `synchronous = normal`, 10 s refresh**
(`load_2000_workers_60s`): gate passes.

| Metric | Value |
|---|---|
| Workers / miners | 2,000 / 500 (4 workers each) |
| Shares/s (target / achieved) | 133.3 / 133.3 |
| Accepted / receipts issued / receipt rows | 8,000 / 8,000 / 8,000 (equal) |
| Rejected / stale | 0 / 0 |
| Snapshots taken | 7 |
| Snapshot commit lag p50 / p99 / max | 5,010 / 9,930 / 10,040 ms |
| Submit latency (lock wait + submit + commit) p50 / p99 / max | 0.28 / 22.4 / 53.2 ms |
| Refresh (snapshot of 500 leaves + commit + job) p99 | 28 ms |
| `shares` incl. 3 indexes | 197 B/row |
| `receipts` incl. 2 indexes | 296 B/row |
| Whole database per accepted share | 579 B |

**Same load, `synchronous = full`:** 133.3 shares/s on average and
receipts == accepted, but submit p50 4.2 ms, p99 240 ms and a worst stall of
14.7 s, refresh up to 3.3 s, and commit lag p99 10,030 ms, which fails the
gate. The disk's fsync latency is the limit (see `synchronous` above).

**Live grinding, `synchronous = normal`:** with 2,000 workers this machine
reaches 80.6 shares/s in a 40 s burst (CPU bound). A 10-minute run with
1,200 workers and the default 30 s refresh (`hb-loadtest --duration 10m
--workers 1200`) sustained 56.6 of the 80 shares/s targeted (the generator,
not the hub, fell behind) and passed the gate: 33,989 accepted = 33,989
receipts, commit lag p50 / p99 / max 14,960 / 29,730 / 30,026 ms against the
30 s refresh, submit p50 0.31 ms, p99 74 ms, refresh p99 65 ms, and 198 / 298
B per `shares` / `receipts` row, the same as the short run.

Reading the numbers:

- **receipts == accepted** held in every run, including the `full` run with
  multi-second stalls: no share was accepted without its receipt row.
- **Commit lag** is about uniform on `[0, refresh]` by construction (a share
  waits for the next refresh), so p99 is about 0.99 × refresh plus the refresh
  duration. With the default 30 s refresh the gate holds while a refresh takes
  under about 0.3 s; it took 28 ms with 500 miners.
- **The hub side has headroom.** Submit p50 of 0.28 ms puts the engine and
  database at roughly 3,000 shares/s before the lock saturates; p99 is
  dominated by WAL checkpoints and lock waits behind a refresh.
- **Not covered:** the 24 h run (Phase 1 exit gate 2) needs a machine that
  can grind 8.7 MH/s (about 12 cores without SHA-NI, or SHA-NI) or a hardware
  miner pool, and should run on the target disk. Hourly and daily retention
  only fire in long runs; they are covered by `tests/storage.rs` with a moved
  clock. Stratum framing and TCP are outside the loop.

## Sizing

Inputs: `W` workers, `I` seconds per share per worker (vardiff target), `M`
miners with a balance, `T_s` share retention, `N` = `receipts_days_after_maturity`,
`T_pay` the time from a share to the maturity of the first block that pays a
snapshot containing it (expected federation block interval plus 100 blocks,
about 17 h), `f` this hub's fraction of federation hub-shares, `L` leaves per
snapshot (about `M`), `S` payout script length (22 to 34 bytes).

```
R          = W / I                                   shares/s (= receipt rows/s)
shares     = R * T_s * 197 B                         rolling, T_s = max(24 h, 2 windows)
receipts   = R * (T_pay + N days) * 296 B            rolling
snapshot   = ~200 B + L * (49 + S) B                 one row
referenced = f * 8,640/day * snapshot                grows forever (never pruned)
live snaps = (3600 / refresh + 8) * snapshot         rolling, unreferenced
```

Add about 10% for SQLite free pages and the WAL (it is truncated on clean
shutdown and checkpointed every ~4 MB).

Worked example, `W = 2,000`, `I = 15 s`, `M = 500`, P2WPKH scripts, `N = 30`,
`f = 10%`, 30 s refresh:

| Table | Rate | Steady size |
|---|---|---|
| `shares` (24 h) | 133 rows/s, 2.27 GB/day | 2.3 GB |
| `receipts` (30 days past maturity, `T_pay` ≈ 1 day) | 133 rows/s, 3.41 GB/day | ~106 GB |
| `snapshots`, unreferenced (1 h + live jobs) | 120/h × 36 KB | ~5 MB |
| `snapshots`, referenced | 864/day × 36 KB = 31 MB/day | +11 GB/year |

The receipt retention dominates: 30 days of receipts at the full share rate
is about 100 GB, more than the 60 GB disk `01 - Build Spec.md` budgets for a
hub and its pruned node. Each halving of the share rate (doubling `I` via
`vardiff_target_secs`) or of `N` halves it. `shares` at ~200 B/row matches the
Reference schemas' 2.3 GB/day estimate (the indexes fit in the 200 B).

`ledger_entries` is not in the table because its size depends on payout
volume, not share rate, but note how this build writes it: a window payout
adds a credit and a fee row for every miner leaf of every paid hub-share's
snapshot, that is `2 * L` rows per paid hub-share. A federation block that
pays thousands of this hub's hub-shares therefore adds millions of rows, kept
forever and also held in memory. Aggregating to one credit and one fee row
per (block, miner) is needed before mainnet volumes; it is a follow-up, not
part of this storage change.
