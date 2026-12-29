# ADR-0010: Off-Lock `ChainBackend` RPCs (B13) and Persistent Block Submission Retry (B7)

**Status:** Accepted. Implemented in Rounds 7 and 8; Invariant 3 decided and the queue made durable by amendment 62 (§3)  
**Date:** 2026-12-10; amended 2026-12-21  

---

## Context

`Engine` is shared across Stratum sessions, the HTTP API, `node_link`, `fedwatch`, `sv2_upstream`, `sv1_upstream`, `accounts`, and the driver tasks as `SharedEngine = Arc<Mutex<Engine>>` (`crates/hub-api/src/lib.rs:37`).

In `bd97ed2`, 26 calls on `self.chain` across 13 `Engine` methods (plus `read_tip` via `tip_seen.read`) execute **while holding `Arc<Mutex<Engine>>`**. Because `ChainBackend` RPCs talk to `bitcoind` over HTTP (and can stall for seconds on `getblocktemplate`, `submitblock`, `walletprocesspsbt` / `signrawtransactionwithwallet`, or node restarts), any slow or unreachable `bitcoind` stalls:
- Stratum share acceptance (`submit` / `submit_batch` via the group-commit batcher),
- `/health`, `/hub`, `/metrics`, and other API routes that touch `Engine`,
- job notifications on unaffected paths (e.g. federation node-link jobs stalling behind an upstream `getblocktemplate` or Core wallet payout).

Separately, B7 requires that a found Bitcoin block:
1. Is submitted **outside** `Arc<Mutex<Engine>>`,
2. Is retried persistently in the background until `bitcoind` accepts it (or `tip == block_hash`) or the chain tip moves past `prev_hash` (with one final `submitblock` ask if the tip moved on after a lost answer), so a transient 2 s–30 s `bitcoind` restart while the tip is still `prev_hash` never drops a found block, and
3. Preserves the ordering invariant **"bitcoind first, then sidecar / JDS `PushSolution` / pool"** without stalling sidecar/JDS/pool behind a permanently down `bitcoind`.

---

## 1. Complete Map of All 26 `self.chain` Calls (plus `read_tip`)

| # | Function (`engine.rs`) | `self.chain` call(s) | What can wait behind it today | Implemented off-lock design | Re-check on lock re-entry |
| --- | --- | --- | --- | --- | --- |
| 1 | `read_tip` | `tip_seen.read(&*self.chain)` (called by sync `tick`, `maybe_refresh`, `maybe_refresh_upstream`, `upstream_job_due`, `upstream_failback_ready_with_tip`) | Shares, `/health`, job refresh | Call `chain.tip()` off-lock in drivers (`run_driver`, `run_upstream_driver`, `sv2_upstream`); feed result to `Engine::record_tip_read(res)`. | `self.tip` and `self.tip_seen` updated atomically; stale tip reads cannot regress `storage_error` or newer jobs. |
| 2 | `refresh` | `template` | Shares, `/health`, all paths | `run_driver` calls `Engine::federation_refresh_needed(tip)` under lock, fetches `chain.template()` off-lock, then calls `Engine::refresh_with_template(template)` under lock. | Re-check `storage_error` and `node_live && node_has_work` (Q3) so a slow template fetch never overwrites live node work or declares a false fallback; freeze snapshot before issuing job. |
| 3 | `refresh_upstream` | `template` | Shares, `/health`, all paths | `run_upstream_driver` checks `Engine::upstream_refresh_needed(tip)` under lock, fetches `chain.template()` off-lock, then calls `Engine::refresh_upstream_with_template(template)` under lock. | Re-check `storage_error` and `cfg.upstream.is_some() && sv2.outage.is_none()` (Q3) so a slow template fetch never overwrites a live upstream pool session; freeze upstream snapshot before issuing job. |
| 4 | `bind_address` | `tip` | Stratum `authorize` & shares | Use `self.tip.map_or(0, |t| t.0)` (cached tip kept fresh by driver); never call `self.chain.tip()` on the auth/share path. | N/A (zero RPCs). |
| 5–7 | `stage_one_share` | `submit_block_with_retry`, `tip` | Every Stratum share ack, `/health`, all jobs | Tip lookups use `self.tip.map_or(0, |t| t.0)` (no RPC). Block submission writes a `pending_blocks` row with the share's receipt and queues a `PendingBlockSubmit` (§3), drained by `stratum::run_block_submitter` (see §2 below). | On submit outcome commit under lock (`commit_block_accepted` / `commit_block_rejected`): check `storage_error` and idempotency (`recorded_blocks`) so a block is counted at most once. |
| 8 | `tick` | `header_at` | Shares, `/health`, all paths | `run_driver` calls `Engine::tick_head(tip_read)` under lock, fetches `chain.header_at(b.height)` off-lock for each matured candidate, then calls `Engine::apply_standalone_maturity(...)` and `Engine::tick_tail(tip_read, false)` under lock. | Re-check `b` is still `!b.paid` in `standalone_blocks` and `storage_error.is_none()` before calling `apply_window_payout` and marking `paid = true`. |
| 9–12 | `distribute` | `sign_payments`, `payment_fee`, `release_payment`, `broadcast_payment` | Shares, `/health`, all paths | Core wallet driver (`core_wallet::run` / `core_wallet::step` -> `distribute_off_lock`) runs off-lock: `plan_distribution` under lock -> `chain.sign_payments` + `chain.payment_fee` off-lock -> `record_distribution` under lock (releasing off-lock via `chain.release_payment` if DB write fails) -> `chain.broadcast_payment` off-lock -> `set_distribution_sent` under lock. | Re-check `storage_error`, no new unconfirmed distribution/consolidation appeared, and `record_distribution` succeeds before broadcasting; release locked UTXOs off-lock if DB write fails. |
| 13–16 | `consolidate` | `sign_consolidation`, `payment_fee`, `release_payment`, `broadcast_payment` | Shares, `/health`, all paths | Triggered by `TooManyInputs` in `distribute_off_lock` -> `consolidate_off_lock`: `chain.sign_consolidation` + `chain.payment_fee` off-lock -> `record_consolidations` under lock -> on DB failure `chain.release_payment` off-lock -> `chain.broadcast_payment` off-lock -> `consolidations_sent` under lock. | Re-check `storage_error` and `record_consolidations` return value before broadcasting. |
| 17 | `candidate_mined` | `payment_status` | Shares, `/health` | Free function `candidate_mined_off_lock` / `resolve_payment_off_lock` in `core_wallet.rs`. | Re-check row still unconfirmed in SQLite before calling `payment_confirmed` / `set_distribution_mined` / `set_distribution_sent`. |
| 18–20 | `resolve_payment` | `resend_payment`, `payment_status`, `check_replacement` | Shares, `/health` | Part of `resolve_payment_off_lock` + `chain.check_replacement` (Q2) in `core_wallet.rs` (`follow_distributions_off_lock` / `follow_consolidations_off_lock`). | Apply `Resolved` outcome under lock only if still pending; recognize paying external replacements (`bumpfee`) and wait `PAYMENT_FINALITY` (6) blocks before re-crediting non-paying conflicts. |
| 21 | `watch_payments` | `payment_status` | Shares, `/health` | `watch_payments_off_lock` in `core_wallet.rs` reads `watched_payments()` + `payment_candidates()` under lock, calls `chain.payment_status` off-lock for each candidate, then calls `Engine::settle_watched_off_lock(...)` under lock. | `settle_watched_off_lock` re-checks current DB/payment state and returns any losing bump `(newest_raw, winner_raw, txid)` to release off-lock. |
| 22 | `release_losing_bump` | `release_bump` | Shares, `/health` | `settle_watched_off_lock` returns any `(newest_raw, winner_raw, txid)` tuples to unlock; caller invokes `chain.release_bump` off-lock. | N/A (best-effort UTXO unlock after finality). |
| 23–25 | `bump_payment` | `bump_payment`, `payment_fee`, `broadcast_payment` | Shares, `/health` | `prepare_bump` under lock + `execute_bump_off_lock` in `core_wallet.rs`: `chain.bump_payment` + `chain.payment_fee` off-lock, checks BIP-125 rule 4 (releasing off-lock if insufficient), commits `record_bump` under lock (which increments `metrics.rbf_bumps` once; releasing off-lock if DB write fails), then `chain.broadcast_payment` off-lock. | Re-check `storage_error` and `record_bump` success before broadcast; release added inputs off-lock if rejected or unrecorded. |
| 26 | `upstream_job_due` | `template` | Shares, `/health`, all paths | `sv2_upstream` checks `upstream_job_needed(tip)` under lock, fetches `chain.template()` off-lock, then calls `upstream_job_build(template, live_tip)` and drains `take_upstream_out()` in the same lock hold (Q1) before sending `declare_job`. | Re-check `storage_error`, `sv2.channel` still active and same session, `sv2.declaring.is_none()`, and freeze upstream snapshot before declaring. |
| 27 | `upstream_job_active` | `tip` | Shares, `/health` | `sv2_upstream` passes freshly read off-lock `live_tip: Option<Hash32>` into `upstream_event_with_tip(..., live_tip)` (falling back to `self.cached_tip()`). | Re-check `sv2.declaring` matches `sv2_job`, `storage_error.is_none()`, and `live_tip != d.template.prev_hash` marks `redeclare = true`. |
| 28 | `upstream_set_failed` | `tip` | Shares, `/health` | Uses off-lock `live_tip` passed into `upstream_event_with_tip` / `upstream_declared_with_tip` (falling back to `self.cached_tip()`). | Re-check `tip_moved = live_tip.is_some_and(|t| t != prev)`. |

> **Sync unit-test methods:** Existing `pub fn refresh(&mut self)`, `pub fn refresh_upstream(&mut self)`, `pub fn tick(&mut self)`, `pub fn distribute(&mut self, tip: u32)`, and `pub fn upstream_job_due(&mut self)` remain available as thin wrappers for direct single-threaded unit tests that do not spawn async drivers, while **every runtime driver** (`run_driver`, `run_upstream_driver`, `sv2_upstream`, `stratum`, `api`) uses the off-lock paths exclusively so **zero** `ChainBackend` RPCs hold `Arc<Mutex<Engine>>` during live hub operation.

---

## 2. B7: Off-Lock Block Submission & Persistent Retry

### Ordering Invariant ("bitcoind first") When `bitcoind` Keeps Failing

The the repository invariants invariant states:
> A block goes to `bitcoind` first, then the sidecar; on an upstream custom job, then the JDS's `PushSolution`, then the pool.

When a share meets Bitcoin difficulty (`meets_bitcoin`) on a non-node, non-SV1 job:
1. Under `Arc<Mutex<Engine>>` (`stage_one_share`):
   - Assemble the full block bytes (`btc::block_bytes(...)`).
   - Do **not** call `self.chain.submit_block(...)` under the lock.
   - Do **not** immediately push the deferred sidecar `HubShareFound`, JDS `PushSolution`, or SV2 pool share to their outboxes yet; attach them to the `PendingBlockSubmit` work item handed to the off-lock block submitter.
   - Return share acceptance immediately to the miner (or commit the share batch without stalling other miners).
2. Immediately on the dedicated off-lock block submitter task (`stratum::run_block_submitter` -> `engine::submit_pending_block_with_policy`):
   - **Bounded concurrency & per-parent retry dedup (Q4 / R4):** No block is dropped: what the queue in memory does not hold is on disk (§3). Concurrent blocking submit tasks are capped at 4 via a `Semaphore` so a burst of blocks while `bitcoind` is down cannot starve Tokio's blocking pool. **Every** drained block runs Attempt 1 to `bitcoind` and releases all of its deferred downstream dispatches (`HubShareFound`, JDS `PushSolution`, SV2/account shares); at most one persistent retry loop per `prev_hash` continues retrying on `Err(_)`.
   - **Attempt 1 (bitcoind first):** Call `chain.submit_block(&raw_block)` off-lock.
   - **Release downstream dispatches:** As soon as Attempt 1 returns (whether `Ok(None)`, `Ok(Some(_))`, or `Err(_)`), or **500 ms after `submitblock` was called** (not after the block was queued for one of the 4 permits), whichever is first (§3), dispatch any attached sidecar `HubShareFound`, JDS `PushSolution`, SV2 pool share, and Arrangement-2 account SV2 `Solution`/`Share` (Q7). If a newer tip was already declared while Attempt 1 ran, deferred pool shares are dropped as `stale-tip` (Q1).
     - *Why:* Sidecar, JDS, and the pool **never** run before the first `bitcoind` attempt, AND wait at most 500 ms behind a `bitcoind` that is down or slow (on a custom job, JDS `PushSolution` is then the only path for the block to reach the network!).
   - **Outcome handling:**
     - `Ok(None)` -> lock `Engine`, call `commit_block_accepted(&pending)` (idempotent on `block_hash`: increments `blocks_found` / `path_blocks`, inserts `StandaloneBlock` once if `!federated`). Done.
     - `Ok(Some(rej))` -> lock `Engine`, call `commit_block_rejected(&pending, rej)` (`stale_blocks += 1` on `inconclusive`/`duplicate`, else `alert(...)`). Done.
     - `Err(err)` -> if this task owns the retry loop for `prev_hash`, enter persistent off-lock retry loop:
       - Sleep with capped backoff (100 ms -> 200 ms -> 400 ms -> 800 ms -> 1,000 ms) in <= 50 ms slices checking `block_submit_stop`.
       - On hub shutdown (`Engine::stop_block_submitter()` or drop of `run_block_submitter`, R3): log a warning naming the block hash and height being given up and return within <= 50 ms after any in-flight RPC returns (absolute upper bound: the HTTP client's 10 s connect / 120 s read timeouts in `crates/hub-api/src/lib.rs`).
       - Query `chain.tip()` off-lock:
         - `Ok((_, tip)) if tip == block_hash` -> `bitcoind` already has our block! Lock `Engine`, `commit_block_accepted(&pending)`. Done.
         - `Ok((_, tip)) if tip != prev_hash` -> tip moved on to another block! Ask `chain.submit_block(&raw_block)` **once more** off-lock (returns `Ok(None)` if `bitcoind` already had it as `"duplicate"`, or `Ok(Some("inconclusive"))` if a rival won), commit the result under lock, and **stop** (no further retries).
         - `Ok((_, tip)) if tip == prev_hash` OR `Err(_)` (node restarting / unreachable for 2 s, 30 s, etc.): retry `chain.submit_block(&raw_block)` off-lock; if `Ok(None)` or `Ok(Some(rej))`, commit under lock and stop; otherwise continue retrying until `bitcoind` accepts it, the tip moves past `prev_hash`, or shutdown (`block_submit_stop`) fires.

### Known Trade-offs & Limitations (Q7 / R7)
1. **Invariant 3, decided:** see §3.
2. **The queue on disk:** see §3. Before amendment 62 it was in memory only.
3. **Stale async block shares (Q7):** On upstream and Arrangement-2 account jobs, `stage_one_share` does not exempt an unconfirmed `PendingBlockSubmit` from staleness before `bitcoind` answers: it still enqueues the block for off-lock submission (so no valid Bitcoin block is dropped) and returns `SubmitError::Stale` (no receipt or credit).
4. **`PushSolution` while a newer declaration is in flight (Round 8 note):** Because SV2 `PushSolution` carries no job id and applies to the JDS's latest accepted declaration, if a block is found on job N while declaration N+1 is already in flight, the deferred `PushSolution` can reach the JDS after declaration N+1. The hub's own `bitcoind` always receives the full block first via Attempt 1; `PushSolution` is a best-effort secondary broadcast and is not withheld.

### Idempotency Guarantee
`Engine` tracks recorded block hashes (`recorded_blocks: HashSet<Key32>`, initialized from `standalone_blocks` on startup) so even if a block is confirmed via both `Ok(None)` and a tip match, `blocks_found`, `path_blocks`, and `standalone_blocks` are updated **at most once**.

---

## 3. Decided (amendment 62, 2026-12-21)

1. **The order is kept.** A share that makes a whole Bitcoin block the hub itself assembled (standalone,
   a federation fallback, an SV2 custom job) is receipted and scored in the group commit it arrived in,
   and its deferred dispatches (`HubShareFound`, `PushSolution`, the pool share, an account's share) go
   out after. Every other share still sends `HubShareFound`, or queues its pool share, before it is
   accounted for. The reason is B13's: the first `submitblock` runs off the engine's lock, and the
   alternatives were to hold the lock through it or to leave the miner's share uncredited until it answers.
2. **The block is on disk with the receipt.** `pending_blocks` (schema 16: hash, parent, height, path,
   snapshot number, the raw block, its dispatches, `submit_only`, state) is written in the same
   `synchronous = FULL` transaction as the receipt and the score, and the snapshot it commits is kept
   while it waits. A share that is stale to the ledger and still makes a block is written `submit_only`:
   no credit, and the block is submitted all the same. If that write fails the hub stops, as for any
   failed write, and the block is sent to `bitcoind` from memory at once: a failed disk loses no block. So is
   one whose share the database could not be asked about. A block `bitcoind` took and the hub could not record
   stays queued with its bytes, and the next start records it.
3. **Nothing is evicted.** The 32-entry ring is gone. (Past 512 MiB of blocks with no answer, no new
   job is issued: `bitcoind` has been away for hundreds of them.) The queue in memory is bounded and refilled from
   the table; four `submitblock` calls run at once, one of them kept for blocks not tried yet, and
   one task retries per parent. While `db_path`'s volume has less than `[storage] min_free_mib` (256)
   free, no new job is issued: a block found on it could not be recorded.
4. **500 ms.** Downstream waits for the first attempt's answer, and no longer than 500 ms from the call to
   `submitblock`. A block waiting for one of the four calls has not been submitted, so its dispatches wait
   with it: none ever goes before its block. The attempt goes on behind it. A dispatch whose session, tip or
   declaration has gone by then is dropped rather than sent to a channel that no longer is, and its pool share
   ends `dropped`, not `unconfirmed`: the pool never was sent it. A queued block whose bytes cannot be
   read back from the table has not been submitted either: its dispatches wait, the operator is alerted, and the
   submitter reads the row again until it has the bytes or the row is answered. A `submitblock` that ends in a
   panic is one with no answer, and is retried.
5. **Restart.** The rows a stopped hub left are submitted again at the next start. Dispatches of a session
   that ended with the process are dropped; blocks already counted are not counted again.
6. **Blocks the hub cannot assemble (amendment 64).** On a node's job the node has the transactions, on an SV1
   pool's the pool. Such a block's share is written, with what sending it takes, in one `synchronous = FULL`
   transaction before the miner is answered (`node_submits`, `sv1_submits`), and is sent from memory if that
   write fails or the hub has stopped accounting already.
   - **To the node** it goes at once, not with the link's tick. Until the node answers it is sent again on each new
     link and after a restart, for 10 minutes; after 15 it is given up, with an alert. That needs the node to
     keep a link's jobs after the link ends, which it does in memory: a node that restarts has lost them and
     answers `job not found`, and a block it had not been sent before is lost. One it had, whose answer was lost,
     may be on the share chain: neither that answer nor the 15 minutes makes a hub-share sent before a rejected
     one, and the block watcher decides it.
   - **To an SV1 pool** it is sent again when the hub's own queue or window had no room for it, while the session
     lives and has not cleaned the job. A block on a miner's own pool account goes the same way, on that account's
     session only. A pool takes no share of a session that ended, so on a lost connection or a hub restart
     the row is closed (`unconfirmed` or `dropped`); whether the pool had the block is then not known.

the repository invariants, the repository invariants and `docs/implementation-status.md` say the same.
