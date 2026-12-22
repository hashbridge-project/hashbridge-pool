# ADR-0008: Audit Rule 10 False Failures on Honest Hubs (Pending Carry and Short Multi-Connection Days)

**Status:** Accepted (Accepted 2026-12-20)

Use **hb-auto-2** with day t−2 final at midnight, a shared work reservation per connection (2A), and an inconclusive one-quantum band outside the existing daily and monthly tolerances. Unfinalized sources return NotJudged. Keep hb-auto-1 for historical verification. The alternatives below record the original discussion.

**Date:** 2026-12-09  

---

## Context

Audit Rule 10 (`crates/auditor/src/split.rs`, TDR 06 §5.4) judges any closed UTC day `t` where a `split=auto` or `split=N` miner accumulated at least 500 receipts against a single day-wide `target_bps` (`10_000 - f_t` for `split=auto`) with a `±200 bps` (`±2.0%`) tolerance.

Independent review identified **two** scenarios where a completely honest hub running the exact documented router (`hub_api::split::choose`) can fail Rule 10 and have evidence published against it:

### Case 1 — Midnight Pending-Window Carry (`|f_t - f_{t-1}| > 200 bps`)

While day `t - 1` is finalizing on the sharechain (median time past midnight + 10 shares, normally ~2–5 minutes, or longer during a sharechain stall), `split=auto` carries yesterday's `1 - f_{t-1}` (Amendment 48/52).
- Suppose `f_{t-1} = 10%` (90% upstream carried) and `f_t = 40%` (60% upstream target).
- A miner whose entire day's work (`>= 500` receipts) falls inside the pending window finishes at **90% vs 60% ± 2% (+30% fail)**.
- Even if the miner stays online after `f_t` computes, pulling a 90% average down to `<= 62%` at 0% upstream requires at least `0.45 * N_pending` post-computation receipts; if the sharechain stalls for >69% of the day, even 0% upstream for the rest of the day cannot recover below 62%.

### Case 2 — Many Connections With Few Shares Each (Per-Session Sawtooth Bias)

`Engine::route_work` (`crates/hub-api/src/engine.rs`) sums the work of a connection's (session's) workers and balances each session independently via `hub_api::split::choose` (sending upstream while below target and to federation once above). Workers on the same connection are balanced together, so Case 2 occurs across **many separate connections** (e.g., a farm of ASICs failing over for a short window). At a 90% upstream target, the federation turn falls on the 2nd step of every 10-step cycle, so a connection that disconnects part-way through a cycle has systematically over-contributed to federation. Because the shortfall has the **same sign** across every connection, it adds up instead of cancelling:

| Connections (sessions) | Shares each | Target upstream | Realized upstream | Receipts | Rule 10 (`day_fails`) |
| --- | --- | --- | --- | --- | --- |
| 1 | 600 | 90% | 90.00% | 600 | Pass |
| 10 | 120 | 90% | 90.00% | 1,200 | Pass |
| 20 | 60 | 90% | 90.00% | 1,200 | Pass |
| 25 | 32 | 90% | 87.50% | 800 | **Fail** |
| 100 | 8 | 90% | 87.50% | 800 | **Fail** |
| 50 | 12 | 90% | 83.33% | 600 | **Fail** |
| 60 | 9 | 60% | 55.56% | 540 | **Fail** |

With job-period routing (30 s default), a single session's worst-case shortfall at 90% is 0.8 of a step, requiring ~40 steps (~20 minutes) to guarantee being within 2%. A farm failing over to the hub for 10 minutes with many separate connections can exceed 500 total receipts and falsely fail Rule 10.

---

## Candidate Options for User Decision

### For Case 1 (Pending Window)
- **Option 1A — Piecewise Rule 10 target:** Commit `computed_at_ms` on the signed `/split/auto` record (bounded by the sharechain finalization timestamp) and have Rule 10 score receipts before `computed_at_ms` against `1 - f_{t-1}` and receipts at/after `computed_at_ms` against `1 - f_t`.
- **Option 1B — Exclude pending-window receipts from Rule 10:** Treat the `[00:00, computed_at_ms)` interval like a declared outage window when computing the day's realized split (bounded to prevent abuse by checking sharechain finalization time).

### For Case 2 (Multi-Connection Short Sessions)
- **Option 2A — Account-level (per-miner) shared deficit accumulator in the hub router:** Balance `split::choose` across the miner's `(miner_id, split)` group rather than per connection/session, so one session's federation step is immediately offset by another session's upstream step. *(Hub-side change only; no audit-rule change needed!)*
- **Option 2B — Randomize initial phase per session:** Initialize each session's phase offset uniformly in `[0, 10_000)` so partial-cycle bias has zero mean across connections instead of adding constructively. *(Hub-side change only; requires slightly larger variance tolerance or higher minimum receipt count only for extreme skew.)*
- *(Note: a Rule 10 per-session minimum is not viable without changing the signed receipt schema, because signed receipts do not carry a session/connection identifier and an independent auditor cannot group receipts by session.)*

---

## Next Step

Await owner decision before modifying Rule 10 (`crates/auditor/src/split.rs`) or `hub_api::split` (`crates/hub-api/src/split.rs` / `engine.rs`). Any Rule 10 change will ship with a corresponding amendment in `docs/implementation-status.md` and fixture/test coverage.
