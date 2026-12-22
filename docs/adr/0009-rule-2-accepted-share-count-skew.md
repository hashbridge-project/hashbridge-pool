# ADR-0009: Audit Rule 2 Accepted-Share Count Skew (`--accepted`)

**Status:** Accepted (Accepted 2026-12-20)

A live count supplies a strict lower bound. Timestamped counts bound both sides with 60 seconds of clock skew and slack only on the upper side. Drained workers can request strict equality with `--accepted-exact`. Local counters cannot substantiate public accusations. The alternatives below record the original discussion.

**Date:** 2026-12-09  

---

## Context

Under Audit Rule 2 (`crates/auditor/src/lib.rs`), when a miner passes `--accepted n` (the miner's own count of accepted Stratum shares), the auditor checks both directions of receipt parity:
1. **Withheld receipts (no slack):** if the hub served fewer receipts than `n` (`receipts < n`), Rule 2 fails immediately.
2. **Excess receipts (bounded slack):** if the hub served more than `n + (4 + n / 200).min(32)` receipts, Rule 2 fails and emits signed evidence (`"excess receipts issued"`).

In live operation, a miner's count `n` and the auditor's HTTP fetch of `/receipts` are never taken at the exact same instant. At the default 15 s share interval, a single worker passes the 4–32 share slack in **1 to 8 minutes**, and a multi-ASIC farm passes it in **seconds**. If a miner reads `n` from its dashboard and runs `hb-auditor --accepted n` a minute later without stopping the rigs, a completely honest hub fails Rule 2 with evidence published against it.

---

## Interim Mitigation

`docs/miner-guide.md` now documents that `--accepted` must be read at the exact moment the audit runs (or with miners stopped), and explains that an `"excess receipts issued"` failure on a live miner indicates a stale share count rather than hub misbehavior unless the count was synchronized.

---

## Candidate Options for User Decision

- **Option 1 — Timestamped share count (`--accepted <n>@<unix_ms>`):** Allow (or require for the excess-receipts check) the miner to supply the timestamp when `n` was read, so Rule 2 compares `n` only against receipts dated `<= unix_ms` (leaving newer receipts out of the excess check while still verifying them under Rules 1–7).
- **Option 2 — One-sided live parity by default:** Keep the zero-slack withheld-receipts check (`receipts < n`, adding no slack on the withheld side) active on live `--accepted n`, and run the excess-receipts check only when `--accepted-exact` / `--stopped` or a `--to <unix_ms>` upper bound is given.
- **Option 3 — Keep current Rule 2 unchanged:** Rely on operator/miner discipline and `hb-miner` reading its local counter immediately before invoking `hb-auditor`.

---

## Next Step

Await owner decision before modifying Rule 2 (`crates/auditor/src/lib.rs`). Any change will ship with a corresponding amendment in `docs/implementation-status.md` and tests.
