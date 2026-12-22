# ADR-0007: Sharechain Output Cap (B1), Invalid Uncles (B3), Old-Fork Floor Shares (B5), and Migration

**Status:** Accepted (Accepted 2026-12-20)  
**Date:** 2026-12-09, accepted 2026-12-20  

---

## 0. The decisions

What was decided on each open question below. The sections after this one are the proposal as it
was put, kept for its reasons and numbers; where they differ, this table holds.

| Item | Decision | Where it is |
| --- | --- | --- |
| **B1** coinbase cap (§1) | Keep the iterative payee fold and the post-fold cap of 500 outputs. No priority queue over fallbacks. A hub whose fallback the cap drops was paid nothing and owes nothing: `hub_sats == 0` and `through_hub == 0` | Node, `fed_sidecar::{fold,payee,p2pool}`, `pyledger`, and `attributions` in `fixtures/v1/payout-lists.json` |
| **B3** invalid uncles (§2) | Uncles stay, up to `max_uncles = 3`, now a parameter in `networks/<chain>.toml` that `federation_id` commits. An uncle's parent must be on its nephew's ancestry, and only a fully validated uncle counts. If the node's determinism tests or the W6 gate slip, the freeze ships with `max_uncles = 0` | The parameter: here and in the node. The validation rules: the node |
| **B5** old-fork floor shares (§3) | Local admission limits on both routes a share can come by: 144 shares deep, 8 side bodies a height, 256 MiB in all. A deferred branch is never marked invalid | The node |
| **B6** a fork the node cannot follow | The node keeps a 24 h buffer (`window / 14`), and says `unresolvable_heavier_fork` once a heavier branch has been unresolvable for 30 s. The hub then mines standalone, declares it, and says so until the node is well (§6) | The node's `/health` and IPC; `hub_api::{node_health,node_link}`, `engine/node_fork.rs`; the runbook in `docs/operator.md` |
| **W6** window scaling (§5) | `max_payees = 16`. No `min_part`, and no cap on a window's distinct payees. Scripts are interned as `ScriptId(u32)` with their address order cached. Gate: a full hostile window on 4 vCPU and 8 GiB at p99 of 1.5 s or less, never over 2 s | `fed_sidecar::{intern,fold}`, `tests/attribute_timing.rs`; the node's own |
| **Migration** (§4) | A fresh genesis for Testnet4 and mainnet under `ruleset_version = 2`. A parameter file that names no ruleset is ruleset 1, with 256 payees and the `federation_id` it always had | `networks/`, `networks/legacy/` |

---

## 1. Iterative Payee Fold & Post-Fold Coinbase Output Cap (B1)

### Context

Under TDR 05 §3 (`fed_sidecar::fold::Weighed::pay`, with the rule written out in `fed_sidecar::payee::fold_exactly`, `p2poolv2_lib::accounting::payout::payout_distribution::append_window_distribution`, and `tools/pyledger/pyledger.py::payout_lists`), a sharechain payout window folds sub-dust non-fallback payees and excess non-fallback payees beyond `limits.max_outputs` (500 on mainnet) into the fallback scripts they came through.

Two gaps existed in the single-pass rule:
1. Folding a payee whose share allocated 100% of its weight to payees (`sum(parts) == 2^32`) activates a previously zero-weight fallback script, keeping the output count above `max_outputs` even after one pass.
2. Even after every foldable payee has folded, distinct fallback scripts alone can exceed `max_outputs`, producing an overweight coinbase.

### Current Rule (Implemented Identically Across Node, Hub, and Python)

1. **Iterative payee fold:** Over active payee-only scripts (never a fallback in the window), ascending by `(amount, script_bytes)`, fold while `amount < dust_sats` or `remaining > max_outputs`, moving `contrib[s][f]` to each fallback `f`. Repeat until no foldable payee remains to fold. Because folding conserves `Σw`, implementations maintain floor amounts and the last-address remainder incrementally in `O(log N)` per fold (bounding adversarial 501-output / 461-payee chains to 2 splits instead of 232–461 splits) and run one exact split on the converged weights.
2. **Post-fold cap:** If more than `max_outputs` outputs still remain after all foldable payees have folded, sort the post-fold outputs ascending by `(amount, script_bytes)`, drop the smallest `len - max_outputs` scripts, and run one final proportional split across the surviving `<= max_outputs` scripts.

Pinned by shared vectors in `fixtures/v1/payout-lists.json` (including the 3-fallback cap, 5-share zero-prefold fallback cap, and the 501-output adversarial fold chain with checksum `7804605452`).

### Open Decisions, as Proposed (decided: §0)

1. **Who loses when the cap binds:** Because payees fold before any fallback is dropped, 500 distinct single-share fallback scripts (0.43% of window work) crowd all 390 direct-paid hub miners out of the coinbase (folding them into their hubs) while paying 470 sub-dust fallback scripts (~2,660 sats each). Also, a share whose payee list leaves a 1-unit rounding remainder on its fallback keeps a 0-sat slot under the cap (dropped first once the cap binds). Alternative policies (e.g., applying `dust_sats` to fallbacks or capping per-window fallback intake) can replace step 2 before mainnet freeze.
2. **Iterative fold vs. single-pass ordered fold:** Keeping the iterative fold (now `O(N log N)` via incremental floor tracking) preserves all existing outputs without changing valid coinbases; switching to a single ordered pass would change outputs on zero-prefold fallback windows.

---

## 2. Invalid-Uncle Handling (B3)

### Context

`docs/architecture/share-processing-pipeline.md` (in `hashbridge-node`) warns that `validate_uncles` must **not** reject a nephew based solely on an uncle's local `Status::Invalid` metadata: a node that has not yet judged the uncle (`HeaderValid`) accepts the nephew while a node that has (`Invalid`) permanently rejects it, splitting the chain (and B2's recoverable future-timestamp rule makes validation timing controllable).

### Interim Action

The local-status `Status::Invalid` check in `validate_uncle_positions` has been **reverted** so nephew validity is deterministic and independent of local uncle validation order.

### Candidate Designs, as Proposed (decided: §0)

- **Option A — Gate nephew validation on judged-valid uncles (wait while `HeaderValid`):** Treat `Pending`/`HeaderValid` uncles as `FailureKind::Recoverable` and `Invalid` uncles as `FailureKind::Consensus`. Guarantees identical verdicts across all nodes regardless of arrival order or late sync, at the cost of delaying nephew confirmation until uncles settle (and exempting pruned uncles below `prune_height`).
- **Option B — Cascading invalidation (per `docs/architecture/share-processing-pipeline.md`):** Keep header/position validation independent of uncle body status, and deterministically exclude `Invalid` uncles from PPLNS weight or cascade invalidation when an uncle transitions to `Invalid`.

---

## 3. Old-Fork Floor-Difficulty Shares (B5 — Third Route)

### Context

Pre-storage checks in `BlockReceiver::validate_before_store` now block (1) shares stamped `> MAX_FUTURE_TIME_SECS` (120 s) ahead of local time, (2) children of `Invalid` parents, and (3) children of parents stamped `> 120 s` ahead.

A third route remains open by design of absolute ASERT: a valid share `A` built on an old ancestor (e.g. 24 h back, above `PRUNE_DEPTH`) and stamped `now` pays the old ancestor's target, and its descendants are far behind schedule so ASERT clamps them to the floor target (up to 8,038 consecutive floor shares from 24 h back at 1,036x floor difficulty). Median-time-past + 120 s limits one branch to ~6 shares/s, and floor shares carry negligible work (no reorg risk), but multiple branches can still spend RocksDB storage and validation CPU.

### Candidate Bounds, as Proposed (decided: §0)

- **Option 1 — Minimum chain-work / ancestor-depth admission gate for side branches:** Refuse to store or relay shares branching from a confirmed ancestor deeper than `K` shares (e.g. `K = 144` or `K = PPLNS_WINDOW_BUFFER`, ~24 h) unless the branch carries cumulative work within a fraction of the confirmed tip, or rate-limit unconfirmed side-branch storage per peer/height.
  - *Cost:* Legitimate partitions deeper than `K` cannot catch up via unsolicited side-branch gossip without header-sync proving heavier work first (which header-sync already does!).
- **Option 2 — Side-branch body pruning & per-height cap:** Bound stored non-canonical bodies per height (e.g. max 8 side-branch shares per height) and prune unconfirmed low-work side branches periodically.
  - *Cost:* Minimal consensus impact (purely local storage/relay policy), slightly more store maintenance code.

---

## 4. Running Sharechain Upgrade / Migration Plan (Testnet4 & Mainnet)

Because B1 changes coinbase validity on windows that trigger iterative folding **or** the post-fold fallback cap — including windows with `<= 500` outputs where a fallback newly activated by a fold shifts the last-address remainder away from a payee that the remainder had kept above `dust_sats` — nodes on the old single-pass rule and nodes on the new rule can disagree even below 500 outputs:
- **Testnet4:** Before upgrading live Testnet4 nodes in place, replay both the old single-pass rule and the new iterative-fold + post-fold-cap rule over every historical window of the running Testnet4 sharechain and confirm zero differing windows (or, if any historical window differs, coordinate a fresh Testnet4 genesis). Do not deploy until that replay is run and the owner signs off.
- **Mainnet:** Mainnet has not launched (`HB_ALLOW_MAINNET` remains unset). All consensus rules (B1, B3, B5, W6) must be finalized and signed off before generating mainnet `genesis_time` and `genesis_share_hash`.

---

## 5. Window Payee-Script Scaling (W6)

### Context

`networks/mainnet.toml` sets `window_shares = 120_960` and `max_payees = 256`, and `check_payees` requires only `part > 0` (`p2poolv2_lib/src/shares/payee.rs`). An actor controlling 1% of sharechain work over two weeks (~1,210 shares) can attach 256 unique sub-dust payee scripts per share (~309,760 distinct payee scripts), which all fold back into their own fallback script at zero financial cost.

Measured cost on the round-3 incremental fold (2-CPU container, `opt-level = 3`):
- 30,000 unique sub-dust payees (118 shares × 256, ~0.1% of mainnet window): **124 ms** node / **203 ms** hub (vs. 394 ms round-2 node).
- 300,000 unique sub-dust payees (1,172 shares × 256, ~1% of mainnet window): **2,042 ms** node / **2,231 ms** hub (vs. 5,187 ms round-2 node).
- At **mainnet's unbounded worst case** (`120,960` shares × `256` = **30,965,760** unique sub-dust payees): linear scaling from the 300,000-payee measurement projects **~210 s** per `build_expected_outputs` call (>20× the 10 s target share interval) and **~5.0 GB** of per-window map memory (~160 bytes/entry). Even at 10% of mainnet's window (3.1M unique payees), projected per-share validation time is **~21 s** (>2× the 10 s share interval), confirming a consensus bound (Options 1–2) plus validation caching (Option 3) is required before mainnet launch.

### Candidate Bounds, as Proposed (Consensus / Implementation; decided: §0)

- **Option 1 — Minimum per-payee `part` floor (consensus):** Require each payee entry in `check_payees` to carry at least `min_part` (e.g. `part >= 2^32 / 1024`, ~0.1% of the share, or scaled to avoid dust-spam payees that never survive folding). Bounds useless sub-dust payee amplification while keeping legitimate small miners supported via hub custody.
- **Option 2 — Per-window unique payee cap or per-share `max_payees` reduction (consensus):** Lower `max_payees` (e.g. 64 or 128) or reject shares whose payee lists push distinct window payees above a consensus ceiling.
- **Option 3 — Validation-path distribution cache (non-consensus):** Cache `(anchor_hash, total_sats) -> expected_outputs` in `PplnsWindow` / `validation_worker` so concurrent work building and share validation on the same anchor compute the window once instead of twice (complementary to Options 1–2).

### Measured with 16 Payees

`crates/fed-sidecar/tests/attribute_timing.rs`: one cold attribution of a full window of 120,960 shares,
every payee another script, in a release build held to 4 CPUs and 8 GiB, 100 runs a case.

| Window | Payee entries | p50 | p99 | Slowest |
| --- | --- | --- | --- | --- |
| No uncles, 40 hubs | 1,935,360 | 112 ms | 241 ms | 298 ms |
| 3 uncles a share, 40 hubs | 7,741,440 | 472 ms | 612 ms | 653 ms |
| 3 uncles a share, every share another hub | 7,741,440 | 614 ms | 899 ms | 939 ms |
| 3 uncles a share, 15 payees folding in a second pass | 7,741,440 | 320 ms | 484 ms | 549 ms |

All are inside the gate. The process held 3.3 GiB at its most, the chain it built and the check's own copy of
the window included. The machine was a shared desktop, and an earlier series on it was not inside the
gate: the third case had p99 1.73 s and a slowest run of 2.22 s, over a median of 627 ms. Each run does the
same work, and in a third series the slow runs took more CPU time for it, while other programs ran. The
gate is to be run once more on the hardware it names, with nothing else on it, before a genesis.

---

## 6. A Fork the Node Cannot Follow (B6)

A node that has pruned what a heavier branch builds on cannot take that branch, and cannot know
that it is wrong either. Its own chain goes on, and nothing on it will ever be paid by the rest of
the federation. The node reports this; only the hub can stop its miners working on it.

- **Two signals, one meaning.** `GET /health` answers `{"ok": false, "reason":
  "unresolvable_heavier_fork"}`, and an IPC `Error` begins with the same words. The IPC stays at
  version 3.
- **What the hub does.** It serves standalone jobs from its next pass, sent as clean, and opens a
  fallback in `/federation/fallbacks` whose reason begins with those words, so an auditor leaves the
  stretch out of rule 7 as it does any other. It takes no work from the node, and neither attributes
  nor pays federated blocks from that node's share chain: the pass after the node is well does.
- **When it ends.** When `/health`, asked after the node's last complaint, says the node is well.
  A hub with no `[sidecar] api_url` has nothing to ask, and takes the node back when a new link
  delivers work.
- **What it is not.** A partition the node can heal by itself, which it does within the buffer, or a
  node that is syncing: neither is reported this way.
