# HashBridge Pool — design documents

A federated, self-hosted Bitcoin mining pool across two repositories: `hashbridge-pool` (`AGPL-3.0-only`, the hub `hb-hub`, `hubledger`, `sv2-link`, `auditor`, `hb-miner`, and embedded web UI) and `hashbridge-node` (`MIT OR Apache-2.0`, our trimmed fork of P2Poolv2 v0.16.2 connected over Hub IPC v3; Hydrapool was dropped per ADR-006). Everything is Markdown so humans and coding agents can read it the same way.

Originally exported 2026-10-28; `01 - Build Spec.md` and `03 - Reference Schemas.md` have now been updated in-repo to fold in Phase 0 findings (TDRs 00–02), ADRs 0001–0010, TDRs 03–06b, and Implementation Amendments 1–63 (cross-checked against the live Rust implementation).

## Files

| File | What it is | Read it when |
| --- | --- | --- |
| `01 - Build Spec.md` | The consolidated normative specification (15 numbered sections): two-repo architecture & license boundary, constraints and share-rate math, Hub IPC v3 & two-path Stratum/SV2 architecture, Tier A hub & Tier B sharechain specs, ledger commitments & Audit Rules 1–12, payee lists / Mode A payouts / `hb-fpps-1` / opt-out donation, zero-setup & Nostr miner experience, protocol definitions, threat model, `split=auto` (`hb-auto-2`) bootstrapping plan, build plan, open pre-mainnet questions, glossary, and references. Four inline Mermaid diagrams. | Before writing any code; it is the normative design. |
| `02 - Phase Plan.md` | Five phases: objectives, entry criteria, workstreams, deliverables, measurable exit gates, risks, definition of done, dependency order, and first-issues backlog. | For roadmap milestones and pre-mainnet exit gates. |
| `03 - Reference Schemas.md` | Key-level contracts matching `#[serde(deny_unknown_fields)]` structs and live DDL: `networks/<chain>.toml`, `pools/<chain>.toml`, `hub.toml`, `node.toml`, `auditor.toml`; Hub SQLite schema v18 DDL and auditor `state_file` v2; the seven Nostr event kinds (`38380`–`38382`, `1380`–`1383`); the signed Hub HTTP API (`Envelope`, NIP-98 `hub=` auth, every endpoint's body). | While implementing or auditing any crate; these are the exact interfaces. |
| `operator.md`, `miner-guide.md` | Running a hub (`scripts/hub-up.sh`, wallets, pruning, key rotation, backups), and mining on one and running `auditor`. | Before running a hub or miner. |
| `implementation-status.md` | What is built, what still stands in, what is not started, and the preserved historical log of Amendments 1–63 and Phase 0 findings (50–63 are now folded into `01` and `03`; earlier folds are cited there by number). | For build/test status and change traceability. |
| `adr/` (`0001`–`0010`), `tdr/` (`00`–`06b`) | Architecture Decision Records and Technical Design Reports (code readings, P2Poolv2 payout rule, `hashbridge-node` fork, payee lists, SV2 upstream & backup pools). | When checking design rationale or consensus edge cases. |
| `openapi.yaml`, `nip-draft.md` | Machine-readable Hub HTTP API contract and draft NIP for the seven mining-pool ledger event kinds. | When writing a client or verifier. |
| `diagrams/*.png`, `diagrams/src/*.mmd` | Rendered PNGs and legacy Mermaid sources from the initial snapshot; the updated Mermaid diagrams live inline in `01 - Build Spec.md`. | Only for standalone legacy pictures. |

## Reading order for a new developer or agent

1. `01 - Build Spec.md` §1–§3: two-repo split, share-rate/variance constraints, and the two-path Hub IPC v3 architecture.
2. `01` §6 (ledger commitments, v2 snapshots with scoring-v2 work clocks, Audit Rules 1–12) and §7 (payee lists, Mode A anchored payouts, `hb-fpps-1`).
3. `01` §9 and `03 - Reference Schemas.md`: exact wire, config, SQLite v18, Nostr, and HTTP API contracts.
4. `implementation-status.md` and `operator.md`: what is built, remaining pre-mainnet gates, and operational runbooks.

## Conventions an implementer must respect

- **Engine ordering invariants:** freeze the snapshot and commit `hub_ledger_root` (and payee list on federation) **before** issuing any job; submit valid Bitcoin blocks to `bitcoind` **first**; send Hub IPC v3 `Submit` (or queue SV2 pool shares) **before** local accounting (apart from the found-block `pending_blocks` transaction); split payouts strictly by the **snapshot the paying hub-share committed**, never by the live ledger; persist distributions, sweeps, and consolidations with `synchronous = FULL` **before** broadcast; serialize every payout through the 1,000-sat B9 payment anchor, one distribution in flight.
- **Deterministic integer math only:** scores (`u128`), `D_fp` (Q64.64), `hb-fpps-1`, `hb-auto-2` (with historical `hb-auto-1` vectors), and payee splits use widened integers (up to 512-bit) with `[profile.release] overflow-checks = true`. Floating point is never on a consensus or audit path. Fresh ledgers decay once per whole `q_work` quantum; legacy ledgers keep their original per-share schedule.
- **Four-way format pinning:** canonical byte formats and test vectors are pinned across Rust (`hubledger`), `fixtures/v1/`, Python (`tools/pyledger/pyledger.py`), and browser JS (`web/hb.js`). Existing on-chain snapshot versions (`v1`) are immutable.
- **Config tags:** **C** (consensus), **P** (policy, published and audited), or **O** (operational). Every config struct uses `#[serde(deny_unknown_fields)]`.
- **Two-repo license firewall:** never copy AGPL code from `hashbridge-pool` into `hashbridge-node` (`MIT OR Apache-2.0`).

## Upstream projects this builds on

- **P2Poolv2** — https://github.com/p2poolv2/p2poolv2 (sharechain; Rust, `MIT OR Apache-2.0` since v0.15.3; `hashbridge-node` forks v0.16.2 `de1c1c73`)
- **Stratum Reference Implementation (SRI)** — https://github.com/stratum-mining (`MIT OR Apache-2.0`; `sv2-link` pins stratum v1.12.0 / sv2-apps v0.8.0)
- **Bitcoin Core** (28.1+ GBT, pruned mode, raw-tx wallet RPCs) / **Bitcoin Knots**; **BDK (`bdk_wallet`)** for the optional hot descriptor wallet
- **Hashpool** (https://github.com/vnprc/hashpool) and **Cashu Development Kit** (https://github.com/cashubtc/cdk) — reference for Mode B eHash (experimental, Amendment 54)
- *(Hydrapool was evaluated in Phase 0 and dropped per ADR-006.)*

Licence for `hashbridge-pool`: `AGPL-3.0-only` (ADR-001). Licence for `hashbridge-node`: `MIT OR Apache-2.0` (ADR-006).
