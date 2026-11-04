# HashBridge Pool — design documents

A federated, self-hosted Bitcoin mining pool: self-hosted hubs (a validating `bitcoind` + Hydrapool + new code) on a shared P2Poolv2 sharechain, with hub accounting that miners can audit cryptographically. Everything is Markdown so developers and auditors can read it the same way.

## Files

| File | What it is | Read it when |
| --- | --- | --- |
| `01 - Build Spec.md` | The specification, 15 numbered sections: build-vs-fork decision, constraints and share-rate math, architecture, hub (Tier A) and federation (Tier B) specs, ledger-commitment extension, payout layer and opt-out project donation, miner experience, protocol and messages, threat model, bootstrapping plan, build plan, open questions, glossary, references. Four diagrams inline as Mermaid. | Before writing any code; it is the normative design. |
| `02 - Phase Plan.md` | Five phases for a two-developer team: objectives, entry criteria, workstreams with owner and estimate, deliverables, measurable exit gates, risks, definition of done, dependency order, and a 24-ticket **First issues** backlog. | To pick up work; start at "First issues". |
| `03 - Reference Schemas.md` | Key-level contracts: `params.toml`, `hub.toml`, `sidecar.toml`, `auditor.toml`; SQL DDL for hub, sidecar and auditor; the six Nostr event kinds; the hub API (signed envelope, auth, every endpoint's body). | While implementing any crate; these are the interfaces between crates and between hub and miner. |
| `operator.md`, `miner-guide.md` | Running a hub, and mining on one and auditing it. | Before you run anything. |
| `implementation-status.md` | What is built, what still stands in, what is not started, and every amendment to the spec above. | Before trusting the spec on a detail. |
| `openapi.yaml`, `nip-draft.md` | The hub's API, and its Nostr events. | When writing a client. |
| `diagrams/*.png`, `diagrams/src/*.mmd` | Rendered PNGs and Mermaid sources of the four diagrams in the spec. The Mermaid is the source of truth; the same blocks are inlined in `01`. | Only if you want the pictures outside the spec. |

## Reading order for a new developer

1. `01 - Build Spec.md` §1–§3: why this shape, the share-rate and variance math that forces it, and the component map.
2. `01` §6 (ledger commitments) and §7 (payouts): the one new mechanism and how money moves.
3. `01` §9 and `03 - Reference Schemas.md`: the contracts you will code against.
4. `02 - Phase Plan.md` → "First issues": tickets #1–#8 need no funding and no new code; #9 onward is Phase 1.

## Conventions an implementer must respect

- Three difficulty thresholds: **local target** (per-worker vardiff) < **federation target** (one hub-share every 10 s federation-wide) < **Bitcoin target**. A local share is receipted and scored by the hub; a hub-share is also broadcast; a block is also submitted. See the glossary (`01` §14).
- `HubShareFound` is sent to the sidecar **before** local accounting runs. The coinbase commitment is fixed **before** any miner hashes it. Payout is computed from the **snapshot the paying hub-share committed**, never from the live ledger. (`01` §3 sequence diagram.)
- Scores are integers (u128 stored scores, Q64.64 `D`); the second (Python) implementation must reproduce every fixture bit-for-bit. Floating point is never on a consensus or audit path.
- Config keys are tagged **C** (consensus), **P** (policy, published) or **O** (operational). Changing a **C** key is a federation parameter change, not a config edit.
- Items marked *provisional* depend on Phase 0's reading of the upstream code (P2Poolv2, Hydrapool). Resolve them in the TDR before building on them; amend the spec and this folder in the same PR.
- The ~900 EH/s network hashrate used in `01` §2 was the working figure on 2026-10-28; refresh before quoting.

## Upstream projects this builds on

- P2Poolv2 — https://github.com/p2poolv2/p2poolv2 (sharechain; Rust, AGPL-3.0)
- Hydrapool — https://github.com/256foundation/hydrapool (self-hosted pool; Rust, AGPL-3.0)
- Stratum Reference Implementation (SV2 roles) — https://github.com/stratum-mining
- Hashpool (Cashu mint pattern, SRI fork) — https://github.com/vnprc/hashpool
- Cashu Development Kit — https://github.com/cashubtc/cdk
- Bitcoin Core / Bitcoin Knots for the node; BDK for the mode A wallet

Licence for the project's own code: AGPL-3.0 (decided in `01` §1; recorded as ADR-001 in Phase 0).
