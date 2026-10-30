# Federated Self-Hosted Bitcoin Mining Pool — Build Spec

Oct 28, 2026 · the HashBridge authors

## 1. Decision: integrate and extend, don't build from scratch

Build on existing projects for every component except three: the hub→federation adapter, the ledger-commitment extension to the sharechain, and the deployment glue. Roughly 80% of the stack already exists in Rust under compatible licenses; the remaining 20% is where the design is new.

| Component | Reuse from | Language / license | Verdict | What you write |
| --- | --- | --- | --- | --- |
| Bitcoin node + template provider | Bitcoin Core (IPC) + [sv2-tp](https://github.com/vnprc/hashpool) or Bitcoin Knots GBT | C++ / MIT | Never build | Config only |
| Stratum V1 server (ASIC ingress) | [Hydrapool](https://website-256-f.vercel.app/projects/hydrapool) (custom Rust impl, device-tested) or ckpool (C) | Rust / AGPLv3; C / GPLv3 | Reuse | Nothing — ASIC firmware quirks took Hydrapool a public test campaign to shake out |
| Stratum V2 roles (translator, JDC, JDS, pool) | Stratum Reference Implementation (SRI) crates, e.g. `pool_sv2` on crates.io | Rust / MIT + Apache-2.0 (verify) | Depend (crates), don't fork | Config + a thin wrapper |
| Local share accounting + PPLNS | Hydrapool | Rust / AGPLv3 | Reuse, extend | Ledger Merkle-root export |
| Federation sharechain (uncles, PPLNS-with-decay, share broadcast) | [P2Poolv2](https://github.com/p2poolv2/p2poolv2) | Rust / AGPLv3 | Build on; contribute upstream first | Hub-share metadata + validation rule for ledger commitments |
| Ecash payouts for sub-share miners | [Hashpool](https://github.com/vnprc/hashpool) pattern on the Cashu Development Kit (CDK) | Rust / MIT (verify) | Reuse CDK; copy Hashpool's mint integration | Redemption logic tied to coinbase maturity |
| Non-custodial share market (LN atomic swaps) | P2Poolv2 HTLC scripts | Rust / AGPLv3 | Defer | Nothing until Phase 4 |
| Identity | Nostr npub as username (Hydrapool already does this) | — | Reuse | Nothing |
| Dashboards | Prometheus + Grafana (Hydrapool ships them) | — | Reuse | Federation panels |
| Orchestration | Docker Compose | — | Write | Compose stack, signet/testnet4 profiles |

Why not scratch: a Stratum server that survives every Bitaxe, Antminer and Whatsminer firmware is months of device testing, not design; the sharechain's hard parts (uncle handling, decay windows, compact share relay, TLA+ specs) are already drafted in P2Poolv2; and SRI is the only maintained SV2 implementation, so writing your own means owning protocol drift.

Why not a pure fork either: P2Poolv2 and Hydrapool share a maintainer (Jungly) and Hydrapool’s stated roadmap already includes talking to other instances via P2Poolv2. The ledger-commitment extension is small enough to propose upstream. Maintain a fork only if upstream declines it.

Licensing consequence: Hydrapool and P2Poolv2 are AGPLv3. Any code you link into them is AGPLv3; code that talks to them over a socket can be licensed separately. Since the point is that anyone can self-host, license the whole stack AGPLv3 and stop thinking about it.

## 2. Goals, non-goals and hard constraints

The pool must let a 1 TH/s Bitaxe and a 1 PH/s farm mine the same federation on their own templates, with operator custody bounded and provable, and it must be worth running at 10 PH/s on day one.

**Goals**

- Block templates are always built on the hub’s own node — the miner’s own node when the miner self-hosts — and never by a pool; no component ever sends a template to a hub.
- Participation from \~1 TH/s upward, by aggregating small miners behind a hub.
- Hub operator custody is bounded to one local PPLNS window and every payout is provable against a published commitment.
- Hubs federate on one sharechain so block-finding variance is shared across all of them.
- Self-hostable: one Docker Compose file, no accounts, a Nostr npub as identity.

**Non-goals**: FPPS or any pool-subsidised variance; KYC; payouts that depend on covenants (CTV, OP\_CAT) that are not on mainnet; merged mining; competing with Foundry or AntPool on fees.

**Constraint 1 — share difficulty sets the minimum useful hashrate.** The federation sharechain targets one share every 10 s, following [P2Poolv2](https://github.com/p2poolv2/p2poolv2/wiki/Shares-For-Small-Miners). Share difficulty and the time one miner waits for a share follow from federation hashrate alone:

```latex
D_{share} = \frac{H_{fed} \cdot T_{share}}{2^{32}} \qquad t_{share}(m) = T_{share} \cdot \frac{H_{fed}}{m}
```

Time between shares for one miner, computed from that formula at T = 10 s:

| Miner | Federation 100 PH/s | Federation 1 EH/s | Federation 9 EH/s (\~1% of network) |
| --- | --- | --- | --- |
| Bitaxe, 1.2 TH/s | 9.6 days | 96 days | 2.4 years |
| S19 Pro, 110 TH/s | 2.5 h | 25 h | 9.5 days |
| 2× S19 Pro, 200 TH/s | 1.4 h | 14 h | 5.2 days |
| S21 Pro, 234 TH/s | 1.2 h | 12 h | 4.5 days |

P2Poolv2’s own model puts the floor for direct participation at about two S19 Pros (\~200 TH/s), which get \~4.8 shares per two-week retarget period at a 5 EH/s federation, or \~19 if all three uncle slots per share are filled. Anything below \~100 TH/s needs a hub that issues local shares at seconds-per-share difficulty and submits to the federation as one identity. That is the entire reason for Tier A.

**Constraint 2 — block variance cannot be engineered away.** Network hashrate is around 900 EH/s ([CoinWarz](https://www.coinwarz.com/network-hashrate-charts/bitcoin-network-hashrate-chart) live estimates have ranged 830–1,000 EH/s through 2026; refresh before quoting). Expected blocks per day are 144 × H\_fed / H\_network:

| Federation hashrate | Blocks per day | Mean time between blocks |
| --- | --- | --- |
| 10 PH/s | 0.0016 | \~625 days |
| 100 PH/s | 0.016 | \~62 days |
| 1 EH/s | 0.16 | \~6.3 days |
| 9 EH/s | 1.44 | \~17 hours |

Below \~1 EH/s the federation alone cannot pay anyone on a schedule they can budget against. Section 10 handles this with an SV2 upstream fallback and, later, a share market.

**Constraint 3 — custody.** Without covenants, the only trustless payout paths are a coinbase output per payee (practically ≤100 outputs, the limit Hydrapool uses) or selling shares to a buyer. Everything else is trust-minimised, not trustless, and the spec says so where it applies.

**Constraint 4 — the remote-node problem is the hub problem.** P2Poolv2’s [SV2 page](https://github.com/p2poolv2/p2poolv2/wiki/Using-Stratum-v2) notes that when a third party runs the node, the operator can cheat a miner by not broadcasting that miner’s shares. A hub *is* that third party. Signed share receipts and ledger commitments (Section 6) are therefore mandatory, not a nice-to-have.

**Constraint 5 — bandwidth is not a problem.** P2Poolv2 estimates its P2P traffic at three to four 20–30 kB compact blocks every 30 s, about 32 kbps per node, and targets 1,000 peers per instance. Any hub on residential fibre qualifies.

## 3. Architecture overview

```mermaid
flowchart TB
    subgraph TierA["Tier A — Hub (self-hosted, one Compose file; one validating node per operator)"]
        ASIC["ASICs<br/>Bitaxe, S19, S21, any firmware<br/>Stratum V1 or SV2 on the LAN"]
        BTC["bitcoind (pruned is fine)<br/>Core IPC / sv2-tp, or Knots<br/>Own templates, own policy"]
        ING["Stratum ingress<br/>port 3333 = federation path, port 3334 = upstream path<br/>Per-worker local difficulty (vardiff)"]
        TB["Template builder<br/>Takes the local template<br/>Adds the federation coinbase"]
        ENG["Hub share engine (NEW CODE)<br/>Local share DB · PPLNS score ledger with exponential decay<br/>Signs a receipt for every accepted share<br/>Publishes the ledger Merkle root and inclusion proofs"]
        PAY["Payout<br/>Coinbase output lands at hub<br/>Direct batched tx (A) or Cashu eHash (B)<br/>Custody ≤ one PPLNS window"]
        FED["Federation node (sidecar)<br/>P2Poolv2 crates + extension<br/>Hub-shares at global target<br/>Ledger root in the coinbase<br/>Found block → submitblock"]
        UI["Miner web UI + hb-miner init<br/>NIP-98 per-npub pages; Grafana for aggregates"]
    end
    subgraph TierB["Tier B — Federation (P2Poolv2 sharechain, up to 1,000 peers)"]
        HB["Hub B (another operator)"]
        HC["Hub C (a mining farm)"]
        HN["Hub N (any self-hosted node)"]
        RULES["Sharechain rules<br/>1 share every 10 s · ≤3 uncles per share<br/>PPLNS window, no operator · share ≥ Bitcoin target = block<br/>every hub validates every other hub's share"]
    end
    ASIC <-->|jobs / shares| ING
    BTC -->|templates| TB
    TB -->|jobs| ING
    ING -->|accepted shares| ENG
    TB -->|job set| ENG
    ENG -->|ledger split| PAY
    ENG -->|hub share + ledger root| FED
    FED -->|coinbase spec| TB
    FED <-->|share blocks| HB
    FED <-->|share blocks| HC
    FED <-->|share blocks| HN
    ENG --> UI
```

*Rendered version: `diagrams/architecture-two-tier.png`*

Miners hash templates from their own bitcoind. The hub records every share at local difficulty, signs a receipt for it, and submits one hub-share to the federation at the global target with its ledger Merkle root committed in the coinbase, so every other hub can check the commitment; a hub-share that also meets Bitcoin’s target is a block, and its coinbase pays every hub in the PPLNS window.

```mermaid
sequenceDiagram
    participant A as ASIC
    participant B as bitcoind
    participant E as Hub engine
    participant S as Sidecar
    participant P as Peers
    B->>E: getblocktemplate (new tip or every 30 s)
    Note over E: freeze snapshot S, compute hub_ledger_root for the coinbase
    E->>S: TemplateUpdate {snapshot_seq, root, donation_bps}
    S->>E: CoinbaseSpec {coinbase, commitment, federation_target}
    E->>A: mining.notify (job J on template T)
    A->>E: mining.submit (nonce, extranonce2, ntime)
    E->>S: HubShareFound (only if share ≥ federation target, sent BEFORE accounting)
    Note over E: sign receipt (every share), credit stored score by w/D
    S->>P: share block (its commitment carries the root of S)
    S->>E: HubShareAck + SnapshotReferenced(S)
    E->>B: submitblock (only if share ≥ Bitcoin target)
    E->>S: BlockSubmitted
    Note over A,P: ... a window block pays hub H, 100 confirmations later ...
    S->>E: WindowPayout {V_s per hub-share, donation_sats, total_sats}
    Note over E: split each V_s by snapshot S, net hub fee and donation
    E->>B: sendrawtransaction (batched miner payouts)
```

*Rendered version: `diagrams/sequence-share-to-payout.png`*

The commitment is fixed before any miner hashes (steps 2–5), the federation is told about a qualifying share before local accounting runs (7 before 8), and payout is computed from the snapshot the paying hub-share committed, not from the ledger as it stands at payout time (15).

## 4. Tier A — Hub node spec

A hub is Hydrapool plus three additions: signed share receipts, a ledger snapshot per job set with its root committed in the coinbase, and a federation sidecar. Standalone it is a solo/PPLNS community pool; with the sidecar it is a federation member. Every hub runs its own validating `bitcoind`: that is what makes it a hub rather than a miner on someone else’s hub. The node may be pruned, and one node serves every hub process an operator runs (hub, sidecar, template provider).

| Service | Implementation | Required config | Notes |
| --- | --- | --- | --- |
| `bitcoind` | Bitcoin Core with IPC + [sv2-tp](https://github.com/vnprc/hashpool), or Bitcoin Knots for template policy knobs | `server=1`, RPC allowed from the Compose network, `zmqpubhashblock` for new-block push, block weight reserved for a coinbase of up to 100 outputs plus the sharechain commitment; pruning is fine (prune to 10 GB or more), since templates, validation and block submission need no historical blocks | Knots is what DATUM recommends for template control; Core is fine if you accept its default policy |
| Stratum V1 ingress | [Hydrapool](https://github.com/256foundation/hydrapool) stratum server (Rust, written from scratch, device-tested against Bitaxe ≥ firmware 2.9.0, Antminer, Whatsminer) | One listener per path: port 3333 serves federation work, port 3334 serves upstream (SV2 JD) work, each with its own job pipeline and coinbase; version-rolling (ASICBoost) on; vardiff targeting one local share per worker every 10–30 s | Never write this yourself |
| Stratum V2 ingress (optional) | SRI `translator_sv2` in front of the V1 port | Noise keypair; same vardiff policy | Gives encrypted ASIC→hub channels for hubs run off-site |
| Template builder | Hydrapool job manager | Pulls GBT/IPC templates; inserts the federation coinbase and the sharechain commitment supplied by the sidecar | Templates are only ever built here |
| Share DB | Hydrapool store, append-only | Key `(job_id, version, ntime, nonce, extranonce2)`; reject duplicates; retain at least two local PPLNS windows | Duplicate rejection is the only anti-double-submit control at this tier |
| Score ledger | P2Poolv2’s score-based PPLNS: `α = exp(−1/N)`, global multiplier `D`, credit `w/D`, rescale when `D < 1e−20` or every \~1e6 shares | `N` = local shares per window; default window = 3× the expected hub-share interval | Published by P2Poolv2 as the Hydrapool accounting method; already in its code |
| Receipt signer | New: schnorr signature with the hub’s Nostr key over `(share_hash, miner_npub, score_after, epoch)` | Receipts served at `GET /receipts/{npub}` and optionally published as Nostr events | Section 6 defines the format |
| Ledger snapshot | New: on every job refresh, freeze the score table, build a Merkle tree over `(npub, payout_script, s`tored\_score) leaves, hand the root to the sidecar before the job is issued | Snapshots kept while a hub-share references them; inclusion proofs served at `GET /proof/{snapshot_seq}/{npub}` | One snapshot per job set; only referenced ones are kept |
| Federation sidecar | P2Poolv2 node with the Section 6 extension | Peers, hub key, payout script, window parameters | Separate process so it can be restarted without dropping miners |
| Mint (optional) | `cdk-mintd` (Cashu Development Kit), Hashpool integration pattern | Only if the hub pays sub-threshold miners in eHash | Section 7 |
| Identity | Miner = Nostr npub as stratum username, or a short alias bound to the npub in the binding event for firmware that caps username length; payout script bound to the npub by a signed Nostr event; hub = its own npub | No accounts, no passwords | Hydrapool already accepts npubs as usernames |
| Onboarding tool | New: hb-miner init CLI (Rust, same workspace); optional web form on the hub for the same steps | Generates a Nostr key, registers an alias, binds the payout script, records the donation choice, publishes the binding event, prints the stratum line | Without it most ASIC owners cannot be paid; Section 8 |
| Miner web UI | New: small web app on the hub API; NIP-98 signed requests for per-npub pages | Worker, earnings, audit and payout panels from Section 8; aggregate panels stay in Grafana | Grafana cannot authenticate with NIP-98, so this is separate |
| Observability | Hydrapool’s Prometheus + Grafana | Add panels: hub-share rate vs expected, snapshot/commitment lag, receipt count vs accepted shares | Receipt count ≠ accepted-share count is the first sign of a bug or a cheat |

**Difficulty policy.** Local difficulty is per worker and only affects local accounting. The hub-share threshold is the federation target from the sidecar; any local share that also clears it is forwarded within one event-loop tick, before local accounting runs. Any share that clears Bitcoin’s target is submitted to `bitcoind` first and to the federation second.

**Sizing.** Hydrapool held more than 2,000 miner connections at about 1% CPU in a 6.5-hour stress test, so the hub itself is light. The node is the main cost and it can be pruned: template construction (`getblocktemplate`), proposal-mode validation of peers’ shares and `submitblock` all work without historical blocks, so `prune=10000` or larger is enough, about 10–20 GB of block storage plus the chainstate. Initial sync is the one-time cost: a full download of the chain (several hundred GB of bandwidth), or hours with assumeutxo on current Core versions while validation finishes in the background. Four cores, 8 GB RAM and a 60 GB or larger SSD cover a hub and its node; a VPS of that size is adequate, which is what makes hosted hubs practical.

**Deployment.** One Compose file with profiles: `hub` (bitcoind, hydrapool, prometheus, grafana), `federation` (adds the sidecar), `sv2` (adds sv2-tp and the translator), `mint` (adds cdk-mintd). Hydrapool already publishes a `docker-compose.yml`, a `config-example.toml`, cosign-signed images at `ghcr.io/256-foundation/hydrapool`, and an installer script; the spec’s Compose file extends that one rather than replacing it.

## 5. Tier B — Federation sharechain spec

Tier B is P2Poolv2’s sharechain, used as designed, with one added header field (the hub ledger root) and one added validation rule. Everything in this section except the two additions is already specified in P2Poolv2’s wiki; the spec adopts those pages by reference rather than restating them.

**Consensus parameters** (proposed; version-gated so they can change without a hard fork of the federation):

| Parameter | Value | Source / rationale |
| --- | --- | --- |
| Share interval | 10 s, difficulty retargeted to hold it | [P2Poolv2 small-miner model](https://github.com/p2poolv2/p2poolv2/wiki/Shares-For-Small-Miners) |
| Uncle slots per share | 3 | P2Poolv2; lets a share found seconds late still count |
| PPLNS window | 25,920 shares (≈ 3 days) | Proposed: long enough to cover the Section 2 block intervals above 1 EH/s; original p2pool used a 3-day window |
| Accounting | Store-all-shares PPLNS, no decay | P2Poolv2 chooses this because one share per 10 s makes storage trivial |
| Direct coinbase outputs per block | ≤ 100, highest-weight hubs first | Hydrapool’s default cap; below it, weight rolls into the next window |
| Peer target | 1,000 peers per node | [P2Poolv2 scale page](https://github.com/p2poolv2/p2poolv2/wiki/Scale-and-P2P-Network-Size) |
| Bandwidth budget | \~32 kbps per node | P2Poolv2 SV2 page |

**Share block contents.** A share block is a weak Bitcoin block plus sharechain metadata. P2Poolv2 commits eight values into the Bitcoin coinbase — previous share hash, uncle hashes, Bitcoin payout address, sharechain miner address, sharechain compact target, miner timestamp, total coinbase value, fee/donation details (used in this spec to carry each hub’s project-donation rate, Section 7) — and makes each share’s coinbase unique by committing the weak block hash into its scriptSig ([Blocks and Commitments](https://github.com/p2poolv2/p2poolv2/wiki/Sharechain-Blocks-and-Commitments)). The share header also carries the Bitcoin header, height, the non-coinbase Merkle root, aux flags, nsecs, witness commitment and extranonce, so peers can rebuild and verify the block from the stratum share alone. This spec adds a ninth committed value: `hub_ledger_root` (Section 6).

**Validation on receipt of a peer’s share** (P2Poolv2 rules plus the addition):

1. Header PoW meets the sharechain target current at the share’s parent.
2. Previous share and every uncle exist, are within the uncle depth, and are not already uncled.
3. Rebuilt coinbase commitment equals the hash in the Bitcoin coinbase.
4. Coinbase outputs equal the PPLNS split the receiver computes for the same window, with the same output cap and roll-over, plus the single project-donation output summed from each hub’s committed rate (Section 7).
5. Coinbase total equals subsidy plus fees of the template as committed.
6. Addition: the committed `hub_ledger_root` is present and well-formed (32 bytes). Its *content* is not validated here; it is validated by that hub’s miners (Section 6).
7. If the header also meets Bitcoin’s target, submit the block to the local `bitcoind` before any further sharechain processing.

**Block found.** The finding hub submits to its own `bitcoind` and announces the share; every other hub also submits it on validation, so propagation does not depend on one node. The coinbase pays hubs in the window directly; each hub then pays its own miners from its output per Section 7.

**What the sidecar does per hub-share** (the only new orchestration):

1. On every job refresh (template update about every 30 s, and on every new Bitcoin block) the share engine freezes a snapshot of its score table, assigns it a monotonic `snapshot_seq`, computes `hub_ledger_root`, and hands root and template to the sidecar.
2. The sidecar builds the share-block coinbase (PPLNS outputs plus the commitment, now including that root), returns coinbase and job to the engine, and the engine issues the job set to miners. The commitment is therefore fixed before any miner hashes it.
3. When a local share on job set *J* clears the federation target, the engine forwards it; the sidecar wraps it into a share block (its commitment already carries the root of snapshot *J*), broadcasts and stores it, and marks snapshot *J* as referenced so it is retained for the window plus audit retention. Unreferenced snapshots are pruned once their jobs are stale.

Network rollout follows P2Poolv2’s own sequence: private signet (Hydrapool and P2Poolv2 already ship this in Docker), then Testnet4 per their published plan, then mainnet.

## 6. Ledger commitment extension

The extension makes a hub’s accounting checkable by its own miners using only public data plus two things the hub must hand over on request: a signed receipt per share and a Merkle proof per epoch. A hub that drops shares, undercounts, or underpays leaves a signed, publishable contradiction. There is no slashing; the consequence is that miners can prove it and leave.

**Snapshot and epoch.** The hub freezes its score table every time it builds a new job set, about every 30 s and on every new Bitcoin block; each snapshot gets a monotonic `snapshot_seq` and its root goes into that job set’s coinbase commitment. A hub-share found on job set *J* commits the snapshot taken when *J* was issued; it cannot commit anything later because the coinbase is fixed before hashing starts. The snapshot a hub-share commits to is called that hub-share’s *epoch*. Receipts carry the `snapshot_seq` current when they were signed, so a miner knows which later snapshot must reflect each share.

**Why stored scores, not real scores.** P2Poolv2’s score-based PPLNS keeps a per-miner `stored_score` that only ever increases (credits of `w/D`) and a global multiplier `D` that only decreases; the real score is `stored_score × D`. Committing `stored_score` makes the audit a monotonicity check: a miner’s committed stored score can never be lower than the highest stored score on any receipt the hub signed before that snapshot. The periodic rescale (`D` reset) is the one event that breaks monotonicity, so it gets a sequence number and a published factor.

**Data structures** (serialisation: little-endian fixed-width integers; hashes are SHA-256 with BIP-340-style tags):

```rust
struct Receipt {            // signed by the hub, one per accepted local share
    hub_npub: [u8; 32],
    miner_npub: [u8; 32],
    share_hash: [u8; 32],   // double-SHA256 of the submitted header; unique per share
    local_target: u32,      // compact target the share met
    snapshot_seq: u32,      // latest snapshot at signing time; the next one must reflect this share
    scale_gen: u16,         // increments on every rescale of D
    stored_score_after: u64,// fixed-point, 1e-9 units
    total_stored_after: u64,
    unix_ms: u64,
    sig: [u8; 64],          // BIP-340 Schnorr over TaggedHash("hubledger/receipt", fields)
}

struct LedgerLeaf {         // one per miner with nonzero score in the snapshot
    miner_npub: [u8; 32],
    payout_script: Vec<u8>, // bound to the npub by a signed Nostr event
    stored_score: u64,
}
// leaf_hash = TaggedHash("hubledger/leaf", leaf); leaves sorted by miner_npub;
// binary Merkle tree, odd node duplicated, as in Bitcoin block Merkle trees

struct SnapshotHeader {
    hub_npub: [u8; 32],
    snapshot_seq: u32,
    scale_gen: u16,
    d_at_snapshot: u64,     // D as fixed-point, for converting stored to real
    total_stored: u64,
    leaf_count: u32,
    tree_root: [u8; 32],
    taken_at_ms: u64,
}
// hub_ledger_root = TaggedHash("hubledger/root", SnapshotHeader)  <- committed in the job set's coinbase
```

**Where it is committed.** P2Poolv2 hashes the share header’s committed values into the Bitcoin coinbase. The extension appends `hub_ledger_root` as the ninth committed value and bumps the share format version. A hub with no downstream miners (a solo node on the federation) commits 32 zero bytes.

**Rescale events.** When the hub rescales `D`, it publishes a signed `Rescale { hub_npub, scale_gen_old, scale_gen_new, factor_fixed_point, at_epoch_seq }`. Auditors multiply pre-rescale receipt scores by the factor before comparing to post-rescale snapshots. P2Poolv2 recommends rescaling about every 1e6 shares or when `D < 1e−20`, so this is rare.

**Audit rules** (run by the miner’s auditor, or by anyone holding the receipts):

1. *Share recorded.* For a hub-share committing snapshot *S*, every receipt with `snapshot_seq < S.snapshot_seq` and the same `scale_gen` must satisfy `leaf.stored_score ≥ receipt.stored_score_after`. Violation = the hub dropped or rewound a credited share. The receipt plus the proof is the evidence.
2. *Share counted correctly.* `stored_score_after − stored_score_before` on consecutive receipts equals `local_target_weight / D` within rounding. Violation = under-crediting.
3. *Snapshot is public.* `TaggedHash("hubledger/root", header)` equals the value committed in the hub-share on the sharechain. The sharechain is public; this needs no cooperation from the hub.
4. *Inclusion.* The Merkle path from the leaf reaches `header.tree_root`.
5. *Paid as committed.* When a block pays hub *H* an amount `V_s` for hub-share *s* (computable by anyone from the sharechain window), the miner’s due is `V_s × leaf.stored_score / header.total_stored` from *s*’s epoch snapshot, less the hub’s published fee and the donation rate in effect for that miner (Section 7). Compare against what arrived (direct output, or eHash redeemed). Violation = underpayment, provable with the proof and the on-chain coinbase.

```mermaid
sequenceDiagram
    participant U as Auditor (miner side)
    participant H as Hub API
    participant C as Sharechain
    participant B as bitcoind
    participant R as Relays
    U->>H: GET /receipts/{npub}?since=last_seen
    H->>U: receipts, hub-signed
    Note over U: verify signatures, rule 2: each credit = w/D
    U->>C: hub H's shares (headers) gives committed roots R_s
    C->>U: R_s and window weights
    U->>H: GET /ledger/{seq}, GET /proof/{seq}/{npub}
    H->>U: SnapshotHeader, leaf, Merkle path
    Note over U: rule 3: hash(header) = R_s, rule 4: path reaches root
    Note over U: rule 1: leaf ≥ every receipt before S with the same scale_gen
    U->>B: paying block's coinbase gives V_s for hub H per hub-share
    B->>U: hub output, payout txids
    Note over U: rule 5: V_s · score / total, net fee + donation, equals what was paid?
    U->>R: evidence event (kind 1381) if a rule fails, receipts + proof, tagged hub H
    Note over R: other auditors subscribe and alert
    U->>R: hub silent? read its snapshot headers (kind 38381) from relays, absence is evidence
```

*Rendered version: `diagrams/sequence-audit.png`*

Only steps 1 and 6 need the hub’s cooperation; everything else is read from the sharechain, the Bitcoin chain or relays. A hub that stops answering is caught by step 15.

**Evidence.** A failed rule 1, 2 or 5 is packaged as a Nostr event tagged with the hub npub, carrying the receipt(s), the snapshot header, the proof and the sharechain reference. Other miners’ auditors subscribe and alert. That is the whole enforcement model and the spec should not pretend otherwise.

**Cost.** One Schnorr signature per accepted local share. At one share per 10 s per worker and 2,000 workers that is \~200 signatures/s, a small fraction of one core with libsecp256k1. Snapshots are one Merkle tree over at most a few thousand leaves per job refresh, about 2,900 a day, of which only those a hub-share references are kept.

**Hub endpoints.** `GET /ledger/{snapshot_seq}` (SnapshotHeader), `GET /proof/{snapshot_seq}/{npub}` (leaf + path), `GET /receipts/{npub}?since=` (receipts), `GET /rescales`. Optionally the same objects as addressable Nostr events (kind in the 30000–39999 range, `d` = snapshot\_seq) so a hub going offline does not take its proofs with it.

**The auditor** is the second piece of new code: a small CLI/daemon a miner runs anywhere. It follows the sharechain for its hub’s shares only (headers, not full blocks), pulls receipts and proofs, applies the five rules, and raises a local alert or publishes evidence. It should also ship as a panel in the hub’s own Grafana so honest operators see what their miners see.

## 7. Payout layer

The federation pays hubs trustlessly through the coinbase; how a hub pays its miners is the hub’s choice among three modes, each with a different custody boundary that the hub must publish. Miners pick hubs by that boundary as much as by fee.

**Federation → hub (trustless).** Each block’s coinbase pays the hubs in the PPLNS window in proportion to their share weight, highest-weight first, up to 100 outputs; weight below the cut rolls into the next window. A hub’s payout script is the one committed in its shares, so no operator can redirect it. Coinbase outputs mature after 100 blocks.

**Hub → miner, three modes:**

| Mode | Mechanism | Who holds funds, how long | Bound | Fits |
| --- | --- | --- | --- | --- |
| A — Direct | After maturity the hub builds one batched transaction paying each miner `V_e × stored_score / total_stored` per paid epoch, summed across epochs; dust below a published threshold carries forward | Hub, from block + 100 confirmations until the batch is sent (policy: within 7 days or when a miner’s balance exceeds a published minimum) | Only epochs paid by that block; provable under audit rule 5 | Community hubs with a known operator; farms |
| B — eHash (Cashu) | Hub runs `cdk-mintd`. Each accepted local share earns a blind-signed eHash token in a per-epoch keyset, following [Hashpool](https://blog.cashu.space/what-is-hashpool/) (eHash rather than sat-backed ecash because the share’s value is unknown at mint time). When the epoch is paid, tokens of that keyset swap for sats at `V_e / total_stored` via the mint, to LN or to sat-ecash | The mint (the hub), until redeemed; unredeemed tokens are a liability the hub publishes per keyset | Accountless, no minimum payout, tokens are transferable; still a custodial mint | Bitaxe-scale miners; privacy-preferring miners |
| C — Share sale | The hub (or a large miner) sells the future payout of specific sharechain shares for sats now via P2Poolv2’s LN atomic swap; the buyer’s payout script replaces the seller’s for those shares | Nobody beyond the swap’s HTLC timeouts | Trustless; depends on a counterparty market existing | Hubs that want to sell variance; Phase 4 |

**Why not per-miner coinbase outputs.** Hydrapool pays up to 100 users directly from the coinbase when it runs alone. In the federation those 100 slots are hubs, so per-miner outputs do not fit; a hub with a handful of large miners can instead register each as its own federation identity, at which point it is not a hub but a relay.

**Payout-script binding.** A miner binds a payout script to its npub by publishing a signed Nostr event; the hub caches the latest and uses it in the next snapshot’s leaf. Because the script is in the committed leaf, a hub substituting an address is caught by audit rule 5 with the miner’s own signed binding as evidence.

**Fees and the project donation.** The federation itself charges nothing. Two optional line items sit between a block and a miner, both published in `GET /hub` and both netted by audit rule 5:

| Line item | Set by | Default | Applied where | Verified how |
| --- | --- | --- | --- | --- |
| Hub fee | Hub operator | 0–2% suggested | At distribution, modes A and B | Published rate; audit rule 5 |
| Project donation | Hub operator sets the hub rate; a miner may override it in its binding event | 1% (100 bps), opt-out, settable to 0 | Federation path: one coinbase output to the project address, summed from every hub’s rate committed in its shares. Upstream path: deducted at distribution | Rate on the sharechain, output on-chain; audit rule 5 |

**How the donation is computed.** Each hub commits, in the fees/donation field of every share (Section 5), the score-weighted average of its miners’ rates for that snapshot, using the hub default for miners without an override. The payout rule sums `hub_weight × hub_rate` across the window into a single output to the project address, computed before the hub split and subject to the same dust floor, so every node derives the same coinbase. At distribution each miner is charged its own rate. The project address is a federation consensus parameter in `params.toml`; the rate is per hub and can change per job set without a restart.

**Why opt-out.** Opt-in donation prompts convert in the low single digits; defaults are mostly left alone. The original p2pool shipped `--give-author` at a 0.5% default and XMRig ships a 1% default, both zeroable with one flag, and both funded their developers. At a 1% default with about 70% of hashrate keeping it, the expected yield is \~0.13 BTC/year at 100 PH/s, \~1.3 BTC/year at 1 EH/s and \~12 BTC/year at 9 EH/s (Section 2 assumptions), so the donation funds maintenance only once the federation reaches Stage 2; grants fund Phases 0–3.

**Receiving entity and transparency.** A maintainer 2-of-3 multisig at launch, moving to a non-profit or fiscal sponsor when one exists (Phase plan 2.5 and 3.8). Income is visible on-chain; spending is published in the monthly transparency report (Phase plan 4.4). Anyone can set the rate to zero in config, and anyone can fork the code to remove it; that is the check on it.

**Variance presentation.** Mode A pays only when a block is found, so a hub dashboard must show expected time to next payout from Section 2’s formula using the live federation hashrate, not a smoothed daily figure that implies FPPS.

## 8. Miner experience

A miner either runs its own hub or points its ASICs at someone else’s and runs only the auditor; the share-rate table in Section 2 decides which. Either way the miner needs three things: a stratum URL, a username, and a signed Nostr event binding a payout script to its npub. Most ASIC owners have no Nostr key, so the project ships an onboarding tool, `hb-miner init`, that generates the key, registers a short alias, binds the payout address, records the donation choice, publishes the binding event and prints the stratum line (`npub.worker` or `alias.worker`, the alias for firmware that caps username length).

**Two deployment shapes.**

| Shape | Who runs node and hub | Whose templates | Custody | Fits |
| --- | --- | --- | --- | --- |
| Self-hosted hub | The miner. The hub is a P2Poolv2 node plus Hydrapool and the additions; one Compose file, one node (pruned is fine) | The miner’s own | None: the hub pays itself; receipts and snapshots still run but audit is trivially satisfied | Anyone at or above \~100 TH/s; any size while the federation is small; farms |
| Community hub | An operator. Miners run no node, only the auditor (optional but recommended) | The hub’s node, under the operator’s template policy, published in `GET /hub` | One PPLNS window at the hub, audited | Bitaxe-class miners; anyone who does not want to run a node |

The decision rule is the wait for a federation share: `t = 10 s × H_fed / m`. A self-hosted 1.2 TH/s hub waits about 10 days for a share at a 100 PH/s federation and over two years at 9 EH/s, so a Bitaxe self-hosts only while the federation is small; a 100 TH/s miner can self-host at any federation size this plan reaches. Running a hub costs one validating node, which may be pruned (about 4 cores, 8 GB RAM and a 60 GB SSD) and nothing else; a community hub adds its operator’s template policy and its fee, both published.

**Dashboard.** Every hub serves one, built on the Prometheus and Grafana stack Hydrapool already ships, for the aggregate panels, plus a small web app on the hub API for the per-npub pages, authenticated with a NIP-98 signed request (Grafana cannot do that). Aggregate pool stats are public; per-miner pages are not, unless the miner opts in.

| Panel | Shows | Source |
| --- | --- | --- |
| Workers | Per `npub.worker`: online or offline, last share time, hashrate over 5 m / 1 h / 24 h, accepted, stale and rejected shares, best share, which path it is on (federation or upstream) | Hub share DB |
| Earnings | Stored and real score, estimated slice of the next hub-share (`score / total`), pending balance per paid epoch, payout history with txids, upstream-path balance | Ledger, wallet |
| Audit | Rules 1–5 status over the last N snapshots, receipt parity (receipts issued vs shares accepted), the last evidence event if any | Hub-side auditor run, and the miner’s own if reported |
| Federation | Federation hashrate, the hub’s window weight, blocks found, expected time to next block from the Section 2 formula at live hashrate, last block’s payout | Sidecar, sharechain |
| Hub | Fee, payout mode, distribution policy, template policy, software version, `params.toml` hash, relays and seeds | `GET /hub` |

A worker is *online* when its stratum session is open and it has submitted a share within twice its expected share interval, capped at ten minutes. Hashrate is estimated from accepted share difficulty over the window, the standard pool method; the dashboard labels it as an estimate. Everything on the dashboard is also available from `GET /miner/{npub}` and the auditor CLI, so a miner can drive their own tooling or a phone widget from it.

**Upstream-path earnings (Stage 0).** Workers routed upstream over SV2 Job Declaration earn from the upstream pool, which pays the hub’s upstream account, not each miner. The hub therefore keeps a second score ledger for the upstream path, issues the same receipts, publishes its snapshot headers as hub-signed Nostr events (there is no sharechain coinbase to commit them to, so audit rule 3 is hub-signed rather than proof-of-work anchored), records each upstream payment as a payout against those snapshots, and distributes it under the same mode A policy and custody boundary as federation income. Whether an upstream pool can pay per-channel identities directly, which would remove the hub from that path, is an open question to settle with each upstream in Phase 4.

**Privacy.** The hub logs npubs and IPs; the privacy notice in Phase 3 states retention. Nothing per-miner is published to Nostr except what the miner publishes (the binding event, and evidence if they choose).

## 9. Protocol and message definitions

Five interfaces, three of which already exist unchanged. The new wire surface is one local IPC channel, one HTTP/Nostr API, and a one-field bump to P2Poolv2’s share format.

| Interface | Transport | Owner | Status |
| --- | --- | --- | --- |
| ASIC ↔ stratum ingress | Stratum V1 JSON-RPC over TCP; SV2 Noise/binary via the SRI translator | Stratum spec / SRI | Unchanged; username = `npub` or `npub.worker` |
| Share engine ↔ sidecar | Unix socket, length-prefixed CBOR, following P2Poolv2’s stratum↔controller IPC | This spec | New messages below |
| Sidecar ↔ federation peers | P2Poolv2 P2P wire protocol | P2Poolv2 | Share format version bump adds `hub_ledger_root` |
| Hub ↔ miner auditor | HTTPS JSON; the same objects as Nostr events | This spec | New (Section 6 endpoints plus the two below) |
| Hub ↔ mint | `cdk-mintd` local API | CDK / Hashpool pattern | Mode B only |

**Share engine ↔ sidecar IPC.** All messages carry `{ v: 1, id: u64 }` and are acknowledged; the sidecar is the source of truth for federation parameters, the engine for miner-facing state.

```rust
// engine -> sidecar
TemplateUpdate   { template_id, height, prev_hash, coinbase_value, mintime, snapshot_seq, hub_ledger_root, donation_bps }
HubShareFound    { template_id, job_id, header: [u8; 80], coinbase_tx, merkle_branch, extranonce1, extranonce2, miner_npub }
BlockSubmitted   { block_hash, template_id, bitcoind_result }      // engine submits to bitcoind first, then tells the sidecar

// sidecar -> engine
FederationParams { share_version, federation_target: u32, window_shares, uncle_depth, fee_policy, project_address }
CoinbaseSpec     { template_id, coinbase_tx_bytes, commitment: [u8; 32], federation_target }   // reply to TemplateUpdate
HubShareAck      { share_hash, accepted: bool, reason: Option<String>, snapshot_seq }
SnapshotReferenced { snapshot_seq }                                   // pin this snapshot for retention
WindowPayout     { block_hash, paid: Vec<(share_hash, snapshot_seq, sats)>, donation_sats, total_sats }   // drives distribution in modes A and B
PeerBlockFound   { block_hash, header }                               // a peer found a block; engine refreshes jobs
```

**Rules on the IPC.** `CoinbaseSpec` must arrive before the engine issues any job for `template_id`; if the sidecar is down the engine keeps serving the last `CoinbaseSpec` for at most one template refresh, then falls back to solo/standalone coinbase and raises an alert, because serving stale federation outputs would produce shares the federation rejects. A `HubShareFound` is sent before local accounting runs on that share, so the federation never waits on the local DB.

**Hub HTTP API** (JSON; all responses carry `hub_npub` and a signature over the body):

| Endpoint | Returns |
| --- | --- |
| `GET /hub` | npub, fee, donation rate, project address, payout mode, federation id, share\_version, software version, payout policy (batch interval, dust threshold), mint URL if mode B |
| `GET /miner/{npub}` | stored score, real score, snapshot\_seq, pending balance per paid epoch, last 100 receipts |
| `GET /ledger/{snapshot_seq}` | SnapshotHeader |
| `GET /proof/{snapshot_seq}/{npub}` | LedgerLeaf + Merkle path |
| `GET /receipts/{npub}?since=` | Receipts, paged |
| `GET /rescales` | Rescale events |
| `POST /ehash/blind` | Mode B: miner registers a batch of blinded outputs the hub will sign one per accepted share |
| `GET /ehash/{npub}` | Mode B: blinded signatures ready to unblind |

**Nostr events.** Four kinds, allocated inside NIP-01’s ranges and documented as a NIP draft in the repo: payout-script binding with an optional donation override (replaceable, signed by the miner), snapshot header (addressable, `d` = `snapshot_seq`, signed by the hub), rescale (regular, hub), evidence (regular, miner, tagged with the hub npub). Hubs publish to at least two relays of their choosing and list them in `GET /hub`.

**Versioning.** `share_version` gates the sharechain format and is negotiated on the P2P handshake as P2Poolv2 does; IPC and HTTP carry a major version and refuse mismatches rather than guessing.

Key-level definitions of the configuration files, database tables, Nostr events and API responses are in Reference schemas.

## 10. Threat model and failure modes

The design converts every hub-side cheat into a signed, publishable contradiction and bounds the money at risk to one PPLNS window; it does not and cannot remove the hub as a trusted party for that window. Federation-level threats are the same as P2Poolv2’s and are listed where this spec adds nothing.

| Threat | Actor | Effect if unmitigated | Mitigation in this spec | Residual |
| --- | --- | --- | --- | --- |
| Hub drops or undercounts shares (P2Poolv2’s “remote node” problem) | Hub | Miner works for nothing | Receipts + audit rules 1–2; receipt count vs accepted count on the miner’s side | Hub can withhold receipts; the auditor flags the gap and the miner leaves, nothing more |
| Hub underpays or substitutes a payout script | Hub | Miner paid less than due | Committed leaf carries the script; audit rule 5 with the miner’s signed binding | Reputational only; one window of funds is exposed in mode A |
| Hub absconds with matured coinbase (mode A) | Hub | Loses up to one window of miner rewards | Window and batch interval are short and published; mode B liabilities are published per keyset; mode C removes custody | Trust bounded, not removed. The spec says this in Section 7 |
| Hub stalls snapshots or serves no proofs | Hub | Audit impossible | Snapshot headers are on the sharechain regardless; proofs optionally on Nostr relays the hub does not control | A hub can still refuse proofs; absence is itself evidence |
| Block withholding by a hub | Hub | Federation loses a block | None technical; the withholding hub forfeits its own window share of that block, as in any PPLNS pool | Same as every pool |
| Invalid Bitcoin block behind a valid-PoW share | Hub (bug or malice) | A “found” block is rejected by the network | Peers reconstruct the block from the share (P2Poolv2 compact blocks) and run `getblocktemplate` proposal-mode validation on every hub-share from a hub with fewer than *k* accepted blocks, and on a sample thereafter | Validation cost scales with share rate; the sampling rate is a tunable |
| Eclipse of a hub’s sidecar | Network attacker | Hub mines on a fake sharechain, its shares rejected | Seed peers plus operator-pinned peers; sidecar compares its tip against tips other hubs publish to Nostr and alerts on divergence | An attacker controlling both the P2P view and the relays wins; keep at least one out-of-band peer |
| Sybil peers / P2P DoS | Anyone | Sidecar starved of real peers | P2Poolv2 peer management and ban scores; shares cost real PoW so sharechain spam is bounded | Inherited from P2Poolv2 |
| Same work claimed twice | Miner or hub | Double payment | Within a hub: dedupe key on `(job, version, ntime, nonce, extranonce2)`; across hubs: each share’s coinbase commits the hub’s payout address and weak-block hash, so the same PoW cannot satisfy two hubs’ jobs | None beyond P2Poolv2’s own uniqueness rules |
| Hub key compromise | Attacker | Forged receipts and snapshots; redirected payouts | Separate hot key (receipts, snapshots, API) from the payout script; key rotation by signed Nostr event; payout script changes take effect only after a published delay | A stolen hot key can lie about the past until rotation |
| One hub dominates the federation | Large hub | Can orphan other hubs’ shares | Transparency only: federation dashboard shows hub weight shares | Same centralisation pressure as any pool; the design lowers the cost of starting a competing hub |
| Operator coerced (the reason the project exists) | State or counterparty | One hub censors or shuts down | Miners re-point in minutes; other hubs unaffected; templates were never the hub’s to control | A miner pointed at exactly one hub has one hub’s worth of exposure |
| Supply chain | Upstream or attacker | Malicious binary on every hub | Pin upstream crate versions; cosign-verified images (Hydrapool already signs); reproducible builds as a Phase 3 goal | Standard |

**Failure modes that are not attacks.** Sidecar down: engine serves the last `CoinbaseSpec` for one refresh, then drops to standalone and alerts (Section 9). `bitcoind` down: hub serves nothing; ASICs fail over to their secondary pool. Hub down: miners fail over; the hub’s unpaid balances persist in its DB and are paid on return; receipts already issued remain valid evidence. Federation partition: two chains until healed; shares on the losing side become uncles or orphans within the uncle depth, as in P2Poolv2.

## 11. Bootstrapping and variance plan

Until the federation holds about 1 EH/s, miners cannot live on its payouts, so hubs route most hashrate upstream over Stratum V2 Job Declaration and point a configurable slice at the federation; the slice grows with federation hashrate. Templates stay local in both paths, so nothing about censorship resistance is given up while waiting.

**Why SV2 JD is the fallback.** A hub’s SRI Job Declarator Client declares the hub’s own template to an upstream pool’s Job Declarator Server and gets smoothed pool payouts for it. As of June 2026 only Braiins Pool and DEMAND run SV2 with Job Declaration in production; seven large pools joined the SV2 Working Group in May 2026, so the list should lengthen. The hub cannot send the same work to both the federation and upstream (the coinbase differs), so the hub runs two stratum listeners, a federation port and an upstream port, each with its own job pipeline and coinbase; the operator points each miner at one, and the dashboard merges both. Reassigning workers dynamically inside one pipeline is deliberately out of scope.

| Stage | Federation hashrate | Mean time between federation blocks | Hub policy | Variance tool |
| --- | --- | --- | --- | --- |
| 0 — Proof | < 100 PH/s | > 2 months | 5–10% of workers on the federation, rest upstream via JD | Upstream pool |
| 1 — Early | 100 PH/s – 1 EH/s | 2 months → 6 days | 25–50% on the federation | Upstream pool; first share sales (mode C) to willing buyers |
| 2 — Viable | 1 – 9 EH/s | 6 days → 17 hours | Federation primary, upstream optional | Share market if one has formed; otherwise a 3-day window smooths most of it |
| 3 — Target | ≥ 9 EH/s (≈ 1% of network) | < 1 day | Federation only | Window alone; P2Poolv2’s design point |

**The share market is not a dependency.** P2Poolv2 specifies LN atomic swaps so a share can be sold for sats before the block, and Braidpool’s whole design assumes market makers absorb miner variance. Neither market exists today. The plan works without one; a market shortens Stage 1 if it appears, and the hub exposes its paid-epoch proofs so a buyer can price a hub’s shares with the same data its miners audit.

**Who the first hubs are.** Existing self-hosted pools are already running Hydrapool (the 256 Foundation’s own instance at `pool.256foundation.org`), so Stage 0 recruitment is a configuration change for them, not a migration. Each new hub adds its miners’ hashrate to every other hub’s block odds, which is the pitch.

**What a miner sees at Stage 0.** Expected payout per day from the upstream path, the federation slice’s expected time to next block from Section 2’s formula at live federation hashrate, and the audit status of both. The dashboard must never present the federation slice as a daily income figure.

## 12. Build plan

```mermaid
flowchart LR
    P0["Phase 0 · Stand up (~3 weeks)<br/>Signet Hydrapool + P2Poolv2 nodes<br/>TDR code reading · RFC to upstream"]
    G1{"Gate 1<br/>Upstream RFC acked, or fork decided"}
    P1["Phase 1 · Hub additions (~13 weeks)<br/>Receipts · snapshot + proofs<br/>HTTP API · auditor · wallet · onboarding CLI · web UI"]
    G2{"Gate 2<br/>Auditor catches every cheat of the test hub"}
    P2["Phase 2 · Federation (~11 weeks)<br/>Share format v+1 · payout rule (ADR-003)<br/>Sidecar IPC · 3-hub signet soak"]
    G3{"Gate 3<br/>3 hubs, 72 h, no valid share lost, identical coinbases"}
    P3["Phase 3 · Testnet4 (~8 weeks)<br/>Public federation · SV2 JD upstream port<br/>Cashu mint (B) · security review · legal"]
    G4{"Gate 4<br/>≥5 external hubs, 1 block paid end-to-end"}
    P4["Phase 4 · Mainnet Stage 0 (ongoing)<br/>Upstream ratio · external hubs<br/>Mode C deferred until 100 PH/s"]
    P0 --> G1 --> P1 --> G2 --> P2 --> G3 --> P3 --> G4 --> P4
```

*Rendered version: `diagrams/build-roadmap.png`*

Each phase ends at a gate with a pass/fail test; no phase starts on a federation that has not passed the previous gate. Durations are estimates for one experienced Rust developer with Bitcoin experience, with slack; two developers roughly halve the calendar time.

**Work items.** Everything marked *integrate* is configuration and glue around an upstream project; everything marked *write* is new code owned by this spec.

| Item | Write or integrate | Estimate | Phase |
| --- | --- | --- | --- |
| Signet stack: Hydrapool + multi-node P2Poolv2 + Compose profiles | Integrate | 1–2 weeks | 0 |
| Upstream RFC: `hub_ledger_root` field + validation rule | Write (document) | 1 week | 0 |
| Receipt signer and storage | Write | 1–2 weeks | 1 |
| Snapshot, Merkle tree, proof endpoints | Write | 2 weeks | 1 |
| Hub HTTP API + Nostr publication | Write | 1–2 weeks | 1 |
| Auditor CLI/daemon (five rules, evidence packaging) | Write | 2 weeks | 1 |
| Cheating-hub test harness (drops, undercounts, underpays, substitutes script) | Write | 1 week | 1 |
| Share format v+1 and validation rule in P2Poolv2 | Write, upstream PR | 2–3 weeks | 2 |
| Engine ↔ sidecar IPC and fallback behaviour | Write | 2–3 weeks | 2 |
| Chaos tests and 3-hub signet soak | Integrate + write | 2 weeks | 2 |
| SV2 JD upstream routing with per-worker ratio (SRI JDC) | Integrate | 2 weeks | 3 |
| Mode B: `cdk-mintd` + blind-batch endpoints + redemption | Integrate + write | 3 weeks | 3 |
| Grafana panels (hub-share rate, commitment lag, receipt parity, federation weights) | Write | 1 week | 1–3 |
| Reproducible builds, signed images | Integrate | 1 week | 3 |

Total: about 45 developer-weeks once the review items (serialization and vectors, deterministic scoring, payout algorithm, wallet, storage, bootstrap) are counted, which the detailed phase plan does; the table above holds the original items only. That is roughly six months to the end of Phase 3 with two developers running Phases 1 and 2 in parallel, or ten to eleven months with one.

**Gate tests, measurable.** Gate 2: the harness hub commits each of the four cheats and the auditor flags each within one snapshot. Gate 3: three hubs on private signet for 72 hours, zero valid shares rejected, uncle rate under 10%, sidecar restarts with no job gap longer than one template refresh. Gate 4: at least five hubs run by people outside the project, one Testnet4 block found and paid through coinbase → hub → miners with all five audit rules passing for every miner on the finding hub.

**Skills needed.** Rust with `rust-bitcoin` and `secp256k1` (BIP-340), Stratum V1 internals, Bitcoin Core RPC and IPC, Docker Compose, Nostr; Cashu/CDK only from Phase 3.

**Test networks.** Private signet for Phases 0–2 (both upstream projects ship Docker signets), Testnet4 for Phase 3 following P2Poolv2’s published plan, mainnet at Stage 0 of Section 10 for Phase 4.

Each phase is written out in full — workstreams, deliverables, exit tests, risks — in Phase plan.

## 13. Open questions and upstream dependencies

These need an answer before Phase 1 code is written; each is a half-day of reading upstream code or one message to the maintainers.

- [ ] Does P2Poolv2’s share header have a free extension slot, or does adding `hub_ledger_root` require a new share version? (Their [commitments page](https://github.com/p2poolv2/p2poolv2/wiki/Sharechain-Blocks-and-Commitments) lists eight committed values with no extension field.)
- [ ] Which P2Poolv2 crates does Hydrapool v2.1.5 actually consume (`p2poolv2 libs v0.4.5`), and is the stratum→controller IPC published as a crate or internal?
- [ ] P2Poolv2’s current window size and uncle depth constants; the 25,920-share window and depth-3 uncles here are proposals.
- [ ] Is P2Poolv2’s P2P layer on mainnet-ready transport yet, or still signet/Testnet4 only? The wiki shows a Testnet4 plan and no mainnet deployment.
- [ ] SRI crate versions and licence: confirm MIT/Apache-2.0 dual licensing of the `pool_sv2`, `translator_sv2`, `jd_client` roles and whether the Hashpool fork’s vendored changes are needed for anything here.
- [ ] Cashu Development Kit: confirm `cdk-mintd` supports a custom unit (eHash) and per-epoch keysets, or whether Hashpool carries patches for that.
- [ ] Which SV2 JD upstreams accept hub-built templates today, and on which networks (Braiins and DMND on mainnet as of June 2026; Testnet4 unknown).
- [ ] Bitcoin Core IPC template provider status in the current Core release, and `sv2-tp` compatibility; otherwise GBT on Knots.
- [ ] Does Hydrapool’s stratum server expose a hook before local accounting so `HubShareFound` can be sent first, or does that need a patch?
- [ ] Nostr event kinds: reserve numbers in the NIP-01 ranges and check nothing conflicts with existing mining-related NIP drafts.
- [ ] Legal: whether operating a hub that holds matured coinbase for miners (mode A) is money transmission in the operator’s jurisdiction; mode B’s mint has the same question. Not a code question, but it decides which mode a community hub ships with by default.
- [ ] Receiving entity for the project donation: maintainer multisig at launch versus a non-profit or fiscal sponsor, and the entity and tax treatment of that income in the project’s jurisdiction. Decide before mainnet, since the address is a consensus parameter.

## 14. Glossary

Terms as this spec uses them; where P2Poolv2 or Hydrapool use a different word, it is noted.

| Term | Meaning |
| --- | --- |
| Share (local share) | A block header submitted by a worker that meets the hub’s *local target* for that worker. Recorded, receipted and scored by the hub; never leaves it. |
| Hub-share | A local share that also meets the *federation target*. Wrapped by the sidecar into a share block and broadcast. P2Poolv2 calls this a share. |
| Share block | P2Poolv2’s unit on the sharechain: a weak Bitcoin block (header, coinbase, metadata) plus the sharechain header. |
| Block | A hub-share that also meets Bitcoin’s target. Its coinbase is the federation payout for the window. |
| Local target / federation target / Bitcoin target | Three difficulty thresholds in increasing order: per-worker vardiff; the sharechain’s target (one hub-share every 10 s federation-wide); the network’s. |
| Sharechain | The P2Poolv2 chain of share blocks that the federation uses for accounting. Every hub’s sidecar holds a copy. |
| Window | The last N share blocks (proposed 25,920, about three days) whose weights decide the next block’s coinbase split among hubs. |
| Uncle | A share block found late and referenced by a later one; still counts toward the window, up to three per share. Orphan: a share referenced by nothing, which does not count. |
| Job set | The jobs a hub issues to its workers for one template and one snapshot. Changes on every template refresh. |
| Snapshot | The hub’s score table frozen at a job refresh; identified by `snapshot_seq`; its root is committed in that job set’s coinbase. |
| Epoch | The snapshot a given hub-share commits to. “Epoch snapshot” and “the snapshot hub-share *s* references” are the same thing. |
| Stored score / real score / D | P2Poolv2’s score-based PPLNS: `stored_score` only grows, the global multiplier `D` only shrinks, real score = stored × D. Committed and receipted values are stored scores. |
| Scale generation (`scale_gen`) | Counter bumped on every rescale of `D`; receipts and snapshots carry it so an auditor compares like with like. |
| Receipt | A hub-signed statement that one share was accepted and what the miner’s stored score was after it. One per share. |
| Hub ledger root (`hub_ledger_root`) | Tagged hash of a SnapshotHeader; the ninth value committed in the share block’s coinbase commitment. |
| Leaf / proof | One miner’s `(npub, payout_script, stored_score)` in a snapshot, and the Merkle path from it to the snapshot’s tree root. |
| Binding | A miner-signed Nostr event tying a payout script, an optional alias and an optional donation rate to the miner’s npub. |
| npub / alias | The miner’s identity (Nostr public key) and an optional short name registered to it for firmware that caps username length. |
| Hub | A validating `bitcoind` plus Hydrapool plus the additions; the only kind of federation member. A hub with no downstream miners is a self-hosted miner. |
| Engine / sidecar / auditor | The hub’s share engine (stratum, DB, ledger, wallet); the P2Poolv2 node with the extension; the miner-side verifier of the five rules. |
| Path | Which of the hub’s two stratum listeners a worker is on: federation or upstream (SV2 Job Declaration to a pool). Each path has its own ledger. |
| Mode A / B / C | Hub-to-miner payout: direct batched transactions; eHash tokens from a Cashu mint; shares sold forward for sats. |
| eHash | Hashpool’s Cashu unit: one token per accepted share, redeemable for sats once its epoch is paid. |
| Hub fee / project donation | The two line items between block and miner: the operator’s fee (0–2%) and the opt-out 1% to the project address. |
| `params.toml` / federation id | The federation’s consensus parameters and the hash that identifies them; every hub on a federation runs the same one. |
| Dust floor / max outputs / unpaid weight | Payout-rule terms: minimum output, the cap on coinbase outputs, and the weight a hub carries forward when it was not paid in a block. |
| Stage 0–3 | The federation’s hashrate stages in Section 11, which set how much of a hub’s work goes upstream. |
| JD / JDC / JDS / TP | Stratum V2 Job Declaration; its client (hub side) and server (pool side); the Template Provider that feeds templates from a node. |
| Vardiff | Per-worker adjustment of the local target so each worker submits about one share every 10–30 s. |

## 15. References

- [P2Poolv2 wiki](https://github.com/p2poolv2/p2poolv2/wiki) — System Design, [Sharechain Blocks and Commitments](https://github.com/p2poolv2/p2poolv2/wiki/Sharechain-Blocks-and-Commitments), [Shares For Small Miners](https://github.com/p2poolv2/p2poolv2/wiki/Shares-For-Small-Miners), [Payouts PPLNS With Decay](https://github.com/p2poolv2/p2poolv2/wiki/Payouts-PPLNS-With-Decay), [Using Stratum v2](https://github.com/p2poolv2/p2poolv2/wiki/Using-Stratum-v2), [Scale and P2P Network Size](https://github.com/p2poolv2/p2poolv2/wiki/Scale-and-P2P-Network-Size), [Comparison with DATUM and SV2](https://github.com/p2poolv2/p2poolv2/wiki/Comparison-with-DATUM-and-SV2)
- [P2Poolv2 repository](https://github.com/p2poolv2/p2poolv2) (Rust, AGPL-3.0)
- [Hydrapool repository and releases](https://github.com/256foundation/hydrapool/releases/tag/v2.1.5) — v2.1.5 bumps P2Poolv2 libs to v0.4.5; [v1.1.13](https://github.com/256foundation/hydrapool/releases/tag/v1.1.13) added Docker Compose
- [Hydrapool project page, 256 Foundation](https://website-256-f.vercel.app/projects/hydrapool) — payout modes, 100-user coinbase, SV2 planned
- [Hydra Pool website source](https://gh.r-mj.com/256foundation/Hydra-Pool-website) — live instance and motivation
- [256 Foundation stress-test write-up](https://256foundation.substack.com/p/assembling-freedom-27)
- [Hashpool repository](https://github.com/vnprc/hashpool) — SRI fork with a Cashu mint; component list incl. `sv2-tp` and Bitcoin Core IPC
- [What is Hashpool? (Cashu blog)](https://blog.cashu.space/what-is-hashpool/) — eHash rationale
- [Braidpool spec](https://github.com/braidpool/braidpool/blob/cd5c7d4b610c3894794766d83ee1991cf2a753b4/docs/braidpool_spec.md) — beads, hashrate futures
- [D-Central Stratum V1/V2 support matrix](https://d-central.tech/stratum-protocol-matrix/) — JD-capable pools as of June 2026, SV2 Working Group expansion
- [DATUM Gateway v0.4.0beta](https://github.com/OCEAN-xyz/datum_gateway/releases/tag/v0.4.0beta) — client-side template construction, Knots recommendation
- [CoinWarz network hashrate](https://www.coinwarz.com/network-hashrate-charts/bitcoin-network-hashrate-chart) — the \~900 EH/s working figure
- [Bitcoin Wiki: P2Pool](https://en.bitcoin.it/wiki/P2Pool) — the original design and its Python 2 dependency
- [`pool_sv2` on docs.rs](https://docs.rs/crate/pool_sv2/0.5.0) — SRI pool role as a published crate
