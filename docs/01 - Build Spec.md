# Federated Self-Hosted Bitcoin Mining Pool — Build Spec

Consolidated normative specification (originally drafted Oct 28, 2026 by the HashBridge contributors; updated to fold in Phase 0 code-reading findings, ADRs 0001–0010, TDRs 00–06b, and Implementation Amendments 1–63).

## 1. Decision: integrate and extend, don't build from scratch

HashBridge Pool is built across **two repositories with a strict license boundary** (ADR-006):

1. **The Hub — `hashbridge-pool` (`AGPL-3.0-only`, Rust edition 2021 / MSRV 1.88):** Owns the hub daemon (`hb-hub` / `hub-api`), zero-I/O cryptographic ledger core (`hubledger`), Stratum V2 Job Declaration client (`sv2-link`), federation IPC & payout codec (`fed-sidecar`), miner-side verifier (`auditor`), onboarding/CPU miner CLI (`hb-miner`), integration/cheat test harness (`harness`), and embedded miner web UI (`web/`).
2. **The Sharechain Node — `hashbridge-node` (`MIT OR Apache-2.0`, fork of P2Poolv2 v0.16.2 `de1c1c73`, Rust edition 2024 / 1.99.0):** Owns libp2p sharechain P2P, headers-first sync, RocksDB share & payee-list storage (`PayeeLists` CF), ASERT retargeting, PPLNS coinbase builder (`shares/payee.rs`), Hub IPC v3 server, and read-only REST API (`:46884`).

**License firewall:** P2Poolv2 re-licensed to `MIT OR Apache-2.0` at v0.15.3 (Phase 0 finding). `hashbridge-node` stays `MIT OR Apache-2.0` so fixes can flow both ways with upstream P2Poolv2. **Never copy AGPL code from `hashbridge-pool` into `hashbridge-node`.** Shared wire and consensus rules cross the repository boundary only via clean-room specifications and deterministic test vectors (`fixtures/node-ipc-v3.txt`, `fixtures/v1/payout-lists.json`).

**Hydrapool dropped (ADR-006):** The original draft proposed extending Hydrapool for Stratum ingress and local PPLNS. Phase 0 code reading (TDR 02) found that neither Hydrapool v2.6.0 nor P2Poolv2 implements score-with-decay PPLNS and that Hydrapool's PPLNS mode is inactive, while ADR-006 moved federation accounting onto per-share payee lists and unified Stratum routing across federation and upstream paths on a single port. HashBridge therefore owns its Stratum V1 server (`hub_api::stratum`) and deterministic integer ledger (`hubledger`) directly, and cuts Hydrapool accounting, the Stratum server, the sharechain transaction layer (`bitcoinconsensus`), Kademlia/DNS seeds, and the wallet crate from `hashbridge-node`.

| Component | Source / crate | Language / license | Verdict | Ownership |
| --- | --- | --- | --- | --- |
| Bitcoin node + template provider | Bitcoin Core 31.2 (Amendment 60) | C++ / MIT | Reuse | Config only (`getblocktemplate`, `submitblock`, `getblockstats`, wallet RPCs); decimal amount parsing |
| Stratum V1 ingress (ASIC facing) | `hub-api::stratum` (single `split` port or per-path ports) | Rust / AGPL-3.0 | Owned | Device-tested on Antminer S21 + CPU miners; vardiff, ASICBoost, per-worker split routing, DoS caps |
| Stratum V2 upstream client (Job Declaration) | `sv2-link` pinning SRI crates (stratum v1.12.0 / sv2-apps v0.8.0) | Rust / MIT + Apache-2.0 (SRI) + AGPL-3.0 (hub wrapper) | Depend on SRI crates | Full-template JDC client + coinbase builder; primary + up to 8 backup pools; replaces external `jd_client` |
| Local share accounting & proofs | `hubledger` + `hub-api` | Rust / AGPL-3.0 | Owned | Zero-I/O Q64.64 integer PPLNS (work-clock v2 + legacy), receipts, versioned Merkle snapshots, `hb-fpps-1`, `hb-auto-2`, Nostr events |
| Federation sharechain node | `hashbridge-node` (fork of P2Poolv2 v0.16.2 `de1c1c73`) | Rust / MIT OR Apache-2.0 | Fork & trim | `hub_ledger_root` + per-share payee lists + dust fold + output cap + Hub IPC v3 + read API (`:46884`) |
| Miner auditor | `auditor` (+ `tools/pyledger` & `web/hb.js` verifiers) | Rust / AGPL-3.0 | Owned | Rules 1–12 per path, state pinning, Esplora/bitcoind/node verification, kind-1381 evidence |
| Payout wallet (Mode A) | `bitcoind` raw-tx wallet or `bdk_wallet` (`hub-api::wallet`) | Rust / AGPL-3.0 | Reuse BDK / Core | Pre-broadcast `synchronous = FULL` persistence + B9 `S_anchor` serialization, BIP-125 RBF fee bumps, 6-block `payment_watch`, multi-tx batching (≤2,500 outputs/tx, one distribution in flight), UTXO merge, `HBENC1` encrypted & watch-only `psbt_dir` descriptors, optional cold sweep |
| Ecash payouts (Mode B) | The hub's own Cashu mint (`hub-api::ehash`, NUT-00/01/02/03/06/07/09/12), optional `cdk-mintd` beside it (`mint` profile) | Rust / AGPL-3.0 (`cdk-mintd`: MIT) | Experimental (Amendment 54) | Behind `HB_EXPERIMENTAL_EHASH=1` (mainnet also `HB_ALLOW_MAINNET_EHASH=1`); Rule 12; real funds still gated on legal review (Phase 3.4 / 3.8) |
| Non-custodial share market (Mode C) | LN atomic swaps | — | Deferred | Phase 4 |
| Identity | Zero-setup `<address>[.worker]` or optional Nostr `npub` / alias | — | Owned | Address miners need no key or app; Nostr kind `38380` bindings add aliases, privacy, donation override |
| Web UI & observability | Built-in `/ui/` (`web/`) + `/metrics` (Prometheus + Grafana) | JS / AGPL-3.0 | Owned | `/ui/` verifies every signed API envelope in-browser; Grafana covers aggregate ops |
| Orchestration | Docker Compose + `scripts/hub-up.sh` | Shell / AGPL-3.0 | Owned | Profiles `hub`, `federation`, `relay`, `tls`; mainnet blocked unless `HB_ALLOW_MAINNET=1` |

## 2. Goals, non-goals and hard constraints

The pool must let a 1 TH/s Bitaxe and a 1 PH/s farm mine the same federation on their own templates, with operator custody bounded and cryptographically provable, and it must be practical from day one even while federation hashrate is small.

**Goals**

- Block templates are always built on the hub's own validating Bitcoin node (or the miner's own node when self-hosting) on **both** the federation path and the upstream SV2 Job Declaration path.
- Participation from ~1 TH/s upward by aggregating small miners behind a hub, while paying miners above dust directly in federation coinbases via per-share payee lists (ADR-006).
- Hub operator custody is bounded to folded sub-dust outputs, hub fees, arrangement-1 upstream FPPS obligations between settlement and distribution, and (where the experimental Mode B is enabled) outstanding eHash, and every payout and routing obligation is provable against signed receipts, committed snapshots, and the chain (Audit Rules 1–12).
- Zero-setup onboarding (`<segwit_address>[.worker]` with password `x` for `split=auto`) alongside optional Nostr `npub` bindings for privacy, aliases, and custom donation rates.
- Self-hostable via one script (`scripts/hub-up.sh`) and Docker Compose.

**Non-goals**: KYC; payouts that depend on Bitcoin covenants (CTV, `OP_CAT`) not active on mainnet; merged mining; pool-subsidised variance *on the federation sharechain* (while on the optional SV2 upstream path under arrangement 1, the hub acts as an auditable FPPS reseller under deterministic `hb-fpps-1` terms).

**Constraint 1 — share difficulty sets the minimum useful hashrate.** The federation sharechain targets one share every 10 s via ASERT (`asert_halflife_secs = 600`). Share difficulty and the time one miner waits for a share follow from federation hashrate alone:

```latex
D_{share} = \frac{H_{fed} \cdot T_{share}}{2^{32}} \qquad t_{share}(m) = T_{share} \cdot \frac{H_{fed}}{m}
```

Time between shares for one miner at `T_share = 10 s`:

| Miner | Federation 100 PH/s | Federation 1 EH/s | Federation 9 EH/s (~1% of network) |
| --- | --- | --- | --- |
| Bitaxe, 1.2 TH/s | 9.6 days | 96 days | 2.4 years |
| S19 Pro, 110 TH/s | 2.5 h | 25 h | 9.5 days |
| 2x S19 Pro, 200 TH/s | 1.4 h | 14 h | 5.2 days |
| S21 Pro, 234 TH/s | 1.2 h | 12 h | 4.5 days |

Anything below ~100–200 TH/s needs a hub that issues local shares at seconds-per-share difficulty and submits hub-shares to the federation as one identity. That is the reason for Tier A.

**Constraint 2 — block variance cannot be engineered away.** At ~900 EH/s network hashrate (working figure; refresh before quoting), expected blocks per day are `144 * H_fed / H_network`:

| Federation hashrate | Blocks per day | Mean time between blocks |
| --- | --- | --- |
| 10 PH/s | 0.0016 | ~625 days |
| 100 PH/s | 0.016 | ~62 days |
| 1 EH/s | 0.16 | ~6.3 days |
| 9 EH/s | 1.44 | ~17 hours |

Below ~1–2 EH/s the federation alone cannot pay on a budgetable schedule. Section 11 handles this with per-worker dynamic splitting (`split=auto` / `split=<0..100>`) between the federation and an SV2 Job Declaration upstream pool.

**Constraint 3 — custody and the coinbase output cap.** Without covenants, trustless payouts require coinbase outputs. With per-share payee lists (`max_payees = 16` per share, `max_outputs = 500` total payout-script outputs per coinbase, `dust_sats = 10,000` on mainnet), payee-only scripts are iteratively folded and, if fallbacks alone still exceed 500, the smallest `(amount, script)` fallback outputs are dropped and redistributed (Amendment 59). Up to `500` total payout outputs are paid directly by the coinbase with zero hub custody; anything folded into a hub's fallback is credited to that hub's Mode A ledger. Upstream arrangement-1 FPPS earnings are also held by the hub from pool payment until distribution. Custody is therefore minimised and strictly bounded, not eliminated for small miners or upstream arrangement 1.

**Constraint 4 — the remote-node problem is the hub problem.** Whenever a third party runs the sharechain node, that operator could cheat by dropping shares, inventing phantom miners, skewing the upstream/federation split, or underpaying folded balances. Signed share receipts, committed snapshots, payee-list verification, work conservation, and deterministic FPPS/split checks (Audit Rules 1–12, Section 6) convert every hub cheat into a signed, publishable contradiction.

**Constraint 5 — bandwidth and storage.** A share body with up to 16 payee entries and a 500-output coinbase is at most ~22 KB (well inside the 200 KiB body limit), or up to ~190 MB/day per peer link in the worst case at 8,640 shares/day; the sharechain does not grow with hashrate because ASERT absorbs hashrate into difficulty. On the hub, however, SQLite storage grows with the *local share rate* (Section 4, Sizing).

## 3. Architecture overview

```mermaid
flowchart TB
    subgraph TierA["Tier A — Hub (self-hosted, Docker Compose, one validating bitcoind)"]
        ASIC["ASICs (Bitaxe, S19, S21)<br/>Stratum V1 · address.worker or npub/alias.worker"]
        BTC["bitcoind (pruned supported)<br/>GBT templates · submitblock · getblockstats"]
        ING["Stratum V1 ingress (hub-api::stratum)<br/>Single split port :3333 (or dedicated fed/upstream)<br/>Per-worker split routing · one diff per header space"]
        ENG["Hub Engine (hb-hub)<br/>Per-path Q64.64 PPLNS ledgers (federation + upstream)<br/>Signed receipts · v2 Merkle snapshots · SQLite WAL (FULL + group commit)<br/>fedwatch reorg-safe attribution · FPPS + split=auto loops"]
        PAY["Mode A Wallet (bitcoind raw-tx or BDK)<br/>Pre-broadcast synchronous=FULL · BIP-125 RBF · multi-tx batching<br/>UTXO merge · HBENC1 encrypted / watch-only psbt_dir · cold sweep"]
        NODE["hashbridge-node (MIT/Apache-2.0 P2Poolv2 fork)<br/>Owns fed template · Hub IPC v3 (:7070)<br/>Read REST API (:46884) · PayeeLists CF"]
        SV2["SV2 JD Client (sv2-link)<br/>Full-template Noise JDC · primary + up to 8 backups<br/>Job-declaring probes · make-before-break failback · outage -> solo -> fed"]
        UI["Built-in /ui/ Web App + Signed HTTP API (:8080)<br/>Nostr relay client · Prometheus /metrics + Grafana"]
    end
    subgraph TierB["Tier B — Federation (hashbridge-node libp2p sharechain)"]
        PEERS["Peer Hubs (50 in / 50 out default)<br/>10 s ASERT · 120,960 window + 6,048 maturity skip<br/>3 uncles (9/10 + 1/10) · 16 payees / 500 outputs"]
    end
    subgraph Upstream["Upstream SV2 JD Pools (optional)"]
        UPOOL["Primary + Backup FPPS Pools (JDS + Mining)<br/>Hub declares own bitcoind templates"]
    end
    ASIC <-->|SV1 jobs / shares| ING
    ING <-->|shares / routed jobs| ENG
    BTC -->|GBT / headers / stats| ENG
    BTC -->|GBT / ZMQ / submitblock| NODE
    ENG <-->|Hub IPC v3: SetRoot + payees / Work / Submit| NODE
    NODE -->|REST :46884: shares & headers| ENG
    ENG <-->|SV2 JDC custom jobs / shares / solutions| SV2
    SV2 <-->|Noise SV2| UPOOL
    ENG -->|distributions & consolidations| PAY
    PAY -->|sendrawtransaction| BTC
    NODE <-->|libp2p share blocks| PEERS
    ENG --> UI
```

*Rendered legacy overview: `diagrams/architecture-two-tier.png` (this inline Mermaid reflects the current ADR-006 two-path Hub IPC v3 architecture).*

```mermaid
sequenceDiagram
    participant A as ASIC
    participant E as Hub Engine (hb-hub)
    participant N as hashbridge-node
    participant B as bitcoind
    participant P as Federation Peers
    Note over E: freeze federation snapshot S (v2 leaves), derive payee list (TDR 05)
    E->>N: IPC v3 SetRoot {snapshot_seq: S, root, payees}
    N->>B: getblocktemplate (new tip or refresh)
    N->>E: IPC v3 Work {job_id, coinb1/2, share_bits, snapshot_seq: S}
    E->>A: mining.notify (job J on path=federation)
    A->>E: mining.submit (nonce, extranonce2, ntime, version)
    alt meets Bitcoin target
        E->>B: submitblock (FIRST, before node/pool or accounting)
    end
    alt meets share_bits (or Bitcoin target)
        Note over E: persist hub_shares + hub_share_proofs, mark snapshot S referenced
        E->>N: IPC v3 Submit (BEFORE local accounting)
        N->>P: broadcast share block (commits root S + payee_root)
        N->>E: IPC v3 SubmitResult {share, block, reason}
    end
    Note over E: sign Receipt, credit stored_score by w/D, commit SQLite tx
    Note over A,P: ... block pays window, matures after 100 confirmations ...
    E->>N: REST GET /shares & /share (fedwatch reconstructs window)
    Note over E: coinbase paid listed payees directly; credit folded dust + project to ledger
    Note over E: write distribution + ledger_entries with synchronous=FULL BEFORE broadcast
    E->>B: sendrawtransaction (batched Mode A payout; resend each block until confirmed)
```

*Rendered legacy sequence: `diagrams/sequence-share-to-payout.png` (this inline Mermaid reflects Hub IPC v3, payee lists, and pre-broadcast persistence).*

**Non-negotiable engine ordering invariants:**

1. Freeze the path's snapshot and commit `hub_ledger_root` (and on federation, its derived payee list) in the coinbase **before** issuing any Stratum job.
2. Submit any valid Bitcoin block to `bitcoind` **first**, then to `hashbridge-node` (or on an upstream SV2 custom job: `bitcoind` -> JDS `PushSolution` -> pool share). A block found on a job the hub assembled also has its `pending_blocks` row written with its share's accounting transaction before `submitblock`; a failed write still submits the block (ADR-0010 §3, Amendment 62).
3. Send `HubShareFound` (or queue the SV2 pool share) **before** running local score accounting, apart from the whole-block transaction in invariant 2.
4. Attribute and split payouts strictly by the **snapshot committed by the paying hub-share** (or the upstream day's closing snapshot for donation rates), never by the live ledger.
5. Record every distribution, fee bump, BDK sweep, UTXO consolidation, and watch-only PSBT to SQLite with `synchronous = FULL` **before** broadcasting raw transactions (or emitting a `.psbt` file); fail-stop (`ok: false` on `/health`, stop issuing jobs and accepting shares) on any database write error.
6. Every distribution spends the wallet's payment anchor `S_anchor` (1,000 sats at `Internal, 0`) and recreates it at output 0, one distribution in flight at a time. A spend the database does not know, or a second live anchor chain, freezes payments and snapshots until `hb-hub reconcile`; never credit a replacement back on a guess (Amendments 62–63).

## 4. Tier A — Hub node spec

A hub is `hb-hub` (`crates/hub-api`), a validating `bitcoind`, and (when federated) `hashbridge-node`. Standalone it operates as a solo/PPLNS community pool; with `[sidecar] node_url` and `node_token` it joins a federation over Hub IPC v3; with `[upstream]` it also mines custom templates for SV2 Job Declaration pools, or a Stratum V1 pool's own jobs (`protocol = "sv1"`, plain SV1 or `btcpool`'s `btcagent` mode; Amendment 50). Every hub runs its own validating `bitcoind` (which may be pruned), shared by `hb-hub` and `hashbridge-node`.

| Service | Implementation | Required config / behaviour | Notes |
| --- | --- | --- | --- |
| `bitcoind` | Bitcoin Core 31.2 (Amendment 60) | `server=1`, RPC auth, `zmqpubhashblock` (for `hashbridge-node`), pruning supported (`prune=10000`+); `hb-hub` polls tip (`tip_poll_ms = 1000`) and calls `getblocktemplate`, `submitblock`, `getblockheader`, `getblock`, `getblockstats`, `getblockchaininfo`; Core's amounts are read from decimal text, not through a float | One node serves both `hb-hub` and `hashbridge-node` |
| Stratum V1 ingress | `hub_api::stratum` | `[[stratum]]` listeners with `protocol = "sv1"` (default) and `path = "split" \| "federation" \| "upstream"` (default `federation` on `:3333`; `hub-up.sh` uses `split` when `[upstream]` is set); ASICBoost version rolling (`true`); vardiff (`vardiff_target_secs = 15`) | Single `split` port routes each worker between both paths cleanly |
| Stratum V2 ingress | `hub_api::sv2_ingress` | `[[stratum]]` listeners with `protocol = "sv2"` and `[identity] sv2_authority_key_file` (`hb-hub sv2-key --out <FILE>`); Noise NX responder with ephemeral certified static key (3,600 s); Standard & Extended channels (`min_extranonce_size <= 4`); `user_identity = <name>[.<worker>][?<options>]` (Amendment 52) | Coexists with SV1 ports; publishes `stratum.sv2` on `/hub` and `sv2_listen`/`sv2` on kind `38382` |
| Template & job pipelines | `hub_api::engine` + `node_link` + `sv2_upstream` | Federation jobs come from `hashbridge-node` over IPC v3 (standalone GBT fallback when node is down or syncing); upstream jobs are SV2 full-template custom jobs built from local `bitcoind` GBT (or solo GBT jobs without `[upstream]` / during `outage_solo_secs`) | Templates never come from an external pool |
| Share DB & Store | SQLite WAL (`hub_api::store`, schema v19) | Primary writer under `Engine` lock (`synchronous = "full"` default + `group_commit_ms = 2` Stratum batcher with 0 ms urgent bypass); schema v15 eHash, v16 `pending_blocks` + payment/anchor/B11 tables, v17 work clocks and daily route/receipt totals, v18 isolated unsigned address-worker scopes, v19 `node_submits` and `sv1_submits`; second query-only connection (`Store::open_reader`) serves heavy HTTP reads off the lock | Refuses newer schema versions; upgrades older DBs in place |
| Per-path score ledgers | `hubledger::scoring` (`Path::Federation`, `Path::Upstream`) | Fresh ledgers use work-based v2 scoring: `q_work = Q_WORK = 67,108,864`, `alpha_fp = 2^64 - 2^38`, decaying once per whole work quantum; legacy ledgers keep the per-share `alpha_fp` they started with. Separate scores, work clocks, `snapshot_seq`, and `rescales` per path | Deterministic fixed-point only; **not** from P2Poolv2/Hydrapool (Phase 0 correction) |
| Receipt signer | `hubledger::types::Receipt` | Deterministic BIP-340 Schnorr (all-zero aux rand) over `TaggedHash("hubledger/receipt", ...)` for every accepted share | Served paged at `GET /receipts/:miner?path=&since=&limit=` |
| Versioned snapshots | `hubledger::types::SnapshotHeader` (v1/v2) | Frozen on every job refresh per path; sorted v2 leaves commit `(miner_npub, payout_script, stored_score, donation_bps)`; a v2 header may append the 65-byte scoring-v2 extension (`183` bytes total) carrying its work clock; referenced snapshots pinned until retention cutoff | `GET /ledger/:seq`, `GET /proof/:seq/:miner`, `GET /snapshots`, Nostr kind `38381` |
| Federation node | `hashbridge-node` (separate repo/container) | `[sidecar] node_url`, `node_token`, `api_url` (`:46884`); `fedwatch` attributes matured blocks and re-attributes on sharechain reorgs | Separate process; restarts drop no ASIC connections (hub falls back standalone) |
| Upstream SV2 link | `sv2-link` + `hub_api::sv2_upstream` | `[upstream]` primary + up to 8 `[[upstream.backup]]`; Noise authority pubkey verification; full-template `DeclareMiningJob` + `SetCustomMiningJob`; non-committing job-declaring primary probes and make-before-break zero-outage failback; `hb-fpps-1` daily settlement | `outage_solo_secs` solo fallback, then **every port** routes to federation |
| Upstream SV1 link | `sv1-link` + `hub_api::sv1_upstream` | Any pool (primary or backup) with `protocol = "sv1"`: the pool's `mining.notify` jobs (`pool_template`), `agent = "auto"` probing `btcagent` `0x7F` binary submissions; 16-bit recycled downstream extranonce1, per-job version masks, per-session `0x05` ceilings; no-job and wedged-tip watchdog; mixed SV2/SV1 failover and make-before-break failback (Amendment 50) | Same outage, failover and federation routing as SV2 |
| Mode A wallet | `bitcoind` raw-tx wallet or BDK (`[wallet] descriptor_file`) | Pre-broadcast `synchronous = FULL` persistence (`distributions`, `tx_candidates`, `wallet_txs`, `wallet_psbts`, `spend_journal`), 1,000-sat `S_anchor` serialization (one distribution in flight), BIP-125 RBF fee bumping, 6-block `payment_watch` reorg surveillance, multi-tx batching (`max_outputs_per_tx <= 2,500`), UTXO consolidation (≤ 500 coins/tx to change), `HBENC1` encrypted & watch-only `psbt_dir` descriptors, optional BDK cold sweep | Never uses `sendmany` or oversized PSBTs; unknown spends freeze until `reconcile` |
| Nostr relay client | `hub_api::relay` + `engine/relay.rs` | One blocking WebSocket thread per `[identity] relays` entry with per-relay publish/binding cursors in `hub_meta` | Publishes `38382`, `38381`, `1380`, `1382`, `1383`; ingests `38380` bindings |
| Identity & onboarding | Address miners + `hb-miner init` | `<segwit_address>[.worker]` auto-binds on first accepted share; optional Nostr kind `38380` bindings for `npub`, alias, donation override, `public` flag | Zero-setup default |
| Miner web UI | Embedded `web/` served at `/ui/` | CSP (`default-src 'self'; frame-ancestors 'none'`), `X-Frame-Options: DENY`, `nosniff`, `no-referrer`; verifies every signed API envelope in-browser (`web/hb.js`) | NIP-98 auth with `hub=` query binding |
| Observability | `GET /metrics` (Prometheus) + Grafana + `GET /health` | Per-path job/receipt/snapshot/block/work metrics, split/auto gauges, upstream verdicts/failovers, node link/reattribution, distribution failures; payment/ledger freeze and anchor state, FPPS open reserve/realized shortfall, node fork/rules mismatches; `/health` reads `cached_tip` (never blocks on `bitcoind`) | Alerts in `docker/monitoring/` |

**Stratum V1 difficulty, routing, and DoS rules (Amendments 12, 14, 17, 42):**

- **One difficulty per header space:** A session credits every share within one header space (`prevhash`, coinbase halves around extranonces, merkle branch, `nbits`, non-rolling version bits) at a single difficulty, whichever job id in that space the miner submits. A header space goes out at the session's current difficulty the first time and **never rises** in place — a vardiff increase waits for the next job of a new header space. A vardiff decrease takes effect immediately by sending `mining.set_difficulty` followed by the current job under a new job id (engine job id + 4 hex digits), lowering the space's credited difficulty. Vardiff tracks credited work rather than raw share count. A share must name one of the last 64 job ids sent to its own session.
- **Difficulty ceilings and floor:** Every federation node job carries `max_difficulty` equal to the sharechain difficulty, and every upstream custom job carries `max_difficulty` equal to the pool's bound target difficulty (`SetTarget` binds later job sets only). A share is credited at `min(space_diff, job.max_difficulty)` — never more than the work earns on its path — while `min_difficulty` acts as a floor under the ceiling so ASICs do not stall on tiny pool targets (with `UpdateChannel` sent after 16 shares in 60 s when held at the floor).
- **No duplicate job re-sends on split switches:** On a `split` port, the router tracks the last job id sent on each path and never re-sends the same job id when balancing switches back to a path; it waits for that path's next job instead. Path switches use `clean_jobs = false` (except on a new Bitcoin tip, which always sends `clean_jobs = true`).
- **`ntime` bounds follow the acceptor:** Own-template jobs require `MTP + 1 <= ntime <= now + 7200`; node work requires `work.ntime <= ntime <= now + 7200`; upstream custom jobs require `min_ntime <= ntime <= min_ntime + 7200` (with `min_ntime` held constant per tip and refreshed only after 6,600 s; a custom job becomes stale if a later job set on the same tip advances `min_ntime`). Stale upstream shares are refused with Stratum error `21` (no receipt, no FPPS credit).
- **Duplicate detection:** Checked against live jobs and SQLite (`shares` and `receipts` by `share_hash`) before mutating state.
- **Session & resource limits:** Line length ≤ 16 KiB; 30 s write timeout; `max_sessions = 50000` (clamped below OS open-file limit minus 256, evicting the longest-idle connection without an accepted share first when full); `max_sessions_per_ip = 0` (off by default; IPv6 counted per `/64`); `max_workers_per_session = 4096` (pooled across listener); `authorize_timeout_secs = 60`; `idle_timeout_secs = 600` (never under `5 * vardiff_target_secs`, reset on downward vardiff). Address miners (`<segwit_address>[.worker]`) are resolved at authorize and persisted into `bindings`/`miners` only upon their **first accepted share**. Both SV1 and SV2 ingress enforce chain floor, per-connection/share budgets, learned reconnect difficulty for one hour, a reconnect floor, and reserved sent-job work; disk pressure and the daily receipt budget pause new work, while only a job actually sent on a path reserves that path's daily split work (Amendment 63).

**Sizing and pruned `bitcoind` (Amendments 28, 36, 38):**

- **Bitcoin node:** Full mainnet initial sync downloads >700 GB once, but a pruned node (`prune=10000`) keeps only the UTXO set (~12 GB) plus recent blocks (~25 GB total). `hb-hub` explicitly supports pruned nodes via `ChainBackend::prune_height` (`getblockchaininfo.pruneheight`):
  - `fedwatch` checkpoints `hub_meta.fedwatch_scan_from` and `hub_meta.fedwatch_scanned`, starts no lower than `prune_height`, checks standalone maturity by header (`getblockheader`), and alerts if blocks are pruned before being read.
  - Upstream payment scanning caches each block's `getblockstats` `(subsidy, totalfee)` in `block_rewards` while the block is still on disk so later FPPS settlement succeeds even after pruning.
  - The BDK wallet cannot skip blocks: if `bitcoind` prunes blocks ahead of BDK's sync height, it alerts once (`PrunedBehind`) and halts payouts until served by a node holding those blocks.
- **Hub SQLite database, group-commit durability, bounded RAM, and retention pruning (Amendments 28, 36, 46):**
  - Disk usage scales with the *local share rate*, not the Bitcoin chain: ~30 GB for 500 workers at `vardiff_target_secs = 15` and `receipts_days_after_maturity = 30`, and ~1.3–1.4 TB for 25,000 workers (or ~60 GB in `--private-farm` mode with 60 s interval and 3-day receipt retention). Therefore **4 cores, 8 GB RAM, and a 60 GB SSD cover a pruned node plus a hub of a few hundred workers**; larger hubs must size SSD storage to their share rate and retention policy.
  - **Durability & group-commit batching (Amendment 46):** `[storage] synchronous` defaults to `"full"` so a power loss cannot drop an already-acknowledged receipt and trip Audit Rule 2. `[storage] group_commit_ms` (default `2`, range `0..=50`; `0` disables coalescing) coalesces Stratum `mining.submit` requests through a bounded channel (`ShareBatcher`) into a single `BEGIN IMMEDIATE ... COMMIT` SQLite transaction (`Store::record_shares_batch`, `Engine::submit_batch`, up to 256 shares per batch) executed on a `spawn_blocking` thread off Tokio workers (`hb_share_commit_batches_total`). All per-share ordering invariants (`bitcoind` submit, `HubShareFound`, SV2 pool queue before accounting), intra-batch duplicate detection, first-share address bindings, and fail-stop durability (no Stratum acknowledgement until `COMMIT` succeeds) are preserved. Shares whose header PoW meets the job's Bitcoin block target (`nbits`) or path ceiling (`max_difficulty`) are flagged urgent off the engine lock and flush immediately with 0 ms coalescing sleep.
  - **Schema v12 balances & bounded RAM (Amendment 46):** Schema v12 adds `account_balances (npub, path, balance_sats)` (migrated in place via `SUM(sats)` over `ledger_entries`, preserving zero-balance keys, and maintained inside `Store::write_entries`) and `pool_share_day_counts (day, verdict, code, target, pool, count)`. On startup `Store::load` reads `O(miners)` balance rows and loads only the newest `MAX_IN_MEMORY_LEDGER_ENTRIES` (`4,096`) entries into `HubState.ledger_entries` (`VecDeque`), bounding RAM while SQLite `ledger_entries` stays permanent on disk for block reattribution, Rule 9, and `/miner/:npub` `by_block`.
  - **Incremental & ancient retention pruning (Amendments 28, 36, 46, 63):** Retention prunes expired `shares` and unreferenced `snapshots` incrementally on a 100 ms background timer. For v2 work-clock ledgers, `retention_shares` is an elapsed-time bound (24 h by default); legacy ledgers also retain up to 131,072 rows per decay window per path. V18 bounds both rows examined and rows deleted per share-prune batch (50 rows / 5 snapshots), probing references by hash rather than scanning a whole path. `hub_shares` + `hub_share_proofs` are pruned after `[storage] hub_share_days` (default `90`, minimum `30`, `0` = keep forever). Past `max(hub_share_days, receipts_days_after_maturity + 35)` days (and past any unsettled FPPS days), daily ancient retention prunes in bounded batches of 50 rows (5 snapshots): finalized `pool_shares` (atomically rolled into `pool_share_day_counts` in the same transaction; `Store::pool_share_counts` includes a day rollup only when `[day*DAY, (day+1)*DAY)` lies wholly within `[from_ms, to_ms)`), closed `upstream_outages` and `upstream_pool_periods`, and expired non-block referenced / upstream day-closing `snapshots` via index `snapshots_path_seq` and a per-path persistent cursor `snapshots_ancient_cursor:<path>` in `hub_meta` so permanently retained snapshots are never rescanned. Block `hub_shares`, `fallback_snapshots`, upstream block snapshots, `ledger_entries`, `account_balances`, `pool_share_day_counts`, `distributions`, `window_payouts`, `rescales`, `spend_journal`, `spend_allocations`, `account_settled`, and finished `pending_blocks` rows are never deleted.
   - **Found-block & disk/receipt admission (Amendments 62–63):** `[storage] min_free_mib` (default `2048`, `0` disables) pauses new jobs while free disk is below the reserve so a found block can be recorded. `max_receipts_per_day = 0` derives the UTC-day receipt budget from free disk above that reserve; a positive value sets it explicitly. A found block's raw bytes are dropped after `bitcoind` answers but its `pending_blocks` row remains; without the raw bytes the block is kept, alerted, and read again.

**Deployment:** One Compose file (`docker-compose.yml`) driven by `scripts/hub-up.sh` with profiles `hub` (`bitcoind`, `hb-hub`, Prometheus, Grafana), `federation` (`hashbridge-node`), `relay` (optional local NIP-01 relay), and `tls` (Caddy reverse proxy wired into `[api] trusted_proxies`). A federated TLS install publishes the node's read-only V6 gateway under `/node/` by default (disable with `--no-node-api`); Caddy alone is the node's trusted proxy (Amendment 63). Supports rootless Docker/Podman (`HB_UID`/`HB_GID` auto-detection). `scripts/hub-up.sh` refuses mainnet unless `HB_ALLOW_MAINNET=1` is explicitly set. Arrangement 1 upstream FPPS is off on mainnet unless explicitly enabled with a B11 exposure bound.

## 5. Tier B — Federation sharechain spec

Tier B is `hashbridge-node`, a trimmed `MIT OR Apache-2.0` fork of P2Poolv2 v0.16.2 (`de1c1c73`) designed strictly for hubs connecting over Hub IPC v3 (ADR-006). It never peers with upstream P2Poolv2: each HashBridge federation has its own genesis share hash and network parameter file (`networks/<chain>.toml`).

**Consensus parameters (`networks/<chain>.toml`, Amendments 25, 26, Phase 0):**

| Parameter | Mainnet value | Test networks (`testnet4` / `signet`) | Notes |
| --- | --- | --- | --- |
| `share_interval_secs` | `10` | `10` | ASERT retarget goal |
| `asert_halflife_secs` | `600` | `600` | ASERT difficulty halflife (10 min) |
| `window_shares` | `120960` (~14 days) | `120960` | Confirmed by Phase 0 reading of P2Poolv2 v0.16.2 (replaces draft 25,920) |
| `maturity_skip` | `6048` (~16.8 hours) | `6048` | Shares skipped before the paying window begins |
| `uncle_depth` | `3` | `3` | Uncle gets `9 * d_u`, nephew gets `+1 * d_u`, own share gets `10 * d` |
| `ruleset_version` | `2` | `2` | The consensus rules that `max_payees` and `max_uncles` belong to (Amendment 61). A file without it is ruleset `1`: 256 payees, 3 uncles, and the `federation_id` it always had |
| `max_uncles` | `3` | `3` | Most uncles a share may name, `0` to `3`; `0` is a chain without uncles |
| `max_payees` | `16` | `16` | Max entries in a share's payee list (TDR 05). `256` under ruleset `1` |
| `max_outputs` | `500` | `500` | Max total payout-script outputs in a block coinbase: payee-only outputs fold iteratively; if fallbacks alone still exceed the cap, the smallest `(amount, script)` fallback outputs are dropped and redistributed (Amendment 59) |
| `dust_sats` | `10000` | `546` | Payee-only outputs below this fold to their share's fallback script |
| `floor_bits` | `"1b384bd7"` | `"1b384bd7"` (overridable via `HASHBRIDGE_SHARE_FLOOR_BITS`) | Easiest share target, compact 8 lowercase hex digits |
| `genesis_time` | per-network launch | per-network (`HASHBRIDGE_GENESIS_TIME`) | ASERT anchor timestamp |
| `genesis_share_hash` | 64 lowercase hex | computed by `p2poolv2_cli genesis` / `scripts/new-network.sh` | Commits `genesis_time` and `floor_bits`; isolates networks in P2P protocol string |
| Peer target | `50` in + `50` out | `50` in + `50` out | Default libp2p limits (`max_established_incoming/outgoing`), not 1,000 |

`federation_id` is `TaggedHash("hubledger/federation", canonical_json(params_without_seeds_or_dns_seeds))` (pinned in `fixtures/v1/network-params.json` and `pyledger`). A hub configured with `[network] params_file` verifies its compiled payout constants (`check_build`) and refuses any `hashbridge-node` whose `Welcome` reports a different `network` or `genesis`, falling back to standalone mining. Both `seeds` (multiaddrs) and `dns_seeds` (`host:port`, validated as strict ASCII LDH hostnames or `[ipv6]:port`) are excluded from `federation_id` and forwarded into `node.toml` by `scripts/hub-up.sh` / `scripts/join.sh`. Changing consensus parameters on a running network currently requires launching a new chain (version-bit activation is not implemented). `ruleset_version` and `max_uncles` are committed together: a file with neither key is legacy ruleset 1 (256 payees, 3 uncles) and keeps its historical `federation_id`; a file with only one, or with explicit ruleset 1, is refused. Ruleset 2 (16 payees, up to 3 uncles) has a different `federation_id` and needs its own genesis ceremony; `networks/testnet4.toml` remains the future ruleset-2 chain while `networks/legacy/testnet4-v1.toml` describes the live ruleset-1 public lab (Amendment 61).

**Share block contents and commitments (Phase 0, ADR-006, TDR 05, Amendment 37):**

- P2Poolv2 has no wire `share_version` field; format breaks are isolated by `genesis_share_hash`.
- Each share carries:
  1. Its **fallback script** (`miner_bitcoin_address`, the hub's payout address). (`miner_address`, the unused share-chain P2TR address, was removed along with the share transaction layer.)
  2. **`hub_ledger_root`** (32 bytes): committed in the coinbase (`"HBR1" || root` in the coinbase scriptSig / share commitment). Peers check presence and length; miners audit its contents (Section 6).
  3. **Per-share payee list** (TDR 05): `payees: [(script, part)]` carried in the share body and stored in the node's RocksDB `PayeeLists` column family (pruned with share bodies). Constraints: at most `max_payees` (16) entries; scripts must be unique, sorted ascending by raw bytes, standard output scripts of ≤ 34 bytes (**P2PKH, P2SH, P2WPKH, P2WSH, or P2TR**); every `part: u32 > 0` in units of `2^-32`; `sum(part) <= 2^32`. The fallback script owns the remainder `2^32 - sum(part)`.
  4. **`payee_root`** in the share header (replacing `share_witness_root`):
     `payee_root = SHA256d(CompactSize(n) || for each: CompactSize(len(script)) || script || part_le32)`
     (empty list = `SHA256d(0x00)`).

**Validation on receipt of a peer's share:**

1. Header PoW meets the ASERT sharechain target at the share's parent, and share timestamp exceeds the median of its 11 ancestors (`MTP_WINDOW = 11`).
2. Previous share and every uncle exist, are within `uncle_depth = 3`, and are not already uncled.
3. Rebuilt coinbase commitment matches the hash committed in the Bitcoin coinbase, and `hub_ledger_root` is present and 32 bytes.
4. Payee list satisfies TDR 05 / Amendment 37 rules (≤ `max_payees` sorted unique standard scripts, `part > 0`, `sum(part) <= 2^32`) and hashes to `payee_root`.
5. Coinbase outputs match the deterministic PPLNS payout rule with payee lists, address-string ordering (`Address::from_script(script, network)` for base58check P2PKH/P2SH and lowercase bech32/bech32m witness programs), iterative dust/output folding to each share's fallback script, and the post-fold fallback cap/remainder rule (Section 7, Amendment 59). *(Phase 0 finding: peers do **not** validate that coinbase total equals template subsidy + fees.)*
6. If the header also meets Bitcoin's target, submit the block to `bitcoind` immediately before further sharechain processing.

**Hub ↔ node orchestration (`node_link` and `fedwatch`, Amendments 9, 10, 13, 14, 24, 27, 33, 34, 38):**

1. On connect, `hb-hub` sends `Hello {token, payout_address, agent}` and verifies `Welcome {extranonce1, extranonce2_size, version_mask, network, genesis}`. While the node is syncing (before first `Work`), the hub mines standalone and records the stretch in `federation_fallbacks` / `fallback_snapshots` (`GET /federation/fallbacks`).
2. On every template refresh or new tip, the engine freezes a federation v2 snapshot, derives its payee list (TDR 05 §4, Section 7), and sends `SetRoot {snapshot_seq, root, payees}`. The node builds the template and coinbase and pushes `Work {job_id, ..., share_bits, snapshot_seq}`. Work whose coinbase carries no root sent by the hub is refused.
3. Any share meeting Bitcoin's target is submitted to `bitcoind` first. Any share meeting `share_bits` (or Bitcoin's target, even if below `share_bits` on low-difficulty chains) is persisted (`hub_shares`, `hub_share_proofs`), marks its snapshot referenced, and is sent via `Submit` **before** local accounting. A share the node initially refuses still keeps its snapshot referenced because it can enter the chain later as an uncle.
4. If the node is silent for 3 template refreshes (at least 90 s) while work or pending submissions exist, the hub treats the link as dead and falls back to standalone.
5. `fedwatch` polls the node's read REST API (`:46884`), maintains a self-healing `ShareIndex` across reorgs of any depth, tracks the last `maturity + 1` Bitcoin block hashes for chain reorgs, and attributes each matured federated block once the sharechain is 60 s past the block's time using three ordered rules (`attribute_no_share` when the block has no share): (a) a sharechain tip within `[-600 s, +60 s]` (including uncles) whose window explains the coinbase exactly, (b) the hub's own hub-share if the hub found the block, or (c) the hub's latest confirmed share at or before the block's time within one payout depth. If the sharechain later reorganises under paid blocks (`ShareIndex::take_reorg`), or on restart for the last day's newest 500 paid blocks, `fedwatch` re-attributes them in batches of 32 and writes delta `ledger_entries` in one transaction (Amendment 34).
6. A node's `/health` ruleset (`ruleset_version`, `max_payees`, `max_uncles`) must match the parameter file when it names them: a mismatch is reported as `node_rules` in hub `/health` and `hb_node_other_rules`, and the node is not mined on. A node reporting `unresolvable_heavier_fork` stops federation mining and is reported as `node_fork` / `hb_node_unresolvable_fork`; jobs only resume after the fork/resync is resolved (B6). Fallback open/close rows are durable before jobs issue, and the hub/auditor share indexes release entries once no future window or pending block needs them (Amendment 61).

## 6. Ledger commitment extension

The extension makes a hub's accounting on **both** paths (`federation` and `upstream`) checkable by any miner using only signed hub responses, the sharechain (via node REST API), the Bitcoin chain (`bitcoind` or Esplora), and Nostr relays. Every cheat leaves a signed, publishable contradiction (kind `1381`).

**Snapshots, paths, and epochs.** Each path (`Path::Federation = 0`, `Path::Upstream = 1`) maintains an independent `ScoreLedger`, monotonic `snapshot_seq`, and `rescales` list. Every job refresh freezes that path's score table into a version-2 snapshot whose `hub_ledger_root` is committed in the job's coinbase (for federation, and for upstream when `commit_root = true`) and published as a signed kind `38381` Nostr event (for all upstream snapshots and all referenced federation snapshots). A hub-share found on job set *J* commits the snapshot taken when *J* was issued (*that hub-share's epoch*). Receipts carry the `path` and the `snapshot_seq` current at signing time.

**Deterministic integer scoring (`hubledger::scoring`, Amendment 63).** Floating point is never used on a consensus or audit path, and release builds enforce `[profile.release] overflow-checks = true`. `D_fp` is a Q64.64 fixed-point multiplier starting at `ONE_FP = 2^64` (`1.0`). A fresh **scoring-v2** ledger carries a `WorkClock { q_work, alpha_fp, work_carry, cum_work_quanta }`, pinned by the signed `/hub` scoring fields and extended snapshot headers. Defaults are `q_work = Q_WORK = 1024 * 2^16 = 67,108,864` (~difficulty 1024 per quantum) and `alpha_fp = 2^64 - 2^38 = 1 - 2^-26` (~2^26-quantum / 2^68-hash decay window).

On each accepted share of weight `w = floor(2^16 * T_diff1 / local_target)`:

1. Work clock: `carry = work_carry + w`; `steps = floor(carry / q_work)` (`<= 2^20 - 1` per share), `work_carry = carry mod q_work`, and `cum_work_quanta += steps`. `D_fp` decays by `alpha_fp` once per whole quantum, using ascending-set-bit repeated squares so the integer semantics remain exact across multi-quantum shares. `work_clock` remains `None` for legacy ledgers, which keep their original per-share decay.
2. If `D_fp < 2^rescale_log2_threshold` (default `32`): rescale — publish a signed `Rescale` with `factor_fp = D_fp`, update every miner's `stored_score = (stored_score * factor_fp) >> 64` (dropping zero scores), recompute `total_stored` as the exact sum, reset `D_fp = 2^64`, and increment `scale_gen` (wrapping `u16`).
3. `credit = (w << 64) / D_fp`. Add `credit` to the miner's `stored_score` and `total_stored`. Real score is `(stored_score * D_fp) >> 64`. FPPS still uses raw receipt weights.

Legacy scoring-v1 ledgers keep `DEFAULT_ALPHA_FP = 18446462598732840960` (`1 - 2^-16`, ~65,536-share window) and the historical step-by-step decay; their bytes and verification remain unchanged. `[ledger] q_work` / `alpha_fp` must support the weight at maximum Stratum difficulty after compact rounding and is frozen when the ledger is created; a stored clock wins over a later config mismatch.

**Canonical data structures** (all integers little-endian fixed-width; variable byte strings prefixed with Bitcoin `CompactSize`; hashes are BIP-340-style `TaggedHash(tag, msg) = SHA256(SHA256(tag) || SHA256(tag) || msg)`; Schnorr signatures use deterministic all-zero auxiliary randomness; pinned four ways across Rust `hubledger`, `fixtures/v1/`, Python `tools/pyledger/pyledger.py`, and browser JS `web/hb.js`):

```rust
// Path byte: 0 = federation, 1 = upstream

struct Receipt {                // 227 bytes total (163-byte body + 64-byte sig)
    hub_npub: [u8; 32],
    path: u8,                   // 0 = federation, 1 = upstream (Amendment 1)
    miner_npub: [u8; 32],       // Nostr pubkey or TaggedHash("hashbridge/address-miner", script)
    share_hash: [u8; 32],       // SHA256d of 80-byte header; unique per share
    local_target: u32,          // compact nBits target credited
    snapshot_seq: u32,          // latest snapshot on this path at signing time
    scale_gen: u16,             // increments on every rescale of D_fp
    d_fp_after: u128,           // Q64.64 D_fp used for this share's credit (Amendment 1)
    stored_score_after: u128,   // u128 stored score after credit (Amendment 1)
    total_stored_after: u128,   // u128 total stored score after credit
    unix_ms: u64,               // hub clock ms at signing
    sig: [u8; 64],              // BIP-340 Schnorr over TaggedHash("hubledger/receipt", body_bytes)
}

struct LedgerLeaf {             // one per miner with nonzero score, sorted ascending by miner_npub
    miner_npub: [u8; 32],
    payout_script: Vec<u8>,     // CompactSize(len) || scriptPubKey bytes
    stored_score: u128,
    // Version 2 only (Amendment 15); absent in Version 1 leaves:
    donation_bps: Option<u16>,  // trailing u16 LE in v2: miner's committed rate b_i
}
// leaf_hash = TaggedHash("hubledger/leaf", leaf_bytes)
// Binary Merkle tree of leaf_hashes: SHA256d(left || right), odd node duplicated.

struct SnapshotHeader {         // v1 = 117 bytes (immutable); v2 = 118 bytes, or 183 with work clock
    hub_npub: [u8; 32],
    path: u8,                   // 0 = federation, 1 = upstream (Amendment 2)
    snapshot_seq: u32,
    scale_gen: u16,
    d_at_snapshot: u128,        // Q64.64 D_fp at freeze
    total_stored: u128,
    leaf_count: u32,
    tree_root: [u8; 32],
    donation_bps_committed: u16,// score-weighted floor average of leaf rates (Amendment 2 & 15)
    taken_at_ms: u64,
    // Trailing version byte (Amendment 15):
    //   v1: omitted (117 bytes total; trailing 0x01 is refused)
    //   v2: 0x02 (118 bytes total; fixes leaves to v2 layout)
    //
    // Scoring-v2 extension (Amendment 63), a v2 header with a work clock:
    //   scoring_version: u8 = 2,
    //   q_work: u128, alpha_fp: u128, work_carry: u128,
    //   cum_work_quanta: u128                  // 65 bytes, 183 total
}
// hub_ledger_root = TaggedHash("hubledger/root", header_bytes)

struct Rescale {                // 121 bytes total (57-byte body + 64-byte sig)
    hub_npub: [u8; 32],
    path: u8,                   // 0 = federation, 1 = upstream (Amendment 3)
    scale_gen_old: u16,
    scale_gen_new: u16,
    factor_fp: u128,            // old D_fp before reset to 2^64
    at_snapshot_seq: u32,
    sig: [u8; 64],              // BIP-340 Schnorr over TaggedHash("hubledger/rescale", body_bytes)
}
```

**Immutable on-chain versioning (Amendments 15, 63):** Version-1 `SnapshotHeader` (117 bytes) and `LedgerLeaf` bytes never change because their roots may already be committed on chain. Version 2 appends `0x02` to `SnapshotHeader` (118 bytes) and `donation_bps: u16` to every `LedgerLeaf`. A fresh scoring-v2 ledger appends `scoring_version = 2` plus the four u128 work-clock values (183 bytes total); legacy headers stop at their historical 117/118-byte forms. A decoder distinguishes versions strictly by length and refuses unknown versions or extra bytes; the work clock must be internally valid (`work_carry < q_work`, `0 < alpha_fp < 2^64`). The hub produces v2 snapshots; `fixtures/v1/snapshots.json`, `pyledger`, and `web/hb.js` verify v1, v2, and the v2 work-clock extension.

**Address miner identity (ADR-006 §6, Amendment 12):** A miner connecting as `<segwit_address>[.worker]` (P2WPKH, P2WSH, or P2TR on the hub's chain) is identified everywhere in receipts, leaves, and API paths by `miner_id = TaggedHash("hashbridge/address-miner", scriptPubKey)`. Its payout script is bound to `scriptPubKey` by construction (no Nostr event required). API paths accept `npub1...`, 64-hex ids, or Bitcoin addresses directly.

**Audit Rules 1–12** (run per path by `auditor`: **federation path** runs Rules 1–7, plus Rule 10 when `[miner] split` / `--split` is configured; **upstream path** runs Rules 1–5, 8, and 9; **Rule 11** runs on either path when `[miner] account` / `--account` is configured for Arrangement 2; **Rule 12** runs when `/hub` publishes `ehash` (Mode B); Rule 5 counts upstream dues on both paths and Rule 8 violations also fail a federation audit):

1. **Share recorded (and snapshot freshness):** For every audited snapshot *S*, `S.scale_gen` must equal the newest published `Rescale.scale_gen_new` with `at_snapshot_seq <= S.snapshot_seq` (`0` if none). Every receipt with `snapshot_seq < S.snapshot_seq` is lifted across any intervening rescales via `apply_rescale(score, factor_fp)` (failing if it cannot be lifted) and must satisfy `leaf.stored_score >= lifted_receipt_score`. On the federation path, every hub-share with a sharechain timestamp must also commit a fresh snapshot: every miner receipt older than 10 minutes before the hub-share's timestamp must have `receipt.snapshot_seq < share.snapshot_seq` (closing frozen snapshots), and no receipt older than 2 minutes before the hub-share may sit more than `JOBS_KEPT = 8` snapshots ahead of `share.snapshot_seq`. A receipt is also post-dated if it is more than 5 minutes ahead of the committing hub-share's Bitcoin header time, or (for uncommitted receipts) more than 5 minutes ahead of the auditor clock; if the auditor clock itself trails the newest hub-share by more than 5 minutes, that live check is `not_judged` instead (R4, Amendment 59).
2. **Share counted correctly:** Every receipt signature verifies under `HubKeys::key_at(path, receipt.snapshot_seq)`, `d_fp_after > 0`, `unix_ms` is no more than 24 h past the earlier of the hub's signed timestamp and the auditor's clock, `d_fp_after` never rises within one `scale_gen`, and consecutive receipts differ by `credit = floor((w << 64) / d_fp_after)` within `credit_tolerance_ppm` (the first receipt served is checked only for under-credit because retention prunes older receipts). Every Arrangement 2 `AccountReceipt` also verifies (BIP-340 signature under hub keys, `miner_npub`, valid `local_target`, PoW `share_hash <= from_compact(local_target)`, and clock slack). When a local accepted-share count is supplied, the auditor deduplicates receipts by `share_hash` across **both** paths plus `AccountReceipt`s and applies one of three modes (Amendment 63/ADR-0009): `--accepted n` is a **live** lower bound only (`receipts >= n`; excess is explicitly unchecked because the audit may run while shares are in flight); `--accepted n@to` or `n@from..to` is **timestamped range** mode, waiting for the receipt watermark to pass `to + 60 s` and judging the counter interval with 60 s clock slack and bounded in-flight excess `(4 + n / 200).min(32)`; and `--accepted-exact n` is **exact** equality for a drained worker after its share submission has stopped. A counter older than available retention is `not_judged` where the mode cannot prove it; a local count is not by itself signed third-party evidence.
3. **Snapshot is public (and non-equivocating):**
   - *Federation path:* `TaggedHash("hubledger/root", header)` must match the root committed in the hub-share on the sharechain (proven via `/hubshare/:share` or `/hubshares/proofs`), or in the hub's standalone block coinbase (`OP_RETURN "HBR1" || root`, checked via `/window/:block`). A block `/window` labels `upstream` is excluded from federation only if the hub's signed upstream header for that `seq` hashes to the coinbase's root.
   - *Upstream path:* Every kept snapshot listed by `/snapshots?path=upstream` has a kind `38381` event signed by `key_at(upstream, seq)` whose header hashes to the signed root (and to any upstream block coinbase committing it). Snapshots eligible for hourly pruning that return `410 gone` mid-audit are counted in `snapshots_pruned_meanwhile` rather than failing (Amendment 35).
   - *Relay equivocation (Amendment 21):* If any configured Nostr relay holds a hub-signed kind `38381` header for `(path, seq)`, it must equal the header the hub's API serves.
4. **Merkle inclusion:** The leaf's `miner_npub` must equal the miner's id, its encoding must fit `header.version`, and the Merkle path from `leaf.hash()` must reach `header.tree_root`.
5. **Paid as committed:** Every paying snapshot's leaf must commit the miner's bound `payout_script` and (in v2) the miner's donation rate (or at most the first-seen hub default if unset). Per block, shares sharing the same `(snapshot_seq, paid_on_chain)` group are aggregated identically to `Engine::begin_payout` (Amendments 30 & 47). On-chain non-coinbase payments to the bound script (regardless of txid, so BIP-125 RBF fee bumps verify transparently) must cover all matured federation ledger dues (excluding dues paid directly in the block coinbase via `paid_on_chain`, and excluding coinbase outputs from chain receipts) plus all past-due upstream FPPS obligations (matured after `1 + min(settle_days, max_settle_days)` days + `min(interval_days, max_interval_days)` + `grace_blocks`), within `min(first_seen_min_sats, served_min_sats, max_unpaid_sats)`. Block maturity waits at most `min(coinbase_maturity, 100)` blocks + `grace_blocks`. `GET /miner/:miner` payout records also carry `obligations: [{path, id, sats}]`, where `id = TaggedHash("hashbridge/obligation/1", npub || path || settled_before)`; the same obligation id confirmed in two different transactions is a double-settlement failure (Amendments 62–63, cheat `double_settle`).
6. **Listed as committed (ADR-006 F1, federation only):** For every hub-share carrying a payee list, if the miner's bound script is one of the five standard payee-list types (P2PKH, P2SH, P2WPKH, P2WSH, P2TR), the list must credit the miner's script with at least `floor(2^32 * score * (10000 - b_i) * (10000 - fee_bps) / (total * 10^8))` parts, unless the list is full (`max_payees` entries, 16 or as the miner's copy of the parameter file says) and every listed entry is at least as large.
7. **Work conservation (ADR-006 F2, two-sided, federation only):** Across committed snapshots visible on hub-shares (lifting `total_stored` across rescale generations via published `Rescale` factors, failing if any factor is missing or uses `factor_fp >= 2^32`, pinning `alpha_fp` (a decimal string in `(0, 2^64)`; anything else served fails and is not kept) and `rescale_log2_threshold <= 32` on first sight, and cross-checking every header's `d_at_snapshot` against same-`scale_gen` miner receipts), excluding stretches split by `/federation/fallbacks` (failing if any sharechain hub-share commits a declared fallback snapshot), the hub's proven hub-shares (on-chain plus refused/orphaned shares proved via `/hubshares` + `/hubshares/proofs` meeting each local bracket's easiest target) must lie within integer `U512` compound-Poisson bounds (`2%` systematic margin + `5.5σ` tail):
   - Lower bound (catches `phantom_miner`): `w_prov >= 0.98 * lo - 5.5 * sqrt(var_lo)`.
   - Upper bound (catches federation work receipted as upstream): `w_prov <= 1.02 * hi + 5.5 * sqrt(var_hi) + 2 * w_span_max`.
   - **Scoring-v2 clock/score intersection (Amendment 63):** between adjacent signed headers, Rule 7 checks that `cum_work_quanta` and total work do not regress, that `work_carry < q_work`, that the clock's decay is compatible with signed rescales (a missing needed rescale is `not_judged`), and that the whole work quantum count is compatible with the threshold crossings. It derives one interval from signed work/decay and another from stored-score deltas, then intersects them as `[max(lo_work, lo_score), min(hi_work, hi_score)]`; a disjoint interval is a failure. Disjoint score bounds across a generation change also fail, and clock state narrows, never widens, the score bracket.
   - **Coverage grading:** judged spans must account for all but at most 2% of the unverified upper bound. Then Rule 7 passes with a note identifying excluded fallbacks / unverified bounds. Otherwise it is `not_judged` (neither `ok` nor a rule failure) with `rule7_severity`: `critical` when there is no judged work or the unverified lower bound overwhelms judged work, `warning` for unknown rescale bounds or >10% unverified, and `incomplete` otherwise. Exit code 3 applies whenever a rule is `not_judged`.
8. **Upstream terms (ADR-006 U1):** The kind `1383` chain served by `/upstream/terms` must verify under the hub's keys, carry the miner's `chain` tag, number monotonically from `1` with unbroken `prev` ids, have strictly rising `effective_from` (v1 effective `>= created_at`, later versions `>= created_at + 86400`), name `fpps` / `hb-fpps-1` and valid split parameters, extend the chain previously saved in `[rules] state_file` / `terms_file` without backdating any newly appearing version more than 600 s before the prior read, cover every upstream receipt (none before v1), and match the versions cited in `/upstream/days/:miner`. Once a hub has been seen serving an upstream path or terms, returning `404` fails Rule 8 (and Rules 5/10).
9. **Upstream obligation by work (ADR-006 U2):** For every settled UTC day after the receipt-retention cutoff, recompute `hb-fpps-1` from the miner's upstream receipts and the chain alone (`getblockheader` + `getblockstats` or verified Esplora coinbase). The recomputed net due per `(day, terms_seq)` must not exceed the hub's figure in `/upstream/days/:miner` or the sum of its ledger entries. Recomputed dues are saved in `state_file` (`upstream_dues`) so Rule 5 continues enforcing them even after receipt retention deletes that day's receipts.
10. **The split (ADR-006 U3, federation audit when `split` is set):** For each **finished** UTC day (`auditor_clock > day_end`; the in-progress day is reported as not yet judged, Amendment 44) within receipt retention, after excluding receipts inside `/upstream/outages` merged with the miner's Arrangement 2 `account_outages` up to at most `[rules] max_outage_secs_per_day` (`21,600 s` = 6 h/day, earliest outage time first, `hubledger::outage`), compare `p = W_up / (W_up + W_fed)` (where `W_up` sums Arrangement 1 upstream receipts and Arrangement 2 `AccountReceipt`s) against the target `s` (declared percent, or `10000 - f_bps` recomputed from the node's `/share_headers` and the hub's terms). Current routing uses **`hb-auto-2`** with day `t - 2` once that day is final at midnight; historical `hb-auto-1` rows and fixture vectors remain verifiable. A day with ≥ 500 receipts whose deviation is no more than one quantum beyond the `2%` daily bound is `not_judged` (inconclusive), as is the newest 30 judged days with ≥ 15,000 total receipts one quantum beyond the `0.5%` monthly bound; larger deviations fail, as do arrangement mismatches (Arrangement 1 receipts or wrong `account_id` when `[miner] account` is set, or any `AccountReceipt` when unset) (ADR-0008).
11. **Account delivery (ADR-006 U4, Amendment 53, when `[miner] account` is set):**
    - *(11a — exact cryptographic & statistical check):* Every `AccountReceipt` must carry a valid `pool_target` (`meets_pool_target().is_some()`, per-receipt sanity ceiling `4,096x` of `local_target`, with each day's non-outage work-weighted average `var_sum <= 64 * Σ w_local^2`), match `account_id = pool_account_id(primary_pool_in_force, account)`, set `sent = true` iff `meets_pool_target() == Some(true)`, and match paged `/upstream/accounts/:miner/pool_shares` in both directions with valid pool verdicts, matching `account_id` and `target`, bounded non-accepted verdict fraction (`<= 5% + 5σ` both across the aggregate window and per finished UTC day), and two-sided `W_sent` vs `W_acct` consistency on finished days (per-day summary totals must equal listed accepted shares).
    - *(11b — two-sided pool statement bound):* When `[miner.account] pool_days_file` (JSON/TOML mapping **UTC** `"YYYY-MM-DD"` to either `{ "work": <u128>, "shares": <u64> }` — recommended for the tightest variance bound — or bare `<accepted_work_u128>`) is supplied, for each finished UTC day present in the file: when `"shares"` (`> 0`) is supplied and non-outage `W_acct > 0`, the day's work-weighted mean signed pool weight (`var_sum / W_acct`) must lie within `[w_pool_actual / 4, 4 * w_pool_actual]` (exact integer cross-multiplication) and both upper and lower `5σ` variance terms derive strictly from the pool's `(work, shares)` figure; when only bare `work` is supplied and `W_acct > 0`, days whose hub-signed `pool_target` ratio exceeds `4x` (`var_sum > 4 * Σ w_local^2`) with `5σ >= W_acct / 2` fail as unjudgeable; and both the hub's signed `accepted_pool_work` must not exceed `pool_work + 5% + 5σ` AND `pool_work` must not fall below `W_acct(day) - (5% + 5σ)` (integer `U256` math). Without `pool_days_file`, (11b) is reported as not checked and Rule 10 notes that Arrangement 2 split verification rests on `AccountReceipt`s alone.

12. **Mode B eHash (Amendment 54, when `/hub` publishes `ehash`):**
    - *(12a)* Every issuance `GET /ehash/:miner` lists carries the miner's own NIP-98 event (kind `27235`, signed by the miner, `POST` to `/ehash/blind`) whose `payload` tag is the SHA-256 of the listed body, which names exactly the issuance's keyset and outputs (its `issuance_id` recomputed); the ledger parts debited sum to the outputs.
    - *(12b)* Every signature, as `POST /ehash/v1/restore` returns it, matches the listing and carries a NUT-12 DLEQ proof valid against the key `GET /ehash/v1/keys/:id` publishes for its amount, the keyset id recomputed (NUT-02 v2) from those keys.
    - *(12c)* Every output of the miner's appears in its keyset's public `issued` list; each keyset's `issued` and `spent` lists sum to the counters `/ehash/liabilities` signs; the eHash account balance equals issued less burned; the outstanding is within `max_outstanding_sats`; and no counter ran backwards nor any keyset's `keys_hash` changed since `[rules] state_file` last saw it.
    - *(12d)* With `[miner] ehash_wallet_file`, each redemption has a receipt signed by the hub for its inputs (`redeem_id`), script, sats and queue time, and once the hub's distribution interval and `grace_blocks` have passed, a confirmed output of at least its sats to its script (each output counted once); a signed answer in `pending_redeems` promising less also fails.
    - Rule 5 counts a Mode B miner's issuances that pass (12a) and (12b) as received, excludes outputs (12d) counted, and waits the hub's `hold_days` (at most `[rules] max_ehash_hold_days`, default 14, at most 30; the lowest value seen is pinned) before counting a block's due.

```mermaid
sequenceDiagram
    participant U as Auditor (miner side)
    participant H as Hub API
    participant N as Node REST API (:46884)
    participant B as bitcoind / Esplora
    participant R as Nostr Relays
    U->>H: GET /hub, /key/rotations, /network, /federation/fallbacks
    U->>R: fetch kind 1382 rotations & kind 38381 headers
    Note over U: verify key chain (HubKeys), check hidden rotations & federation_id
    U->>H: GET /receipts/{miner}?path=federation & ?path=upstream
    Note over U: Rule 2: verify sigs, w/D, monotonicity, parity across both paths
    U->>N: GET /shares, /share_headers (sharechain windows & split=auto)
    U->>H: GET /ledger/{seq}, /proof/{seq}/{miner}, /hubshares, POST /hubshares/proofs
    Note over U: Rules 1, 3, 4, 6, 7: inclusion, relay equivocation, payee lists, 2-sided work conservation
    U->>H: GET /upstream/terms, /upstream/days/{miner}, /upstream/outages
    U->>B: blocks, headers, getblockstats (or verified Esplora headers + merkle-proof)
    Note over U: Rules 5, 8, 9, 10: chain payments vs fed+FPPS dues, terms chain, hb-fpps-1, finished-day split
    alt any rule fails or hub_fault
        U->>R: publish kind 1381 evidence (if configured)
        Note over U: POST webhook & exit 2 (exit 1 for auditor/network errors)
    end
```

*Rendered legacy sequence: `diagrams/sequence-audit.png` (this inline Mermaid reflects Rules 1–10, Node REST API, key rotations, and upstream verification; Rules 11 and 12 are not drawn).*

**Auditor state pinning, key rotation, Esplora verification, and exit codes (Amendments 22, 23, 39):**

- **State pinning (`[rules] state_file`, format v2):** Stores `{version: 2, scan, audit}` with exclusive locking (`{file}.lock` via `flock`) and atomic temp-file replacement. Pins the hub's first-seen `fee_bps`, `donation_bps`, `tolerance_sats`, `interval_s`, longest `receipts_retention_days`, `terms_read`, `upstream_seen_ms`, and recomputed `upstream_dues`. A hub raising its fee or payout minimum later fails Rule 5. Use `auditor forget [--scan]` to clear pinned state deliberately after an operator-announced change.
- **Hub key rotation (kind `1382`):** Old key signs a rotation naming `new_pubkey`, `effective_seq` (federation), `effective_seq_upstream` (upstream), and `chain`; new key signs a confirmation referencing it (`["e", id]`). `HubKeys::key_at(path, seq)` resolves the signing key for every historical receipt, rescale, and header. Auditors anchor on any key in the chain and stop if relays hold a confirmed rotation the hub's API omits.
- **Esplora source (`[sources.esplora]`):** For community-hub miners without a local Bitcoin node. Rebuilds every block header from `/blocks/:h` and checks its hash, `prev_hash` linkage, chain PoW limit, mainnet/signet 2016-block retarget rules (no more than `4x` easier per period after `[sources.esplora] anchor_height`/`anchor_hash` or prior scan block), full block Merkle root with duplicate-txid rejection (CVE-2012-2459), and coinbase `/tx/:txid/merkle-proof`. Off mainnet, Esplora is marked trusted in the report because signet BIP-325 signatures are not verified and testnet4/regtest permit min-difficulty blocks.
- **Exit codes:** Exit `0` = all judged rules pass. Exit `3` = nothing failed, but at least one rule was `not_judged` (for example, Rule 7 when declared fallbacks excluded credited work). Exit `2` = a rule failed **or** `hub_fault` (hub stopped the audit: bad/missing signature, non-advancing pagination, > 64 MiB or non-JSON body, > 600 s of HTTP 429, or a panic on hub data; posts `{hub_npub, miner_npub, path, checked_ms, hub_fault}` to webhook). Exit `1` = auditor-side error (bad config, 401/403 auth mismatch, 5xx/unreachable hub, source failure).

## 7. Payout layer

### Federation coinbase payouts (ADR-004, ADR-006, TDR 05, Amendments 5, 10, 31, 37)

1. **Window weights:** Over the `120,960`-share window (skipping `6,048` shares from the tip), each main-chain share earns `10 * d` (where `d = p2pool_difficulty(share_target)`), plus `1 * d_u` nephew bonus per included uncle; each uncle earns `9 * d_u`. Each share or uncle splits its weight `W` across its payee list: payee *i* receives `floor(W * part_i / 2^32)`, and the share's fallback script receives `W - sum(floor(W * part_i / 2^32))`. Contributions are tracked per `(script, fallback)` pair.
2. **No federation-level donation cut (ADR-004):** Shares commit no global donation output in the coinbase header. Instead, each hub includes the project script directly in its per-share payee list (step 4 below) or pays it from its ledger when folded.
3. **Dust fold & output cap (TDR 05 §3, Amendment 59):** Compute first-pass amounts `floor(reward * w_s / sum(w))` across scripts sorted ascending by address string (`Address::from_script(script, network)` — base58check for P2PKH/P2SH, lowercase bech32/bech32m for witness programs). Fold any *payee-only* script (never a fallback script of any share in the window) whose amount is `< dust_sats` (`10,000` mainnet, `546` test networks) back into its contributing fallback scripts, and while more than `max_outputs` (`500`) scripts remain fold the smallest remaining payee-only script (ties by script bytes) to its fallbacks. Repeat until no payee-only script is below dust and the count fits, then recompute once over the remaining scripts. If the non-foldable fallback outputs alone still exceed `max_outputs`, cap them by dropping the smallest `(amount, script)` outputs and redistribute proportionally. Assign any integer rounding remainder to the last output.
4. **Hub payee-list derivation (TDR 05 §4, Audit Rule 6):** From a v2 snapshot with leaves `(script_i, score_i, b_i)`, total `T`, hub `fee_bps`, and project script `P`:
   ```text
   part_i = floor(2^32 * score_i * (10000 - b_i) * (10000 - fee_bps) / (T * 10^8))
   part_P = floor(2^32 * sum(score_i * b_i) / (T * 10^4))
   ```
   Only the five standard script types (P2PKH, P2SH, P2WPKH, P2WSH, P2TR) are eligible; non-standard scripts stay on the hub's fallback and ledger. Identical scripts are merged by summing parts, sorted descending by `part` (ties by script bytes), truncated to `max_payees`, and re-sorted ascending by script bytes for consensus encoding.
5. **Hub ledger split for folded amounts & rounding (`hubledger::due`, Amendment 5 & 10):** A hub-share's gross value `V_s` is its whole share of the block reward (not just the hub's fallback output). For each leaf in `s`'s snapshot:
   - If the leaf's script appeared in `s`'s payee list **and** the block coinbase paid that script (`paid_on_chain`), the miner was paid directly on-chain and the hub does **not** credit the ledger again. (Per-share integer flooring of `payee_weight` leaves at most 1 weight unit per payee per share with the hub — negligible at ASIC hashrates, Amendment 31.)
   - Otherwise (dropped past `max_payees`, folded below `dust_sats`, or non-standard script), the hub credits the miner's Mode A ledger balance:
     ```text
     gross_i    = floor(V_s * score_i * (10000 - b_i) / (total * 10000))
     donation_i = floor(V_s * score_i / total) - gross_i
     fee_i      = floor(gross_i * fee_bps / 10000)
     net_i      = gross_i - fee_i
     ```
     `donation_i` is credited to the hub's project account unless the project script was paid on-chain. Per block decision, the engine aggregates credits into one `ledger_entries` row per `(account, kind, block_hash)` (Amendment 30).

### Upstream FPPS obligations (`hb-fpps-1`, Amendment 19)

Under arrangement 1 (the built mode, opt-in on mainnet under B11), the hub mines into its own account at its upstream FPPS pool(s) and owes miners a deterministic daily FPPS obligation for every accepted upstream share, regardless of what the pool pays:

- **Day block set:** For UTC day `t` (`[t * 86400, (t + 1) * 86400)`), scan main-chain blocks from the first height with `mediantime >= start - 7200` to the first height `hi` with `mediantime >= end`, keeping blocks whose header `time` is in `[start, end)`. Day `t` is **final** once `hi` exists.
- **Rate (`R_t`, `T_t`):** `R_t = floor(sum(subsidy + totalfee) / n)` from `getblockstats`, and `T_t` is the hardest target (`min from_compact(bits)`) among the day's blocks (`source = "day"`). A day with no blocks inherits the previous day's rate (`source = "previous"`), except the first day (the UTC day terms v1 took effect), which uses the newest block dated before `end` (`source = "tip"`).
- **Per-miner obligation:** Grouping a miner's upstream receipts in day `t` by the terms version in force at each receipt's `unix_ms`, with total weight `W = sum(share_weight(local_target))` and using the **primary pool's** `pool_fee_bps` regardless of backup failovers (Amendment 43):
  ```text
  V   = floor(W * T_t * R_t * (10000 - pool_fee_bps) / (2^16 * T_1 * 10000))   // 512-bit integer
  due = miner_due(V, 1, 1, b_m, 0, hub_fee_bps)   // donation = V - gross, fee, net
  ```
  where `b_m` is the miner's donation rate committed in the closing upstream snapshot of day `t` (else terms `donation_bps`).
- **Settlement:** Once day `t` is final and `settle_days` (default `1`, max `7`) have elapsed after day `t` closes, the hub writes `upstream_rates`, `upstream_days`, and `ledger_entries` (`path = 'upstream'`, `period_day = t`) atomically. Pool payouts arriving at `[upstream] payout_address` (non-coinbase outputs) are recorded in `upstream_payments` and reconciled cumulatively in `GET /upstream/statements`.
- **Arrangement 2 (`allow_miner_accounts`, Amendment 53):** Opt-in hubs publishing `arrangements = [1, 2]` allow miners to pass `upstream=<pool_user>` (exact ASCII case, validated by `valid_pool_user`, rejecting Bitcoin addresses) on SV1 passwords or SV2 `?options`. Each active `pool_user` runs an isolated session to the **primary** pool (SV2 with no `HBR1` root or plain SV1 `AgentMode::Off`, never touching the hub's Arrangement 1 link or failing over to backups). Shares emit signed `AccountReceipt`s (no ledger credit, no hub fee, no FPPS obligation); account outages route immediately to the federation (no solo window) and are audited under Rules 2, 10, and 11.

**Arrangement 1 exposure guardrails (B11, Amendment 62).** Mainnet refuses `[upstream]` unless the operator offers either Arrangement 1 (`allow_operator_fpps = true` with a positive `max_unsettled_sats`) or Arrangement 2 (`allow_miner_accounts = true`); arrangement 1 is off by default there even though terms continue to name `[1, 2]` when both are published, and `/hub` `upstream.exposure.operator_fpps` reports what is actually offered. Off mainnet, an unset limit leaves B11's stops disabled. With `max_unsettled_sats`, the hub values unsettled work conservatively (5/4 of the highest rate of the last 7 settled days, or `reserve_rate_cap_sats_per_eh` when set), and refuses to sign an upstream receipt while that value plus obligations and `fee_reserve_sats` exceeds spendable wallet funds, while unsettled work exceeds the configured cap, while realized pool shortfall exceeds `max_realized_shortfall_sats`, or while pools accept under 95% of 24 h of work. Stops route immediately to federation and appear in `/upstream/outages` (Rules 9/10 treat them as outages), ending below 80% of the limits. A share awaiting a pool answer counts neither sent nor accepted until answered/timed out; work that cannot be valued is refused, never taken for free. `hb-hub upstream-reset` clears per-miner pool-target luck state for a fresh judgment; an unbacked/stale configuration does not silently re-enable arrangement 1.

### Hub → miner payout modes

| Mode | Status | Mechanism | Custody boundary |
| --- | --- | --- | --- |
| **A — Direct batched** | **Built** | Single Mode A balance across folded federation dust + settled upstream FPPS. Paid in batched transactions once balance ≥ `distribution_min_sats` (default 50,000) or after `distribution_interval_days` (default 7, above `dust_sats = 1,000`). Uses `bitcoind` raw-tx wallet (`createrawtransaction` + `fundrawtransaction` with `lockUnspents` + `signrawtransactionwithwallet`) or BDK descriptor wallet (`[wallet] descriptor_file`, plaintext, `HBENC1`-encrypted, or watch-only with `psbt_dir`). | Folded sub-dust + upstream FPPS until distribution; pre-broadcast `synchronous = FULL` persistence; B9 1,000-sat anchor with one distribution in flight; BIP-125 RBF fee bumps + 6-block `payment_watch`; multi-tx chunking (`max_outputs_per_tx <= 2,500`); UTXO consolidation (≤ 500 largest coins/tx to change addresses, never `payout_address`) on `TooManyInputs` (Amendments 45, 47, 62). |
| **B — eHash (Cashu)** | Experimental (Amendment 54) | `[ehash] enabled` with `HB_EXPERIMENTAL_EHASH=1`: a miner bound `["mode", "B"]` mints its settled balance as blind-signed eHash (unit `sat`, one keyset per UTC day, NUT-12 DLEQ) at `POST /ehash/blind` (NIP-98 over the body), swaps and checks it at `/ehash/v1/*`, and redeems it on chain from the next distribution (`POST /ehash/redeem-onchain`). A balance left unminted `hold_days` (≤ 14) is paid by Mode A. Disabled, `/ehash/*` returns `501 mode_disabled`. | Custodial, unbacked IOUs of one hub, capped by `max_outstanding_sats`; public issued/spent lists and `/ehash/liabilities` audited by Rule 12; real funds pending legal review (Phase 3.4 / 3.8). |
| **C — Share sale** | Deferred | Forward sale of sharechain shares via LN atomic swaps. | Trustless; Phase 4. |

**Mode A fee bumping, multi-transaction batching, encrypted descriptors, watch-only signing, and payment anchor (Amendments 47, 62, SQLite schema v16):**

- **BIP-125 RBF fee bumping:** Every distribution, coin merge, and cold sweep signals replaceability (`nSequence = 0xfffffffd`: `replaceable` in `createrawtransaction`/`fundrawtransaction` and BDK's `ENABLE_RBF_NO_LOCKTIME`). Each signed candidate is written to `tx_candidates (origin, seq, raw, feerate_sat_vb, fee_sats, created_height)` with `synchronous = FULL` before broadcast. At each new tip, any unconfirmed payment whose newest candidate has waited `[wallet] rbf_after_blocks` (default `6`) blocks is replaced at `rbf_step_bps` (default `2,500`, at least `+1 sat/vB` rounded up, capped at `max_feerate_sat_vb` default `500`, computed in saturating integer milli-sat/vB via `chain::rbf_next_feerate`), paying at least the replaced transaction's fee plus `1 sat/vB` of its own vsize (BIP-125 rule 4, `chain::pays_for_replacement`). The replacement spends the same inputs and pays every miner output to the satoshi, funding the extra fee strictly from hub change or additional confirmed hub coins (never reducing miner payouts and never routing change to `payout_address`), verified before broadcast (`Store::put_bump`, metric `hb_rbf_bumps_total`). A failed bump releases only its newly added coins (`ChainBackend::release_bump`), never coins still spent by the earlier candidate. A transaction whose change is spent by a later recorded payment (`descendantcount` on Core) is not bumped directly; bumping the leaf pulls the ancestor package in.
- **Output-order-independent confirmation & 6-block reorg surveillance (`payment_watch`):** On every new tip (not just new height, so equal-height reorgs are detected), the hub inspects every candidate in `tx_candidates` (`ChainBackend::payment_status`) before re-broadcasting so whichever transaction confirms is adopted as the payment (`Store::confirm_payment`), updating `distributions`, `distribution_outputs` (matched independently per `(script, amount)` via `chain::match_vouts`, resilient to `bitcoind` reordering outputs), payout `ledger_entries`, and `wallet_txs` to the confirmed txid, and dropping superseded `wallet_psbts`. Confirmed payments remain in `payment_watch` until `PAYMENT_FINALITY` (`6`) blocks deep: a reorg confirming a different candidate re-keys to that candidate, whereas a reorg confirming none reverts the payment to unconfirmed under its origin txid for re-broadcast/bumping and alerts. A payment is marked `replaced` (external spend alert) only when **every** recorded candidate is conflicted.
- **Multi-transaction batching and anchor serialization (`max_outputs_per_tx`, B9):** `[wallet] max_outputs_per_tx` (default `2,000`, range `1..=2,500`) splits larger distribution plans into separately recorded distributions. Each pays the next only after the prior distribution spends and recreates `S_anchor`, so only one distribution is in flight at a time; this replaces the old 24-transaction anchor-less round. A chunk failing to sign stops the current round cleanly while earlier chunks remain paid and `/health` reports the paused chunk.
- **Encrypted descriptor files (`HBENC1`):** `[wallet] descriptor_file` may be sealed (`hub_api::walletcrypt`) using header `"HBENC1\n"`, a KDF byte, PBKDF2-HMAC-SHA256 iteration count, 16-byte salt, and 12-byte nonce authenticated as AAD under ChaCha20-Poly1305: keyed either by `[wallet] descriptor_key_file` (32 raw bytes or 64 hex digits, refused if group/world-readable, 1 round) or `[wallet] descriptor_passphrase_env` (600,000 rounds written, `< 200,000` refused). Managed via `hb-hub encrypt-wallet` and `hb-hub new-wallet --key-file`; plaintext descriptors, seeds, and PBKDF2 intermediates live in `Zeroizing` buffers and private files are written atomically (`<path>.tmp`, synced, renamed).
- **Watch-only external PSBT signing (`psbt_dir`):** Configuring `[wallet] psbt_dir` enables watch-only public descriptors (`hb-hub new-wallet --watch-only-out`; public descriptors are refused when `psbt_dir` is unset). Every unsigned distribution (`distributions.status = 'psbt'`), merge, sweep, or fee bump is persisted in `wallet_psbts` with its inputs held before atomically writing `<psbt_dir>/<kind>-<txid>.psbt` (re-written if missing; at most one pending PSBT at a time). An offline signer (`hb-hub sign-psbt`) returns `<kind>-<txid>.signed.psbt` or `<kind>-<txid>.raw` (answers `> 32 MiB` are refused unread). The hub verifies exact unsigned-transaction byte equality, checks every P2WPKH input signature (`SIGHASH_ALL`) against its spent coin, finalizes against its own recorded unsigned transaction, and checks the final txid, inputs, and outputs before persisting (`Store::finish_psbt`, `synchronous = FULL`) and broadcasting; mismatched answers are renamed `.rejected` and alerted while the PSBT stays pending. Schema v13 adds `tx_candidates`, `wallet_psbts`, `payment_watch`, and `distributions.status = 'psbt'` (rebuilding `distributions` in place inside one upgrade transaction; older binaries refuse schema 13).

**Payment anchor & forensic reconciliation (B9, Amendment 62):**

- Every distribution spends `S_anchor = 1,000 sats` at the wallet's `Internal, 0` address and recreates it at output 0, whether the payer is Bitcoin Core, BDK, or a watch-only PSBT. The first `anchor_init` pays nobody outside the wallet and must be 6 blocks final before distributions. A deposit to the anchor address is not an anchor: lineage must come from the recorded chain, so two restored databases cannot both pay with the same coin. The anchor is neither a miner payout nor counted by Rule 5.
- `spend_journal` is a hash-chained record written before each signed transaction leaves, with `kind`, origin/candidate txids, anchor in/out, and SHA-256 of the signed bytes; `spend_allocations` records the `(miner, path, obligation_id, sats)` it settles, and `account_settled` commits the running per-account settled amount. `[wallet] witness_file`, when set, appends the same records on a volume not restored with the database; a write failure stops payments.
- At startup and each new tip (including equal-height reorgs), the hub checks wallet spends against SQLite. An unknown spend, an anchor spend the database does not know, or an adopted/replaced payment freezes payment and snapshot/job issuance until `hb-hub reconcile` resolves it. Reconcile adopts only spends 6 blocks deep (`--adopt`), can `--ignore-operator-spend`, `--void-conflicted`, `--snapshot-seq`, and supports `--dry-run` against a read-only DB and wallet copy.
- Replacements do not credit obligations back speculatively: a replacement not in the DB freezes; a hub-written external-signer PSBT is recognized as its own. Bumps preserve the anchor, while merges and sweeps leave it alone. A cold sweep leaves matured/unsettled reserves and fees intact.

**Payout-script bindings (Amendments 12, 40):** Address miners bind automatically on their first accepted share. Nostr miners publish kind `38380` events (via relays or `POST /binding`), subject to strict bounds: ≤ 4,096 bytes JSON, ≤ 16 tags, empty `content`, `created_at <= now + 600 s`, standard script (P2PKH/P2SH/P2WPKH/P2WSH/P2TR) matching `addr`, ≤ 6 bindings/hour/key, at most 5,000 unworked keys (30-day retention, oldest by hub clock evicted when full), 30-day alias hold after release, and `payout_change_delay_blocks` (default 144; refused while hub has no tip).

**Opt-out project donation:** Default `100 bps` (1%), opt-out to `0` per hub (`[identity] donation_bps`) or per miner (binding `donation_bps` tag). Only charged when `project_address` is configured. Receiving entity (maintainer multisig vs non-profit/fiscal sponsor) is a pre-mainnet governance decision.

## 8. Miner experience

**Zero-setup onboarding (3 fields, ADR-006 §6):**

- **URL:** `stratum+tcp://<hub>:3333`
- **Username:** `<bitcoin_segwit_address>[.worker]` (P2WPKH, P2WSH, or P2TR)
- **Password:** `x` (hub default, typically `split=auto`), or `split=<0..100>`, `split=auto`, `path=federation`, `path=upstream` (comma/semicolon/space separated; `d=` ignored; conflicting splits and `upstream=` refused).

**Optional Nostr onboarding (`hb-miner init`):** Generates an `nsec`/`npub`, registers an optional short alias (`3–24` chars `[a-z0-9-]`, unique per hub, first-come; aliases that parse as Bitcoin addresses are refused), sets a payout address and optional `donation_bps` override, publishes kind `38380`, and prints the Stratum line plus a ready-to-run `auditor.toml` (`p2pool_api`, `grace_blocks`, `from_height`, `publish = false`).

**Two deployment shapes:**

| Shape | Who runs node & hub | Templates | Custody | Fits |
| --- | --- | --- | --- | --- |
| Self-hosted hub | The miner (`bitcoind` + `hb-hub` + `hashbridge-node`) | Miner's own | None (hub pays itself) | Farms, operators, ≥ ~100 TH/s |
| Community hub | An operator; miners run `auditor` (with own `bitcoind` or Esplora) | Hub's node (published policy) | Zero above dust on federation; bounded for folded dust & upstream arrangement 1 | Bitaxe-scale miners; anyone not running a node |

**Dashboard & Web UI (`/ui/`):** Embedded directly into `hb-hub` (compiled assets in `web/`) and served with strict CSP (`default-src 'self'; connect-src 'self'; frame-ancestors 'none'` on `index.html` to protect in-memory `nsec` sessions). Every signed JSON response is verified in the browser (`web/hb.js`) against the hub's BIP-340 signature before rendering, while unsigned `/health` is labeled as unauthenticated runtime health. An isolated, login-free `/ui/federation.html` page (served with `connect-src 'self' https: http:` and no `nsec` input) allows comparing public federation status across peer hubs via public read CORS on `/hub`, `/network`, `/split/auto`, and `/health`. Private miner pages (`/miner/:miner`, `/upstream/days/:miner`) require NIP-98 authentication (`Authorization: Nostr <base64 kind-27235>`), bound to the hub via `?hub=<key>` (or matching `public_base_url`/loopback origin), unless the miner is an address miner or opted into `["public", "true"]`.

| Panel / View | Shows | Source |
| --- | --- | --- |
| Workers | Per worker: online status, last share time, estimated 5m/1h/24h hashrates (summed across paths + `by_path`), accepted/stale/rejected, best diff, active `path`, `split`, `switches`, `work_today` per path | `GET /miner/:miner` |
| Earnings & Payouts | Stored & real score per path, `share_of_hub_ppm`, pending Mode A balance (`by_path`, `by_block`), confirmed payout txids (display byte order) + `vout` + `confirmed_height`, daily FPPS statements | `GET /miner/:miner`, `GET /upstream/days/:miner`, `GET /upstream/statements` |
| Split & Federation | Live `split=auto` `f_bps`/`upstream_bps`, active upstream pool & vetted/custom label, expected time to next federation block (never smoothed as daily income), recent outages & fallbacks | `GET /hub`, `GET /split/auto`, `GET /upstream/pools`, `GET /federation/fallbacks` |
| Audit | Signature verification, receipt parity, key rotation status, Rules 1–12 results from `auditor` CLI | `web/hb.js` + `auditor` |
| Operator Ops | Prometheus `/metrics` + Grafana dashboard + alert rules (`docker/monitoring/`) | `GET /metrics`, `GET /health` |

## 9. Protocol and message definitions

| Interface | Transport | Owner | Status |
| --- | --- | --- | --- |
| ASIC ↔ Hub Stratum ingress | Stratum V1 JSON-RPC over TCP (`protocol = "sv1"`) or native Noise-encrypted Stratum V2 binary (`protocol = "sv2"`, Amendment 52) | `hub-api::stratum` / `hub-api::sv2_ingress` | Built; single `split` port or per-path ports, SV1 and SV2 coexist |
| Hub ↔ `hashbridge-node` | TCP/Unix, 4-byte BE length + CBOR `{v: 3, id, msg}` (`MAX_FRAME = 4 MiB`) + Read REST API (`:46884`) | `fed-sidecar::node_ipc` / `hashbridge-node` | Built; Hub IPC v3 pinned in `fixtures/node-ipc-v3.txt` (IPC v1 kept only for in-process devnet sim) |
| Hub ↔ Upstream SV2 Pool & JDS | Noise-encrypted Stratum V2 binary (Mining + Job Declaration) | `sv2-link` (SRI v1.12.0 / sv2-apps v0.8.0) | Built; full-template JDC with primary + up to 8 backups |
| Node ↔ Federation peers | libp2p sharechain P2P | `hashbridge-node` | Built; isolated by `genesis_share_hash` |
| Hub ↔ Miner / Auditor / Relays | HTTPS signed JSON API (v1) + NIP-01 Nostr WebSockets | `hub-api::api`, `hub-api::relay`, `auditor` | Built; OpenAPI in `docs/openapi.yaml`, NIP draft in `docs/nip-draft.md` |

**Hub ↔ Node IPC v3 (`fed_sidecar::node_ipc`, Amendments 9, 10, 13):**

The node owns the federation block template. Every frame is `u32_be(len) || cbor(Envelope { v: 3, id: u64, msg })` (refusing frames > 4 MiB or `v != 3`). Binary values travel as lowercase hex:

```rust
enum Msg { // #[serde(tag = "type")]
    // hub -> node
    Hello        { token: String, payout_address: String, agent: String },
    SetRoot      { snapshot_seq: u32, root: String, payees: Vec<IpcPayee> }, // IpcPayee { script: hex, part: u32 }
    Submit       { job_id: String, extranonce2: String, ntime: String, nonce: String, version: String },

    // node -> hub
    Welcome      { extranonce1: String, extranonce2_size: u8, version_mask: u32, network: String, genesis: String },
    Work         { job_id: String, prevhash: String, coinb1: String, coinb2: String, merkle_branch: Vec<String>,
                   version: String, nbits: String, ntime: String, clean: bool, share_bits: u32, snapshot_seq: u32 },
    SubmitResult { job_id: String, hash: String, share: bool, block: bool, reason: Option<String> },
    Error        { message: String },
}
```

- `SetRoot.payees` is the snapshot's sorted standard-script payee list (TDR 05 §4). The node validates it before committing it to `Work`.
- `Work` always names the `snapshot_seq` its coinbase commits; work without a root sent by the hub is refused.
- `SubmitResult.share` is `true` only after the sharechain accepts the share (not merely when queued).
- *(Note: The in-process devnet simulator retains IPC v1 `fed_sidecar::ipc` with `TemplateUpdate`, `CoinbaseSpec { template_id, outputs, commitment, federation_target }`, `HubShareFound`, `BlockSubmitted`, `FederationParams`, `HubShareAck`, `SnapshotReferenced`, `WindowPayout`, `PeerBlockFound`, where `PaidShare` includes `paid_on_chain: Vec<Vec<u8>>`.)*

**Hub HTTP API (summary; full field contracts in `docs/03 - Reference Schemas.md` and `docs/openapi.yaml`):**

Every JSON response except `/health`, `/metrics`, `/ui/*`, and errors is wrapped in a signed `Envelope { hub_npub, api_version: 1, signed_at_ms, body, sig }` where `sig` is BIP-340 Schnorr over `TaggedHash("hubledger/api", canonical_json(body) || signed_at_ms_le64)`. Rate-limited per IPv4 or IPv6 `/64` (respecting `[api] trusted_proxies` `X-Forwarded-For`), returning `429` with `Retry-After: 1`. Request bodies capped at 64 KiB (`POST /binding` at 16 KiB wire / 4 KiB JSON event).

- **Hub & network metadata:** `GET /hub`, `GET /key/rotations`, `GET /network`, `GET /health` (unsigned), `GET /metrics`, `GET /ui/*`
- **Ledger & proofs:** `GET /ledger/:seq?path=`, `GET /snapshots?path=&after=&limit=`, `GET /proof/:seq/:miner?path=`, `GET /receipts/:miner?path=&since=&limit=`, `GET /rescales?path=`
- **Federation verification:** `GET /window/:block`, `GET /hubshare/:share`, `GET /hubshares?from_seq=&to_seq=&after=&offset=`, `POST /hubshares/proofs` (≤ 500 shares), `GET /federation/fallbacks`
- **Upstream & split:** `GET /upstream/terms`, `GET /upstream/days/:miner?from=&to=` (NIP-98), `GET /upstream/statements?from=&to=`, `GET /upstream/outages?from=&to=`, `GET /upstream/pools?from=&to=`, `GET /split/auto?from=&to=`
- **Miner & bindings:** `GET /miner/:miner?path=` (NIP-98 unless public/address miner), `POST /binding`
- **eHash (Mode B, Amendment 54; `501 mode_disabled` unless enabled):** `GET /ehash/v1/{info,keys,keys/:id,keysets}`, `POST /ehash/v1/{swap,checkstate,restore}`, `POST /ehash/blind` (NIP-98 with `payload`), `POST /ehash/redeem-onchain`, `GET /ehash/redeem/:id`, `GET /ehash/:miner` (NIP-98), `GET /ehash/liabilities`, `GET /ehash/keysets/:id/{issued,spent}?after=&limit=`

**Read-only node gateway (V6, Amendment 63):** Federated TLS installs expose exactly five GET/HEAD routes under `/node/` by default: `/node/health`, `/node/chain_info`, `/node/shares`, `/node/share_headers`, and `/node/share`. Caddy on the private audit network forwards them to `node-audit:46884` with `/node` stripped, overwrites `X-Forwarded-For` with the real peer, and strips client Authorization/Proxy-Authorization; every other `/node*` path returns 404. The node's `[api] trusted_proxies` names only Caddy's private address (`10.233.248.2/32` in Compose) so per-client rate limits survive the proxy. The five read routes are public and unauthenticated; `auth_user` + salted HMAC `auth_token` protect the node's admin routes, which are not proxied by Caddy. `/hub` advertises the gateway as `p2pool_api: "<public_base_url>/node"` when enabled. `scripts/hub-up.sh --no-node-api` disables it.

**Nostr events (7 kinds; details in `docs/03 - Reference Schemas.md` and `docs/nip-draft.md`):**

- `38380` — Payout binding (miner, addressable, `d = hub_pubkey | "any"`)
- `38381` — Snapshot header (hub, addressable, `d = <path>:<seq>`)
- `38382` — Hub announcement (hub, addressable, `d = "hub"`)
- `1380` — Rescale (hub, regular)
- `1381` — Evidence (auditor/miner, regular)
- `1382` — Key rotation + confirmation pair (hub old key + new key, regular)
- `1383` — Upstream terms hash chain (hub, regular)

## 10. Threat model and failure modes

The design converts every hub-side cheat into a signed, publishable contradiction and bounds custody to folded sub-dust outputs plus arrangement-1 upstream FPPS obligations between settlement and distribution. All `CheatFlags` implemented in `hub_api::config::CheatFlags` are verified caught by their named rules in `crates/harness/tests/`.

| Threat / Cheat | Actor | Mitigation in this spec | Residual |
| --- | --- | --- | --- |
| Drop shares (`drop_share`) or withhold receipts (`withhold_receipt`) | Hub | Receipts + Rule 1 + Rule 2 receipt parity across both paths | Miner who never checks receipt parity |
| Undercount shares (`undercount`) | Hub | Rule 2 exact integer `w / D_fp` check on `d_fp_after` | None |
| Underpay (`underpay`), substitute payout script (`substitute_script`), or inflate donation rate (`wrong_rate`) | Hub | v2 committed leaf `(script, score, donation_bps)` + Rule 5 + `state_file` fee/minimum pinning | Reputational; folded dust + 1 distribution period of upstream FPPS at risk |
| Omit or underweight miner in payee list (`short_list`), or take a non-zero coinbase finder's cut | Hub | Rule 6 (F1) recomputes deterministic payee list from committed snapshot; share-header `donation*`/`fee*` finder cuts are consensus-forbidden (`0` bps) on the HashBridge sharechain (`hashbridge-node` `291ca61e`), rejected by `p2pool::attribute` (`UnaccountedSats`), and fail Rule 6 if mined by the hub (Amendment 55) | Rounding remainder (≤ 1 weight unit per share) |
| Credit fake/phantom miners to dilute real miners (`phantom_miner`) or declare federation snapshots as fallbacks (`fake_fallback`) | Hub | Rule 7 (F2) two-sided compound-Poisson work conservation (pairwise `lo`/`hi`, `2% + 5.5σ`, bracketed off-chain weights, Amendment 55), scoring-v2 work/score interval intersection, coverage-severity grading, and sharechain check against `/federation/fallbacks` | Statistical: `2% + 5.5/√λ` of federation work per audited span (`~57%` at `λ = 100` hub-shares/day, `~19%` at `λ = 1,000` over a two-week window for a 1% hub, `~9%` at `λ = 6,000`/month, `~5%` at `λ = 30,000`, approaching `2%` for large hubs); incomplete coverage is explicitly `not_judged` with severity |
| Serve stale/forged headers (`stale_proof`) or equivocate between API and relays (`equivocate_header`) | Hub | Rule 3 checks sharechain/coinbase commitment + kind-`38381` relay comparison | None if at least one honest relay saw the original header |
| Shortchange FPPS (`fpps_short`), backdate or rush terms (`late_terms`), or hide upstream path | Hub | Rules 8 & 9 (`hb-fpps-1` recomputed from chain, 24 h delay, `state_file` pinning of terms, `upstream_seen_ms`, `upstream_dues`) | None beyond 24 h notice before leaving |
| Skew miner's split (`skew_split`) or invent upstream outages (`fake_outage`) | Hub | Rule 10 (U3) checks finished UTC days (`±2%` daily / `±0.5%` 30-day) with 6 h/day outage exclusion cap (`max_outage_secs_per_day = 21600`) | Statistical on tiny share counts; ≤ 6 h/day outage cap |
| Stall/stop audits (unsigned answers, endless paging, >64 MiB bodies, 429 flood) | Hub | Auditor treats as `hub_fault` -> exit code `2` + webhook alert (Amendment 39) | None |
| Fraudulent Esplora server | Explorer | Header rebuild, PoW + retarget checks, configured/prior anchor, CVE-2012-2459 duplicate-txid rejection, coinbase Merkle proof | Off-mainnet chains trusted; miner can switch to own `bitcoind` |
| Vardiff credit inflation or duplicate-share replay | Miner | One difficulty per header space (no in-place rise); dedupe against live jobs + SQLite `shares`/`receipts` before state change; `ntime` clamped to acceptor | None |
| Stratum / API / binding DoS | Anyone | Stratum session/IP/worker caps + idle eviction + 16 KiB line cap; API rate limit (`trusted_proxies`, IPv6 `/64`), 64 KiB body cap, second query-only SQLite reader; kind `38380` bounded (4 KiB, ≤16 tags, 6/hr/key, 5,000 unworked cap) | Standard network-layer DDoS |
| Hub key compromise | Attacker | Hot signing key separated from wallet/payout address; payout-script change delayed (`144` blocks); key rotation via kind `1382` (relays checked for hidden rotations) | Stolen hot key can sign false history until rotated |
| Block withholding / invalid block | Hub | Withholder forfeits own window share; peers validate share PoW, payee lists, and coinbase outputs | Same as any PPLNS pool |
| Eclipse / Sybil on sharechain | Network attacker | Pinned peers (`dial_peers`), persistent `node_key_file`, PoW-gated shares, per-peer rate limits | Keep at least one out-of-band peer |

**Operational failure modes (non-attacks):**

- **`hashbridge-node` down or silent (≥ 3 refreshes / 90 s):** Hub drops to standalone GBT mining, logs the stretch in `federation_fallbacks` so Rule 7 remains clean, and resumes federation work automatically when `Work` returns.
- **Upstream SV2 pool down or refusing jobs:** Hub fails over to the next `[[upstream.backup]]` after `failover_secs` (60 s), runs full non-committing `DeclareMiningJob` + `SetCustomMiningJob` primary probes every 60 s, and performs make-before-break zero-outage failback after `failback_secs` (300 s) with exponential flap backoff (doubling up to 6 h on standby/rapid failure; Amendment 48). If no pool accepts jobs, the upstream path mines solo for `outage_solo_secs` (600 s), then **every port** (including upstream-only ports) routes to the federation until a pool accepts jobs again.
- **Sharechain or Bitcoin reorg:** `ShareIndex` heals reorgs of any depth; `fedwatch` tracks `maturity + 1` Bitcoin block hashes and re-attributes paid federated blocks whenever the sharechain changes under them (or the last day's 500 blocks after restart), posting delta ledger entries. Confirmed Mode A payments stay in `payment_watch` for 6 confirmations so reorgs re-key or revert them cleanly (Amendment 47).
- **Hub or `bitcoind` crash during payout or share submission:** `[storage] synchronous = "full"` (with group-commit batching) ensures acknowledged receipts survive power loss (Amendment 46). Runtime `ChainBackend` RPCs, block submission, wallet follow/bump/watch, and SV2 declarations run off the engine lock (B13). A found block is queued in persistent `pending_blocks` before submission (superseding the earlier in-memory-only retry), downstream waits at most 500 ms, and restart resumes from the table (ADR-0010/Amendment 62). Distributions, BIP-125 fee bumps, BDK sweeps, UTXO consolidations, and watch-only PSBTs are written to SQLite with `synchronous = FULL` before broadcast, resent on every new tip, and fee-bumped after `rbf_after_blocks` until confirmed (`follow_distributions`; Amendment 47). A poisoned engine mutex exits `hb-hub` with code `70` so Compose restarts it cleanly.
- **SQLite write failure:** Fail-stop — `/health` reports `ok: false`, and the hub stops issuing jobs, accepting shares, and signing distributions.

## 11. Bootstrapping and variance plan

Until federation hashrate reaches ~1–2 EH/s, federation blocks arrive too infrequently for miners with ongoing power bills. Hubs therefore route work dynamically between the federation and an SV2 Job Declaration upstream pool **on one Stratum port (`path = "split"`, SV1 or SV2 ingress)**, keeping block templates local to the hub's own `bitcoind` on both paths (ADR-006 §5, TDR 06, TDR 06a, TDR 06b).

**Per-worker split routing (Amendments 17, 63):**

- Each connection's first worker fixes its split via its password (`split=<0..100>`, `split=auto`, `path=federation` = 0%, `path=upstream` = 100%, or `x` for `[split] default`). Only a job actually sent on a path reserves its work; reservations expire on refresh or disconnect. A signed Nostr binding pins the common daily miner/account scope on its first accepted share; address-only workers without one are isolated by declared split (schema v18).
- Routing balances **accepted share weight** since `00:00 UTC` (excluding work credited during the first 6 h/day of upstream outages): on each job refresh, a session serves upstream when `W_up * 10000 < s_bps * (W_up + W_fed)` across the connection's workers, staying on the current path on ties, and never re-sending a job id already sent on that path (Amendments 42, 63).

**`split=auto` (`hb-auto-2`, ADR-0008, Amendment 63):**

Replaces fixed per-stage ratios with a continuous, auditable daily formula recomputed from the sharechain's main-chain shares of UTC day `t - 2` (via node `/share_headers`, available when both `[upstream]` and `[sidecar] api_url` are configured). The two-day lag ensures the source day is final before it affects routing. Historical `hb-auto-1` rows and vectors retain their old `t - 1` formula and verification:

1. **Day's shares & finality:** For routing day `t`, read source day `t - 2`. Scan heights from the first with sharechain `MTP(h) >= start - 7200` to the first `hi` with `MTP(hi) >= end` (`MTP_WINDOW = 11` over each share's consensus-ordered `time`), keeping shares dated in `[start, end)`. The source day is final once `share_tip >= hi + 10` (`FINAL_DEPTH = 10`).
2. **Bitcoin-target outlier filter:** Compute median Bitcoin target `M` of the day's dated shares (sorted, index `len / 2`). Drop shares with `T_btc > 4 * M` or `4 * T_btc < M` (`BTC_TARGET_SPAN = 4`) so an unchecked regtest-bits share cannot skew `f` while allowing legitimate 4× Bitcoin retargets.
3. **512-bit integer formula:**
   ```text
   r_i   = floor(T_btc,i * 2^64 / max(T_share,i, 1))
   m     = floor(sum(r_i) / n)
   raw   = floor(2,592,000 * m * 10000 / (share_interval_s * target_blocks_per_month * 2^64))
   f_bps = clamp(raw, floor_bps, 10000)         // empty day -> floor_bps
   s_bps = 10000 - f_bps                        // upstream fraction
   ```
   Defaults (published in kind-`1383` upstream terms): `share_interval_s = 10`, `target_blocks_per_month = 10`, `floor_bps = 1000` (10% minimum federation). **Pending behavior:** until today's `hb-auto-2` value is computed (just after `00:00 UTC`, while the source day is not final, or during a share-chain read failure), `Engine::auto_today` routes at `floor_bps` and reports `status: "pending"`; it adopts `10000 - f_t` once the value is stored in `split_auto`. There is no short-lived `t - 1` fallback. The computation runs off the engine lock and is discarded if the day changes meanwhile.

**How `split=auto` moves through growth stages** (default `target = 10` blocks/month, `floor = 10%`, ~1 ZH/s network):

| Stage | Federation hashrate | Mean time between fed blocks | `split=auto` federation share `f` | Variance tool |
| --- | --- | --- | --- | --- |
| 0 — Proof | < 100 PH/s | > 2 months | 10% (floor) | SV2 JD FPPS upstream (primary + backups) |
| 1 — Early | 100 PH/s – 1 EH/s | 2 months → 6 days | 10% → ~40% | SV2 JD upstream; optional share sales later |
| 2 — Viable | 1 – 2.3 EH/s | 6 days → 3 days | ~40% → 100% | Federation primary, upstream tapering off |
| 3 — Target | ≥ 2.3 EH/s (≥ 10 blk/mo) | ≤ 3 days | 100% federation | 14-day PPLNS window alone |

**SV2 Job Declaration full-template client, job-declaring probes, and make-before-break failback (TDR 06a, TDR 06b, Amendments 18, 43, 48):**

- `sv2-link` connects directly to `[upstream] pool` (Mining, `REQUIRES_WORK_SELECTION` + version rolling, extended channel with `min_extranonce_size = 8`) and `jds` (`DECLARE_TX_DATA`), verifying both Noise certificates against `authority_pubkey` (base58check v1).
- Declares full `bitcoind` templates (`DeclareMiningJob`, answering `ProvideMissingTransactions`), then `SetCustomMiningJob` immediately with coinbase scriptSig ending in extranonce (`BIP34(height) || PUSH("/hashbridge/") || PUSH(N) || extranonce`) and optional `OP_RETURN "HBR1" || upstream_root` (`commit_root = true`). Queued shares/solutions flush before any new-tip custom job set.
- Supports up to 8 `[[upstream.backup]]` pools tried in order (`failover_secs = 60`, `failback_secs = 300`, `outage_solo_secs = 600`), with `pools/<chain>.toml` compiled in to label pools `vetted` (exact match on mining URL, JDS URL, and authority key) or `custom` (informs logs, `config-check`, `/upstream/pools`, UI, and auditor; never gates).
- **Non-committing full job-declaring primary probes (Amendment 48):** While mining on a backup, `probe_loop` does not stop at Noise handshake and channel open: after obtaining its first token, it reads a fresh `Template` off the engine lock (`Engine::chain_backend`), builds a non-committing `JobSet` (`root = None`), sends `DeclareMiningJob` and `SetCustomMiningJob`, and waits (bounded by `declare_timeout + custom_job_timeout`, redeclaring once on channel change) for `Event::JobActive` before closing the probe session—rejecting primaries whose JDS or `bitcoind` is wedged (`stale-chain-tip`, `invalid-mining-job-token`).
- **Make-before-break zero-outage primary failback (Amendment 48):** Once primary probes pass for `failback_secs` (or the current backoff `Probe::wait_ms`) and a new Bitcoin tip arrives (`upstream_failback_due`), the backup session keeps mining uninterrupted while `run_standby` opens a standby primary session, freezes an upstream snapshot (`upstream_standby_prepare`), declares, and waits (`wait_job_active`, bounded by `declare_timeout + custom_job_timeout`) for the primary's first committed custom job to activate (`Event::JobActive`). Only upon activation (with unchanged channel extranonce/outputs and an unmoved `cached_tip`) does `Engine::upstream_failback_cutover` atomically cut `Engine` over to the primary session, close the backup `upstream_pool_periods` row and open the primary row at the exact same timestamp (zero `upstream_outages` gap), publish the new primary `JobNotify`, drain remaining backup outbox shares/solutions (`upstream_finish_backup_out`), and close the old backup `Sv2Handle`. Post-cutover regular shares on superseded backup jobs are rejected as `Stale` (`sv2_superseded`), while late block-level shares still submit to `bitcoind` first and attribute `pool_shares.pool` from `Sv2Job::pool`. Standby failures before activation leave the backup uninterrupted and double `Probe::wait_ms` from `failback_secs` up to `FAILBACK_MAX_WAIT_MS` (6 h, generation-gated against stale in-flight probes), and a post-cutover failover within the rapid-flap detection window `FAILBACK_FLAP_MS` (1 h) likewise doubles the next failback wait up to `FAILBACK_MAX_WAIT_MS` (resetting after `FAILBACK_RESET_MS`, 24 h); fail-stopped hubs (`storage_error`) skip probing and failback.
- **Stratum V1 pools (Amendment 50):** A pool with `protocol = "sv1"` (primary or backup, alone or mixed with SV2 pools) is mined through `sv1-link`: `mining.configure` (BIP 310), `subscribe`, `authorize` (`user_identity`, the secret `password`), and with `agent = "auto"` (default) or `"btcagent"` the `btcpool` `agent.get_capabilities` probe for `0x7F` binary submissions, falling back to plain SV1 under `auto`. The pool's jobs are issued as upstream jobs (`pool_template`, an upstream snapshot frozen first; no root reaches the pool's coinbase), miners filling the pool's extranonce2 with their 4-byte extranonce1 (a recycled 16-bit slot, the `btcagent` session id) and 4-byte extranonce2. Shares meeting the pool's (or a `btcagent` session's) target go to the pool before local accounting; block-level shares are the pool's to submit. A session with no job, or whose jobs stay behind the hub's tip, for `declare_timeout_secs + custom_job_timeout_secs` ends, and `failover_secs` later the hub moves on; the SV1 primary is probed for a fresh job and failed back to make-before-break. `hb-fpps-1`, `hb-auto-2` and rules 1 to 10 retain their protocol semantics on SV1; historical `hb-auto-1` verification remains for old rows.
- **Upstream payout arrangements (ADR-006 §5.3):** Arrangement 1 (hub account, `hb-fpps-1` daily FPPS) is **built**, and is opt-in with B11 exposure limits on mainnet; Arrangement 2 (per-miner pool account via `upstream=<pool_user>`, `allow_miner_accounts`) is **built** and opt-in (Amendment 53, Rule 11); PPLNS pass-through is deferred; Arrangement 3 (per-channel direct pool payout) depends on upstream pool adoption.

## 12. Build plan

```mermaid
flowchart LR
    P0["Phase 0 · Complete<br/>Code reading TDRs 00-02<br/>ADR-004 payout · ADR-006 fork"]
    P1["Phase 1 · Complete<br/>hubledger · SQLite v18 · API<br/>Auditor Rules 1-12 · BDK/RBF · UI · Relays"]
    P2["Phase 2 · Complete<br/>hashbridge-node IPC v3 · payee lists<br/>SV2 JDC + make-before-break · FPPS · split=auto<br/>S21 + 2-hub chaos lab passing"]
    P3["Phase 3 · Pre-Mainnet Gates<br/>External security review · legal opinion<br/>Public Testnet4 (>=5 hubs, 1 block)<br/>Vetted SV2 pools · signed releases"]
    P4["Phase 4 · Mainnet Stage 0<br/>HB_ALLOW_MAINNET lift<br/>Live SV2 pools · Mode B/C optional"]
    P0 --> P1 --> P2 --> P3 --> P4
```

*Rendered legacy roadmap: `diagrams/build-roadmap.png` (this inline Mermaid reflects current post-MVP progress).*

**Implemented and verified (see `docs/implementation-status.md` for full evidence):**

- Zero-I/O `hubledger` (formats, v1/v2 snapshots with the scoring-v2 work-clock extension, Q64.64 scoring, `hb-fpps-1`, `hb-auto-2` with legacy `hb-auto-1` vectors, `outage`, `keyrot`, `nostr`), pinned across Rust, `fixtures/v1/`, Python `pyledger`, and JS `web/hb.js`.
- `hashbridge-node` P2Poolv2 fork with Hub IPC v3 (`fixtures/node-ipc-v3.txt`), ruleset-2 consensus parameters, payee lists (`fixtures/v1/payout-lists.json`), dust fold, output cap, multi-batch DAG header sync, PEX/DNS seeds, and authenticated/proxied read REST API (`:46884`).
- `hb-hub` with single-port SV1/SV2 split routing, one-difficulty-per-header-space, schema v19 `synchronous = "full"` group-commit batching and bounded time/row retention (Amendments 46, 63), `sv2-link` full-template JDC with SV1 upstream support, job-declaring probes and make-before-break failback, work-clock scoring, `hb-auto-2`, `fedwatch` reorg-safe attribution, B9 anchored spending/reconciliation, B11 FPPS exposure controls, pruned-node support, `bitcoind` raw-tx + BDK wallets with BIP-125 RBF fee bumping, 6-block `payment_watch`, multi-tx batching, UTXO consolidation, `HBENC1`, and watch-only `psbt_dir` signing (Amendments 47, 62), Nostr relays, key rotation, `/ui/`, and `scripts/hub-up.sh`.
- `auditor` Rules 1–12 including work-clock/score intersection, Rule 2 accepted-count modes, Rule 7 coverage grading, state pinning (`state_file` v2), Esplora PoW/anchor/merkle verification, all `CheatFlags` verified caught, coverage-guided `cargo-fuzz` targets in both repos, digest-pinned containers + lockstep release workflows, private signet end-to-end tests with an Antminer S21 (`split=auto` + SRI `pool_sv2:v0.8.0`), and two-hub chaos lab (`lab/two-hubs/chaos.sh`). The ruleset-1 public Testnet4 lab does **not** validate ruleset-2 defaults or the scoring-v2 extension.

**Remaining pre-mainnet gates (`docs/02 - Phase Plan.md`):**

- External security review of `hashbridge-pool` and `hashbridge-node` (Phase 3.7).
- Legal review of Mode A custody and Mode B eHash minting (Phase 3.8).
- Vetting production SV2 JD FPPS pools into `pools/<chain>.toml` (Phase 4.2; all shipped lists are currently empty).
- Public ruleset-2/scoring-v2 Testnet4 soak with ≥ 5 external operators and 1 end-to-end block drill after a new genesis ceremony (Phase 3.1, 3.2, 3.9), plus 72-hour 3-hub chaos soak and multi-ASIC 48-hour soak. The existing public ruleset-1 chain is legacy and does not cover current defaults.
- Lockstep signed release publication (`v0.2.0-rc1`+ via `RELEASING.md`, Phase 3.5): the release workflow verifies the exact tag, its version, and its tests before publishing. Mode B (experimental, Amendment 54) and Arrangement 2 (`allow_miner_accounts`, Amendment 53) are built and opt-in; Mode B for real funds waits on the legal review above.

## 13. Open questions and upstream dependencies

**Resolved in Phase 0 – MVP:**

- [x] **P2Poolv2 share header slot:** No free slot or wire version field exists; formats are isolated by `genesis_share_hash`. Resolved by ADR-006 (`hashbridge-node` fork committing `hub_ledger_root` and `payee_root`).
- [x] **Hydrapool & P2Poolv2 crates / IPC:** P2Poolv2's internal IPC had no wire format; Hydrapool v2.6.0 lacks score/decay PPLNS. Resolved by dropping Hydrapool and defining Hub IPC v3 (`fixtures/node-ipc-v3.txt`).
- [x] **Window size & uncle depth:** Confirmed P2Poolv2 v0.16.2 constants: `120,960` shares + `6,048` maturity skip, `uncle_depth = 3` (9/10 uncle, +1/10 nephew).
- [x] **P2Poolv2 license:** Re-licensed to `MIT OR Apache-2.0` at v0.15.3; `hashbridge-node` preserves `MIT OR Apache-2.0` with a strict license firewall from AGPL `hashbridge-pool`.
- [x] **SRI crates & SV2 JD client:** Role crates moved out of `stratum-mining/stratum`; `sv2-link` pins SRI stratum v1.12.0 / sv2-apps v0.8.0 (`MIT OR Apache-2.0`) directly in full-template mode.
- [x] **Bitcoin Core template source:** `bitcoind` 31.2 GBT with segwit witness commitment works on pruned nodes (`pruneheight` supported); Core amounts are parsed from decimal text, never via `f64`.
- [x] **Nostr event kinds:** Provisionally allocated `38380`–`38382` and `1380`–`1383` and documented in `docs/nip-draft.md`.

**Still open before mainnet:**

- [ ] **Vetted production SV2 JD upstreams:** Verify mainnet and Testnet4 pools (e.g., Braiins, DMND) against full-template JDS, `hb-fpps-1` payout parity over 7 days, and authenticated authority keys (`pools/README.md`).
- [ ] **External security review & public Testnet4 soak:** Complete independent audit of consensus/wallet/Stratum/auditor paths and public multi-operator Testnet4 testing before lifting `HB_ALLOW_MAINNET=1`.
- [ ] **Legal review:** Determine custody/money-transmission classification for Mode A community hubs and Mode B eHash mints across jurisdictions.
- [ ] **Donation receiving entity:** Finalise maintainer 2-of-3 multisig vs non-profit/fiscal sponsor and publish the mainnet `project_address` before launch.
- [ ] **Mode B for real funds & Arrangement 3 upstream:** Mode B is built as the hub's own mint (Amendment 54) and stays experimental until the legal review; Arrangement 2 is built (Amendment 53); evaluate per-channel pool payouts (Arrangement 3) with upstream operators.

## 14. Glossary

| Term | Meaning |
| --- | --- |
| Share (local share) | A block header submitted by a worker meeting its session's header-space difficulty. Receipted and scored by the hub; never leaves it unless it also meets a path's upstream/federation target. |
| Hub-share | A local federation share meeting the sharechain target (`share_bits`). Submitted over Hub IPC v3 to `hashbridge-node`, wrapped into a share block, and broadcast. |
| Share block | `hashbridge-node`'s sharechain unit: weak Bitcoin block + share header (committing `hub_ledger_root` and `payee_root`) + share body (holding the payee list). |
| Block | A share meeting Bitcoin's network target. Submitted to `bitcoind` first, then to the node (or JDS `PushSolution` + pool on SV2 custom jobs). |
| Local / federation / pool / Bitcoin target | Difficulty thresholds: session header-space local target; sharechain target (10 s ASERT, ceiling on federation credit); SV2 pool target (ceiling on upstream credit); Bitcoin network target. |
| Window | `120,960` confirmed shares (~14 days) after a `6,048`-share maturity skip (~16.8 h), whose weights (`10*d`, uncles `9*d_u`, nephew `+1*d_u`) determine each federated block's coinbase outputs. |
| Uncle / Orphan | An uncle is a late share referenced by a later main-chain share within `uncle_depth = 3` (earns 9/10; nephew gets +1/10). An orphan is unreferenced and unpaid. |
| Payee list / Fallback script | Up to `max_payees` (16) sorted standard `(script, part)` pairs (in `2^-32` units) carried in a share body so federated coinbases pay miners directly above `dust_sats`. The hub's `miner_bitcoin_address` is the fallback script receiving unallocated/folded weight. |
| `V_s` / `paid_on_chain` | A hub-share's full reward share in a federated block (`V_s`) and the subset of its listed scripts paid directly by the coinbase (`paid_on_chain`), which the hub does not double-credit in its ledger. |
| Snapshot / Epoch | A path's score table frozen on job refresh (`snapshot_seq`, version 1 = 117 B, version 2 = 118 B with per-leaf `donation_bps`, or 183 B with the scoring-v2 work-clock extension). A hub-share's *epoch* is the snapshot it committed. |
| Stored score / Real score / `D_fp` / `scale_gen` | HashBridge's Q64.64 integer PPLNS (`hubledger::scoring`): `stored_score` grows monotonically by `(w << 64) / D_fp`; scoring-v2 decays `D_fp` once per whole `q_work` work quantum while legacy ledgers retain their per-share decay; `scale_gen` increments on each rescale (`D_fp < 2^32`). |
| Receipt | Hub-signed 227-byte BIP-340 statement issued for every accepted share, carrying `path`, `local_target`, `snapshot_seq`, `scale_gen`, `d_fp_after`, `stored_score_after`, `total_stored_after`, and `unix_ms`. |
| Hub ledger root (`hub_ledger_root`) | `TaggedHash("hubledger/root", SnapshotHeader)` committed in coinbases and kind-`38381` events. |
| Address miner | A zero-setup miner connecting as `<segwit_address>[.worker]`, identified by `TaggedHash("hashbridge/address-miner", script)` and auto-bound on its first accepted share. |
| Binding | A miner-signed Nostr kind-`38380` event (or implicit address-miner row) tying a standard payout script, optional alias, `donation_bps`, and `public` flag to a miner id. |
| Path | Either `federation` (0) or `upstream` (1). Each path has its own score ledger, snapshot sequence, rescales, and receipts; a `split` Stratum port routes workers across both. |
| `hb-fpps-1` / `hb-auto-2` | Deterministic 512-bit integer formulas for daily upstream FPPS obligations (Rule 9) and daily `split=auto` federation fractions from sharechain day `t - 2` (Rule 10). `hb-auto-1` remains for historical rows and vectors. |
| Hub IPC v3 | 4-byte BE length + CBOR protocol (`Hello`, `Welcome`, `SetRoot`, `Work`, `Submit`, `SubmitResult`, `Error`) between `hb-hub` and `hashbridge-node`. |
| Vetted pool | An SV2 upstream pool whose mining URL, JDS URL, and authority pubkey match an entry compiled from `pools/<chain>.toml`; otherwise labelled `custom`. |
| Audit Rules 1–12 | Independent miner checks: (1) share recorded, (2) share counted & parity, (3) snapshot public & non-equivocating, (4) Merkle inclusion, (5) paid as committed, (6) payee list F1, (7) two-sided work conservation F2, (8) upstream terms U1, (9) FPPS obligation U2, (10) finished-day split U3, (11) account delivery U4, (12) Mode B eHash. |
| Mode A / B / C | Hub-to-miner payout modes: Mode A = direct batched on-chain tx (built); Mode B = Cashu eHash mint (experimental, Amendment 54); Mode C = forward share sales (Phase 4). |
| `networks/<chain>.toml` / `federation_id` | Federation launch parameters file and its hash `TaggedHash("hubledger/federation", canonical_json_without_seeds)`. |

## 15. References

- **In-repo normative & supporting docs:**
  - `docs/03 - Reference Schemas.md` — exact TOML configs, SQLite v13 DDL, 7 Nostr event kinds, and signed HTTP API contracts
  - `docs/implementation-status.md` — build inventory, stand-ins, and historical Amendments 1–48 + Phase 0 log
  - `docs/adr/0001`–`0010` — Architecture Decision Records (license, format v1, ADR-004 payout rule, ADR-006 `hashbridge-node` fork & two-path split, ADR-0007 rulesets/folding, ADR-0008/0009 audit edge cases, ADR-0010 found-block ordering)
  - `docs/tdr/00`–`06b` — Technical Design Reports (Phase 0 code reading, `hashbridge-node` map, TDR 05 payee lists, TDR 06/06a/06b SV2 upstream & backup pools)
  - `docs/openapi.yaml`, `docs/nip-draft.md`, `docs/operator.md`, `docs/miner-guide.md`, `pools/README.md`, `networks/README.md`, `RELEASING.md`
- **Upstream & ecosystem references:**
  - [P2Poolv2 repository](https://github.com/p2poolv2/p2poolv2) (`MIT OR Apache-2.0` since v0.15.3; `hashbridge-node` forks v0.16.2 `de1c1c73`) and [P2Poolv2 wiki](https://github.com/p2poolv2/p2poolv2/wiki)
  - [Stratum Reference Implementation (SRI)](https://github.com/stratum-mining) (`MIT OR Apache-2.0`; `sv2-link` pins stratum v1.12.0 / sv2-apps v0.8.0)
  - [Hashpool](https://github.com/vnprc/hashpool) and [Cashu Development Kit](https://github.com/cashubtc/cdk) (Mode B reference)
  - [Braidpool spec](https://github.com/braidpool/braidpool/blob/cd5c7d4b610c3894794766d83ee1991cf2a753b4/docs/braidpool_spec.md)
  - [Bitcoin Core](https://github.com/bitcoin/bitcoin) (31.2 GBT, pruned mode, raw-tx wallet RPCs) and [BDK (`bdk_wallet`)](https://bitcoindevkit.org/)
  - [NIP-01](https://github.com/nostr-protocol/nips/blob/master/01.md) & [NIP-98](https://github.com/nostr-protocol/nips/blob/master/98.md) (Nostr events & HTTP auth)
  - [BIP-340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki) (Schnorr signatures & tagged hashes)
