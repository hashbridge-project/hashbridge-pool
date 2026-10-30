# TDR 02: Hub internals (Hydrapool)

Phase plan workstream 0.5, first-issues ticket #6. Status: code reading only,
2026-10-28. Nothing was built or run. The signet lab (0.1) has to confirm the
runtime finding in section 0.

Checkouts (pins in [00-build.md](00-build.md)):
- **[H]**: Hydrapool v2.6.0 (`f7674e4a`).
- **[P12]**: P2Poolv2 v0.12.0 (`8eca024b`), the library [H] links. **Primary.**
- **[P16]**: P2Poolv2 v0.16.2 (`de1c1c73`).
- **[H21]/[P45]**: Hydrapool v2.1.5 / P2Poolv2 hydrapool.v0.4.5.

Hydrapool is a 630-line wrapper around `p2poolv2_lib` (TDR 00), so most
references point into P2Poolv2. `lib/` abbreviates `p2poolv2_lib/src/`.

## 0. Which accounting Hydrapool v2.6.0 actually runs

[P12] ships two PPLNS implementations and a selector, `build_payout_for_mode`
([P12] `lib/accounting/payout/mod.rs:38-54`):
- `PoolMode::P2poolv2` gives `sharechain_pplns::Payout`.
- `PoolMode::Hydrapool` gives `simple_pplns::payout::Payout::new(86_400)`.

P2Poolv2's own node calls the selector and passes the mode to the stratum
server ([P12] `p2poolv2_node/src/main.rs:210-211,269`).

**Hydrapool does neither:**
- It imports and constructs `sharechain_pplns::Payout` directly ([H] `src/main.rs:19,204`).
- Its `StratumServerBuilder` chain never calls `.mode(...)` ([H] `src/main.rs:245-265`), so the server takes `self.mode.unwrap_or_default()` = `PoolMode::P2poolv2` ([P12] `lib/stratum/server.rs:200`, [P12] `p2poolv2_config/src/lib.rs:70-74`).
- The `mode = "hydrapool"` line in its shipped config ([H] `config.toml:35-36`, "so we use pplns based on shares") therefore never reaches the stratum or payout path.

Read literally, a v2.6.0 binary behaves like this:
- It rejects shares below the ASERT pool target ([P12] `lib/stratum/message_handlers/submit.rs:135-150`).
- It turns the shares it accepts into blocks of a *local* sharechain ([P12] `lib/shares/handle_stratum_share.rs:50-109`).
- It pays from the sharechain window (the same rule as TDR 01 §4, in its v0.12 difficulty-window form).

The `share` column family that `hydrapool-pplns-accounting` enables stays empty.
This looks like a wiring gap in Hydrapool, not a design choice. It has not been
confirmed by running the binary. **Lab 0.1 must check it:** mine to a fresh
v2.6.0 instance and see whether `/pplns_shares` stays empty and low-difficulty
shares are rejected. Report it upstream if it is confirmed.

Both paths are described below. Path B (`simple_pplns`) is what Hydrapool is
meant to run.

## 1. PPLNS arithmetic

**There is no score-based PPLNS anywhere.** None of the five checkouts has a
decay `α = exp(−1/N)`, a global multiplier `D`, a `w/D` credit, or a rescale at
`D < 1e−20` or every 1e6 shares. A search for `1e-20`, `exp(-1` and `rescal`
finds nothing. The only exponential code is the vardiff helpers ([P12]
`lib/accounting/calc.rs:27-62`, used by `lib/stratum/difficulty_adjuster/mod.rs:23`).
Both implementations are plain PPLNS: sum difficulty from the newest share
backwards until a threshold is reached.

**Integer or float:** integer (u128) in [P12] and [P16]. [P45] / Hydrapool
v2.1.5 used f64: `accumulated_difficulty += share.difficulty as f64` and
`(sats as f64 * proportion).round()`, iterating an unsorted `HashMap`. So the
remainder landed on a non-deterministic address ([P45]
`lib/accounting/simple_pplns/payout.rs:94,215,225-226`).

Common to both paths ([P12] `lib/accounting/payout/payout_distribution.rs`):
- **Window threshold**, computed once per template ([P12] `lib/stratum/work/notify.rs:50-75`):
  `total_difficulty = network_target.difficulty(network) · (difficulty_multiplier as u128)`.
  `difficulty_multiplier` is an `f64` config value ([P12] `p2poolv2_config/src/lib.rs:118`, default 1.0 at [H] `config.toml:29`) **cast with `as u128`, which truncates**: 0.5 becomes 0 and 1.9 becomes 1.
- **Donation and fee** come first, `cut = total · bp / 10_000` truncated ([P12] `payout_distribution.rs:94-119`).
- **Per-address split**: sort by `address.to_string()`; `floor(total_sats · d / Σd)` each; the **last address gets the remainder** ([P12] `payout_distribution.rs:125-164`).
- **No output cap, no dust floor, no minimum payout**, and so nothing happens beyond a cap.
- **Output order**: donation, fee, miners, BIP141 witness commitment ([P12] `lib/stratum/work/coinbase.rs:153-154`).

**Path A, `sharechain_pplns`** (what v2.6.0 runs; [P12] `lib/accounting/payout/sharechain_pplns/`):
- Weight = `Target::from_compact(share.bits).difficulty(network)`, the ASERT pool target, not the hash's own difficulty ([P12] `lib/shares/share_block/mod.rs:142-144,167`).
- Uncle 9/10 and nephew +1/10 under ×10 scaling ([P12] `pplns_window.rs:42-50,356-373`).
- Walk newest-first until `accumulated ≥ total_difficulty · 10`, capped at 133,056 shares ([P12] `pplns_window.rs:37-40,286-298,624-632`).
- An empty window pays `bootstrap_address` ([P12] `payout.rs:79-102`).

**Path B, `simple_pplns`** (the intended Hydrapool mode; [P12] `lib/accounting/payout/simple_pplns/payout.rs`):
- **Weight-from-target**: the weight is `SimplePplnsShare.difficulty`, the miner's **session (vardiff) difficulty** at submit time ([P12] `lib/stratum/message_handlers/submit.rs:93,168-177`). It is a u64, not derived from the hash or a target.
- **[P12] credits shares below session difficulty.** The share is sent for storage at `submit.rs:182-194`, before the `truediff >= current_difficulty` test at `:199-200`. [P16] fixes this ([P16] `lib/stratum/message_handlers/submit.rs:162-166`).
- **Window**: read the `share` column family backwards from now in 86,400 s steps ([P12] `lib/accounting/payout/mod.rs:26`). Add `difficulty as u128` until `≥ total_difficulty`, counting the crossing share in full. Stop at the first empty step ([P12] `simple_pplns/payout.rs:93-145`). With the default 1-day TTL ([H] `config.toml:3-4`), the window is never longer than about two days, whatever the multiplier.
- **Empty window**: `*distribution = vec![bootstrap → total]` ([P12] `simple_pplns/payout.rs:55-59`). This **overwrites** the donation and fee outputs already pushed.

**Rescale trigger:** none (there is nothing to rescale).

## 2. Share DB

- **Engine**: RocksDB (0.24.0, [H] `Cargo.lock:3777-3778`), one database for the sharechain and the accounting log. Column families: [P12] `lib/store/column_families.rs:19-59`.
- **Accounting log**: the `share` column family. `Store::add_pplns_share` is a no-op unless `hydrapool-pplns-accounting` is set ([P12] `lib/store/pplns_shares.rs:28-49`).
- **Key**: 24 bytes big-endian, `n_time_µs(8) ‖ user_id(8) ‖ seq(8)` ([P12] `simple_pplns/mod.rs:74-80`, `pplns_shares.rs:45-47`).
  - `n_time` is the **server's wall clock**, not the miner's nTime (`submit.rs:156-159,173`).
  - `seq` is a snowflake id ([P12] `lib/utils/snowflake_simplified.rs:20-46`).
- **Value**: consensus-encoded `SimplePplnsShare { user_id: u64, difficulty: u64, n_time: u64, job_id, extranonce2, nonce }`, the last three as CompactSize strings ([P12] `simple_pplns/mod.rs:26-46,95-127`). The address is restored from the `user` column family on read. Shares whose user has no address are dropped silently ([P12] `pplns_shares.rs:106-130`). A read returns at most 100,000 shares ([P12] `pplns_shares.rs:25,94-97`).
- **Writes** go through one writer thread, `WriteCommand::AddPplnsShare { pplns_share, reply: oneshot }` over `std::sync::mpsc` ([P12] `lib/store/writer/mod.rs:124-128,157-158,247-251`).
- **Retention**: `prune_shares(ttl)` = `delete_range_cf` below `now − ttl` ([P12] `lib/store/prune_shares.rs:29-59`), run by Hydrapool's background task every `background_task_frequency_hours` ([H] `src/background_tasks.rs:34-68`, `config.toml:3-4`: 24 h, 1 day).
- **Duplicate rejection is in memory only.** `JobTracker.job_shares: DashMap<JobId, Vec<BlockHash>>` rejects a repeated header hash per job ([P12] `lib/stratum/work/tracker/mod.rs:64-73,157-169`, called at `submit.rs:110-119`). The check is lost when the job is cleaned up (`:137-155`) and on restart. The database key carries a unique `seq`, so the database never rejects a duplicate.

## 3. Stratum → controller IPC

**Internal to `p2poolv2_lib`, in-process tokio channels, no serialization.**
There is no CBOR, no framing, no Unix socket and no published crate.
`p2poolv2_lib` is a git-only crate (TDR 00).

- **Shares**: `handle_submit` sends an `Emission` on `mpsc::Sender<Emission>`.
  - Types: [P12] `lib/stratum/emission.rs:23,40-41`; capacity 1000, set by Hydrapool ([H] `src/main.rs:50,225-226`).
  - `Emission { pplns: SimplePplnsShare, header, blocktemplate: Arc<BlockTemplate>, share_commitment: Option<ShareCommitment>, coinbase_nsecs, template_merkle_branches, extranonce }` ([P12] `emission.rs:27-38`). It does not carry the coinbase transaction.
  - `EmissionWorker::run` receives it and calls `handle_stratum_share` ([P12] `lib/node/emission_worker.rs:71-101`, spawned at `lib/node/actor.rs:420-429`). That leads to `add_share_block` or `add_pplns_share` ([P12] `lib/shares/handle_stratum_share.rs:35-119`), and then to the writer.
- **Templates**: GBT poll (10 s), ZMQ or the organise worker sends `NotifyCmd` on an mpsc channel. `start_notify` builds one `PreparedNotifyParams` per command and publishes it on a `watch` channel. Every connection then derives its own miner job from it ([P12] `lib/stratum/work/notify.rs:123-221`, `gbt.rs:144-180`, `lib/stratum/server.rs:533-550`).
- [P16] splits the Hydrapool share path onto its own `mpsc::Sender<SimplePplnsShare>`. Its consumer, `PplnsShareWorker`, is "the only path into PPLNS share storage" ([P16] `lib/accounting/payout/simple_pplns/share_worker.rs:20-28`). `Emission` changes shape ([P16] `lib/stratum/emission.rs`).

## 4. Pre-accounting hook

There is no middleware or trait on share intake. `lib/middleware/mod.rs` is a
licence header only. The only pluggable trait is `PayoutDistribution`, on the
coinbase side ([P12] `payout_distribution.rs:36-91`). Candidate points:

1. **Without a fork, an emission relay in Hydrapool's `main.rs`.** Hydrapool
   owns both ends of the channel: `emissions_tx` goes to the stratum builder
   ([H] `src/main.rs:248`) and `emissions_rx` to `NodeHandle::new` (`:290`). A
   task between them sees every accepted share, strictly before
   `handle_stratum_share` and any store write. All `Emission` fields are `pub`,
   so it can sign a receipt over the header hash, user, difficulty and job, and
   then forward the share. The miner's OK is built after the send returns
   (`submit.rs:182` vs `:218-221`), so a bounded relay applies backpressure to
   the response but is not part of it.
2. **With a fork, in `handle_submit`** between building the share
   (`submit.rs:168-177`) and the send (`:182-194`). This is the only point where
   a receipt could go back in the stratum response. It is also where to add the
   missing session-difficulty check.
3. **With a fork, in `EmissionWorker::run`** before `handle_stratum_share`
   ([P12] `lib/node/emission_worker.rs:73-76`). It is equivalent to option 1.

**Coinbase injection** (spec §4 "inserts the federation coinbase and the
sharechain commitment supplied by the sidecar"):
- The split is computed once per `NotifyCmd` ([P12] `notify.rs:81-120,188-219`). That means every 10 s GBT poll, even when the template is unchanged, plus ZMQ blocks and `NewNotify`. It is never computed per share or per miner.
- *Outputs* can be injected without a fork. A custom `PayoutDistribution` boxed into `start_notify` ([H] `src/main.rs:208-217`) can return the sidecar's hub outputs, because each federation output is an `Address` (`OutputPair`, [P12] `lib/accounting/mod.rs:23-26`).
- *An extra `OP_RETURN`* cannot be injected that way. It has to go into `build_bitcoin_coinbase_transaction` ([P12] `lib/stratum/work/coinbase.rs:153-154`), which is `pub(crate)`. It must be identical for every miner on the template, or the coinb2 split breaks ([P12] `lib/stratum/work/prepared_notify.rs:273-278`), and the coinbase parsers must learn the new layout ([P12] `coinbase.rs:233-260`, `lib/stratum/work/tracker/parse_coinbase.rs`).
- **That is a library fork.** The scriptSig layout is `height | aux_flags | extranonce | push32(commitment) | push8(nsecs) | push(pool_signature)` ([P12] `coinbase.rs:139-151`). Its `pool_signature` is the same no-fork slot TDR 01 found, and here it is per-template, so it fits the hub's per-job-set root. [P16] already has the padded last-output commitment that a ledger-root output would copy ([P16] `lib/stratum/work/coinbase.rs:95-162`).

## 5. Observability surface

- **Prometheus** text is hand-built ([P12] `lib/accounting/stats/prom.rs:27-184`):
  - pool level: `shares_accepted_total`, `accepted_difficulty_total`, `shares_rejected_total`, `best_share`, `pool_difficulty`;
  - per user and worker: `user_shares_valid_total`, `worker_shares_valid_total`, `worker_last_share_at`;
  - `coinbase_output{index,address}` and `coinbase_total`, parsed from the latest job ([P12] `p2poolv2_api/src/api/server.rs:223-237`).
- **API** (axum, port 46884): behind auth are `/health`, `/metrics`, `/pplns_shares` (at most 100 per call), `/peers`, `/chain_info`, `/shares`, `/share`, `/dag` and others. `/ws`, `/dashboard` and `/static` are open ([P12] `p2poolv2_api/src/api/server.rs:105-141,309-349`).
- **Grafana**: three dashboards, `pool.json`, `users.json` and `users_private.json` ([H] `prometheus/grafana/dashboards/`). Prometheus scrapes `:46884/metrics` with basic auth ([H] `prometheus/prometheus.yml:13-30`).
- **HashDash**: no reference in either tree.

## Impact on v0.1

| # | Upstream fact | v0.1 today | Must v0.1 change? |
| --- | --- | --- | --- |
| 1 | No score-based PPLNS (no α, D or rescale) in Hydrapool or P2Poolv2 | `hubledger::scoring` (`crates/hubledger/src/scoring.rs:1-150`): Q64.64 `D_fp`, published `alpha_fp`, credit `(w<<64)/D_fp`, rescale below `2^threshold` | **No.** Keep it. Phase plan 1.2's "if Hydrapool already scores in integers, adopt its arithmetic and drop this" does not apply. Hydrapool's arithmetic is integer, but it is plain PPLNS over a pruned, wall-clock-keyed log. It has no monotone stored score for auditor rule 1 and no snapshot to commit. Amend spec §4 ("Score ledger … Published by P2Poolv2 as the Hydrapool accounting method; already in its code") and §6 ("P2Poolv2 recommends rescaling about every 1e6 shares or when `D < 1e−20`"): the method is HashBridge's own and the rescale rule is ours (`rescale_log2_threshold`). |
| 2 | Weight = session difficulty (u64), or pool-target difficulty in path A | `share_weight` = `floor(2^16 · diff1 / local_target)` (`crates/hubledger/src/target.rs:89-101`) | **No** for local scoring. Ours is exact on the target the share met, and committed on the receipt as `local_target`. The federation weight is a separate number (TDR 01 impact 5). |
| 3 | IPC is in-process tokio channels; no wire format exists to follow | `fed_sidecar::ipc`: length-prefixed CBOR, `IPC_VERSION = 1` (`crates/fed-sidecar/src/ipc.rs:13-150`) | **No.** Keep it as our own protocol. Amend spec §9 ("following P2Poolv2's stratum↔controller IPC") to say that it is HashBridge-defined. The sidecar must be a separate process anyway (TDR 01 impact 9), so a real socket protocol is needed, and upstream has none to reuse. |
| 4 | Duplicate check is per-job, in memory, lost on restart | `state.dedupe` keyed `job_id:version:ntime:nonce:en1en2` plus the share hash (`crates/hub-api/src/engine.rs:544-576`), persisted in the state file | **No.** v0.1 is stricter than upstream and matches spec §4. When Hydrapool's stratum is adopted (1.3), keep our dedupe set in the relay task, because the tracker alone is not enough. |
| 5 | The pre-accounting hook needs no fork (emission relay); the ledger-root output needs a lib fork (or the `pool_signature` slot) | v0.1's own engine credits the ledger and signs the receipt in one step, before snapshot or sidecar work (`crates/hub-api/src/engine.rs:700-753`) | **No change now.** For 1.3, recommend: run Hydrapool's stratum, vardiff and job tracker; put `hubledger` scoring and receipts in the emission relay; feed the sidecar's hub outputs through a custom `PayoutDistribution`; carry the root in `pool_signature` (no fork) or with a small `coinbase.rs` patch. Hydrapool's own PPLNS is unused on the federation path. |
| 6 | Hydrapool v2.6.0 appears to run sharechain mode despite `mode = "hydrapool"` | — | Confirm in lab 0.1. If it is confirmed, 1.3 cannot take "Hydrapool's PPLNS" as a known-good baseline for the standalone path, and an upstream bug report goes in the decision log. |
| 7 | [P12] credits shares below session difficulty | v0.1 credits only the target the hash meets (`engine.rs:568-573`) | **No.** If 1.3 adopts [P12]'s stratum, the relay must re-check the hash against the session target (or pin a fixed version). |
| 8 | Hydrapool links AGPL [P12]; the sidecar would use MIT/Apache [P16]; v0.12 and v0.16 share formats are incompatible | — | Two `p2poolv2_lib` versions in one deployment, in separate processes. Record it in ADR-001's consequences when 1.3 starts. |

### Verdict: scoring arithmetic (provisional item)

**Keep v0.1's integer Q64.64 scoring.** Upstream has nothing to adopt. Hydrapool
is integer PPLNS without decay or rescale, so the "adopter" branch of ticket #12
closes. The phase plan's 1.2 proposal becomes the spec, and §4 and §6 need
amending to stop attributing it to P2Poolv2.

### Verdict: IPC (provisional item)

**Internal and unpublished upstream**, so there is no format to conform to. v0.1's
length-prefixed CBOR `fed_sidecar::ipc` stands as a HashBridge-defined protocol.
Amend spec §9.
