# TDR 06: The upstream path: SV2 Job Declaration, the per-worker split, and checks U1 to U3

Date: 2026-10-31. Status: **draft**, input to ADR-006 build order step 5 (the
split, `split=auto`, U1 to U3, upstream arrangements 1 and 2) and phase plan
3.3 and 4.2. Facts about SRI, Bitcoin Core and pools were checked on
2026-10-31 against the sources in §9; nothing here was built or run.

## 1. What the hub has today

- **Formats carry the path.** `Receipt`, `SnapshotHeader` and `Rescale` have
  `path: u8` (0 federation, 1 upstream) inside the signed bytes
  (`hubledger::types`), and `hub_ledger_root` hashes it. `tools/pyledger`
  encodes both values; the fixtures use only 0 so far.
- **The store is keyed by path.** `ledger_state` has a row per path; `scores`,
  `snapshots`, `rescales`, `receipts`, `workers`, `window_payouts` and
  `ledger_entries` all have a `path` column (`hub_api::store`).
- **The engine is federation-only.** `HubState` holds one `ScoreLedger` and one
  snapshot sequence; `take_snapshot`, `account` and the rescale write
  `Path::Federation`; there is one job feed (`stratum::JobFeed`) that every
  session follows.
- **Everything upstream is refused.** `HubConfig::validate` rejects
  `[[stratum]] path = "upstream"`, `check_password` rejects `path=upstream`,
  `split=1..100` and `upstream=` (amendment 12), and the API's `check_path`
  answers `?path=upstream` with 404.
- **A naming collision.** In the engine, `upstream_*` (`UpstreamJob`,
  `upstream_live`, `apply_upstream_payout`, the `upstream_*` metrics,
  `harness/tests/upstream.rs`) means the HashBridge node, left over from
  ADR-005. It has to be renamed `node_*` before the real upstream path lands.

Steps 0 to 6 of §7 have since been built (amendments 16 to 20 in
`implementation-status.md`, status under §7): the rename, per-path ledgers
with an upstream pipeline of solo jobs, the per-worker split on a
`[[stratum]] path = "split"` port, the SV2 link in full-template mode
(`[upstream]`, `hub_api::sv2_upstream`), arrangement 1's FPPS
accounting with audit rules 8 and 9, and `split=auto` from the share chain
with audit rule 10 and a two-sided rule 7. The bullets above describe the
hub before them.

## 2. Stratum V2 today

| Item | Fact (2026-10-31) |
| --- | --- |
| Repositories | `stratum-mining/stratum`: protocol crates only (`stratum-core` plus `sv1/`, `sv2/`). `stratum-mining/sv2-apps`: the roles (pool, embedded JDS, JDC, translator), `stratum-apps` and `bitcoin-core-sv2`, "alpha stage". `stratum-mining/sv2-tp`: the C++ Template Provider. `stratum-mining/sv2-spec`: last change 2026-10-15. |
| Latest release | sv2-apps v0.8.0 and the `stratum-core` 0.6.0 set, both 2026-09-17. `main` is one major version ahead on every protocol crate (TDR 00 read `main`). |
| Protocol crates (crates.io) | `binary_sv2` 7.0.0, `codec_sv2` 7.0.0, `framing_sv2` 8.0.0, `noise_sv2` 2.0.0, `buffer_sv2` 3.0.1, `common_messages_sv2` 9.0.0, `mining_sv2` 12.0.0, `job_declaration_sv2` 10.0.0, `template_distribution_sv2` 7.0.0, `parsers_sv2` 0.6.0, `handlers_sv2` 0.6.0, `channels_sv2` 8.0.0, `extensions_sv2` 0.3.0. `roles_logic_sv2` has had no release since 5.0.0 (2025-10-15); `stratum-core` composes `channels_sv2`, `handlers_sv2` and `parsers_sv2` instead. |
| Role crates | `pool_sv2` 0.7.0, `jd_client_sv2` 0.6.0, `translator_sv2` 0.6.0 (each lib + bin), `jd_server_sv2` 0.6.0 (lib only: the JDS runs inside the pool), `stratum-apps` 0.8.0, `bitcoin_core_sv2` 0.6.0. |
| Licence | MIT OR Apache-2.0 for every crate and both repositories. |
| MSRV | 1.88 for the apps (`rust-toolchain.toml` pins 1.88.0; edition 2024). The protocol crates declare none (`channels_sv2` documents 1.75+). Both fit the hub's 1.88. |
| Dependencies | The mining, JD, codec, framing and parsers crates need only `binary_sv2`, `buffer_sv2` and, for Noise, `secp256k1` 0.28 and `chacha20poly1305` (the hub has `secp256k1` 0.29; the two link side by side). `channels_sv2` and `stratum-core` add `bitcoin` 0.32. `jd_client_sv2` pulls `stratum-apps` with `bitcoin_core_sv2` (Cap'n Proto, built with `capnproto` installed), axum 0.8, hyper and miniscript. |
| JDC as a library | Only as the whole application: `JobDeclaratorClient::new(config).start()`. The channel manager, upstream, downstream, job declarator and template receiver modules are private. Its downstream side speaks SV2 only; it takes templates only from an SV2 TP or Bitcoin Core IPC; it opens **one** extended channel to the pool with **one** `user_identity` per configured upstream; on pool or JDS failure it moves to the next upstream and then mines solo to its own `coinbase_reward_script`. |
| JD modes | Coinbase-only (`AllocateMiningJobToken`, then `SetCustomMiningJob`; no `DeclareMiningJob`; the client propagates blocks) and full-template (`DeclareMiningJob` with the wtxid list, `ProvideMissingTransactions`, `PushSolution`). The JDS reserves the first coinbase output for the pool at 0 sats; the client must put the reward there and may add zero-value outputs (an `OP_RETURN` root is allowed). In SRI each token is single-use and bound to the `user_identifier` it was allocated under, and the pool rejects a custom job on a channel whose `user_identity` differs. |
| Share acceptance | `SubmitShares.Error` per rejected share by `sequence_number`; batched `SubmitShares.Success` with `last_sequence_number`, `new_submits_accepted_count` and `new_shares_sum` (the sum of the job difficulty of the acknowledged shares). |
| Extension 0x0002 | Adds a worker `user_identity` (at most 32 bytes) to every `SubmitSharesExtended` on an aggregated channel. Tracking only; it says nothing about payouts. |
| Template Provider | No patched Core any more. Bitcoin Core v30.0 shipped an experimental IPC mining interface (`bitcoin -m node -ipcbind=unix`, `libexec/bitcoin-node`). `sv2-tp` v1.1.2 (2026-09-30, MIT) is a separate process on that interface for Core v31 and v32; v1.0.6 was the last for v30.2. The SRI pool and JDC skip the TP and talk to Core over IPC through `bitcoin_core_sv2`, which supports Core v30.x and v31.x only. Current Core: v32.1, v31.2, v30.4 (2026-10-28). |
| Docker | `stratumv2/pool_sv2`, `stratumv2/jd_client_sv2`, `stratumv2/translator_sv2`, tags `v0.8.0` and `main`, amd64 and arm64, configured from environment variables. No official `sv2-tp` image. |
| Pools with JD | DMND (DEMAND) mined the first known production JD block, 955,318, on 2026-06-25, with GoMining's template. DMND pays by SLICE, which its site describes as a PPLNS variant. Braiins Pool pays FPPS only, "calculated on a daily basis once the day is over", with fees averaged over the day, and pays out daily at 09:00 UTC (Lightning up to 0.005 BTC). Whether it accepts declared jobs is contradicted between third-party trackers; its Academy does not say. No public pool is known to run JD on Testnet4 or signet. |

## 3. What the lab can run

- **Pool and JDS:** `stratumv2/pool_sv2:v0.8.0` with its embedded JDS (`[jds]`).
  The embedded JDS requires `template_provider_type.BitcoinCoreIpc` (Core v30
  or v31) and validates declared jobs against that node. Networks: mainnet,
  testnet4, signet, regtest; the lab's custom signet works if the container
  sees the node's `node.sock` (the socket path for a custom challenge is to be
  checked in the lab, then pinned with `-ipcbind=unix:<path>` and the app's
  `data_dir`).
- **Bitcoin Core:** the lab runs 28.1, which has no IPC. The pool side needs a
  Core 31.2 node started as `bitcoin -m node -ipcbind=unix`; the image must
  install `bin/bitcoin` and `libexec/bitcoin-node`, not just `bitcoind`. Not
  v32: `bitcoin_core_sv2` 0.6.0 refuses it. The hub side needs no IPC under
  the recommended option (§4).
- **Template Provider:** not needed. The pool reads Core directly; the hub
  builds its own templates by GBT.
- **Payouts:** the SRI pool has no payout accounting. Each block pays its
  `coinbase_reward_script`, or the miner's address in solo and donate modes
  parsed from `user_identity`. It counts shares per channel and exposes them,
  with the channel's `user_identity`, `shares_acknowledged` and
  `acknowledged_work_sum` / `validated_work_sum`, on its monitoring API
  (`/api/v1/clients/{id}/channels`, Prometheus `/metrics`).
- **An upstream pool with a hub account** (ADR-006 §5.3, arrangement 1) is
  therefore the SRI pool plus a small lab-only **FPPS simulator**: it polls the
  monitoring API, accrues each `user_identity`'s acknowledged work per UTC day,
  and after the day closes pays `work × R_t × (1 − pool fee) / D_t` from the
  pool node's wallet to the account's payout address, publishing a JSON
  statement per day. The hub's account is its `user_identity`. This is what a
  real FPPS pool does, with the pool's own share log as input. A channel
  difficulty below 1 (CPU miners) truncates the u64 work sum, so the simulator
  uses `validated_work_sum` (f64) or shares × channel difficulty.

## 4. Integration options

| | (a) JD client in the hub | (b1) SRI JDC sidecar, hub as its SV2 downstream | (b2) JDC plus translator, hub as an SV1 client |
| --- | --- | --- | --- |
| Hub implements | Noise SV2 client; Mining protocol with `REQUIRES_WORK_SELECTION`, one extended channel per account; JDP (token, coinbase-only first, then full-template); custom jobs from its own GBT template | Noise SV2 client and one extended channel (standard jobs from JDC) | ADR-005's SV1 client back from history (`641331a^`) |
| Template | The hub's GBT on its own bitcoind (Core 28+ or Knots) | JDC's, from the same bitcoind over IPC: Core ≥ 30.2 on every hub, same host, shared socket | As (b1) |
| Coinbase | The hub's: scriptSig tag, optional `OP_RETURN` root | JDC's | JDC's |
| Per-share pool acceptance | Yes, by sequence number | No: JDC acks the hub against its own target; the pool's verdict only in JDC's monitoring API, aggregated | No |
| Pool outage | The hub decides (§5.2) | JDC falls back to solo on its own; the hub sees it only by polling JDC's monitoring API, and keeps crediting upstream work meanwhile | As (b1) |
| Arrangement 2 | One channel and one token per account on one connection | One JDC process per miner account | One JDC and translator per account |
| Processes | Hub only | Hub, JDC | Hub, translator, JDC |
| Effort (hub) | ~4 weeks (§7 steps 3 and 4) | ~2.5 weeks plus deployment work | ~1 week, but brings back what ADR-005 removed |
| Main risk | We own a JD client and track SRI crate churn (a major version per crate per release) | IPC on every hub; JDC's silent solo fallback; no per-share view | Three hops; lab-only |

**(c) Others.** OCEAN's DATUM gateway (`datum_gateway` v0.5.1beta, 2026-10-19)
also keeps templates local, but pays TIDES rather than FPPS and is a different
protocol: not for this step. SV2 without JD gives up local templates (ADR-006
§5): rejected.

**Recommendation: (a).** Link the SRI protocol crates (not `stratum-core`, not
`jd_client_sv2`) and write the JD client half in the hub as
`hub_api::sv2_upstream`, beside `node_link`. Only (a) keeps the hub's own
template and coinbase, sees each pool share's verdict, keeps the ordering
invariants inside the engine, opens several accounts on one connection, and
needs nothing new from the node. Coinbase-only mode first: it is the smallest
JD surface (a token per job) and needs no transaction relay. Full-template
second, for pools that require it. (b1) stays the fallback: its SV2 channel
client is the same code as (a)'s step 3, pointed at a JDC instead of a pool.
This amends phase plan 3.3 ("SRI `jd_client` feeding a second stratum
listener") and the reference `[upstream] jd_client_endpoint` key.

## 5. Design

### 5.1 Engine: two pipelines, two ledgers

- `HubState` holds a ledger per path: `ScoreLedger`, `next_snapshot_seq`,
  `rescales`. The store already keys all three by path. `Job` gains `path`.
  The federation pipeline is today's (node work, or standalone while the link
  is down). The upstream pipeline builds its own job sets from GBT: snapshot
  of the upstream ledger, coinbase, custom job.
- A share is credited to the ledger of its job's path: receipt, rescale and
  `snapshot_seq` all carry that path. Each path has its own snapshot sequence.
- **Upstream snapshots** are taken per upstream job set as now; none is
  referenced by a hub-share, so the one current at each UTC midnight is kept
  and published (kind 38381, `d = upstream:<seq>`) and the rest pruned. Rules
  1 and 4 run on them; rule 3 is hub-signed on this path (spec §8).
  Retention keeps, per path, live, referenced and newest snapshots, and on the
  upstream path the last snapshot of each UTC day. `GET /snapshots?path=upstream`
  lists the kept ones, each with its kind-38381 event, which the hub builds
  from the stored header (deterministic signature, `created_at` the snapshot's
  time) rather than storing it; publishing it to relays waits for a relay
  client.
- **Balances and distribution: one balance, paid together.** A miner has one
  balance, the sum of what each path earned it, and mode A pays it in one
  output on the hub's distribution policy (as §5.5 says). Each ledger entry
  carries the path that earned it (credit, hub fee, donation), and a payout is
  written as one entry per path, each clearing that path's part, so the parts
  add up to the output and no part is paid twice. Paying the paths apart would
  double the outputs and the dust each miner carries, for nothing an auditor
  needs: rule 5 (and step 5's upstream dues) compares the sum due with the sum
  received. `/miner` shows `balance.by_path`.
- **Blocks on upstream solo jobs** (step 1, and later in an outage, §5.2) pay
  the hub's script and commit the upstream root. The hub keeps them as
  `standalone_blocks` with `path = upstream` and splits nothing from them: what
  it owes for upstream work follows from the work (§5.7). Their snapshots are
  kept, `/window` names their path, the federation audit leaves them out, and
  the upstream audit checks the root each one commits against the snapshot
  the hub names.
- **Ordering on the upstream path:** the snapshot is frozen before the job
  goes out; a block goes to bitcoind first, then `PushSolution` (full
  template), then to the pool as a share; a share that meets the pool target
  is queued to the pool before local accounting.
- Rule 7 (F2) reads federation snapshots only and is unchanged. It should
  become two-sided (§5.8).

### 5.2 The SV2 link (arrangement 1)

> Backup pools, failover and failback, the vetted pool list, and every port's
> move to the federation during an outage are TDR 06b
> (`06b-upstream-pools.md`), which is newer than this section where they differ.

- **Connections.** One Noise connection to the pool's mining port
  (`SetupConnection`, protocol Mining, flag `REQUIRES_WORK_SELECTION`), one to
  the JDS (protocol JobDeclaration; `DECLARE_TX_DATA` only in full-template
  mode). The pool's authority key is configured. Reconnect with backoff, as
  `node_link` does.
- **Channel.** `OpenExtendedMiningChannel { user_identity: <hub account>,
  nominal_hash_rate: the upstream path's estimate, max_target, min_extranonce_size: 8 }`.
  The reply's `extranonce_prefix` goes into coinb1; of `extranonce_size`, the
  hub fixes all but the last 8 bytes, which are the session's extranonce1 (4)
  and the miner's extranonce2 (4), the split the federation path already
  uses. `UpdateChannel` follows the upstream hashrate; `SetTarget` and
  `SetExtranoncePrefix` apply to later jobs.
- **Coinbase.** SV2 rebuilds the scriptSig as `coinbase_prefix ||
  extranonce_prefix || extranonce`, so the extranonce must end the scriptSig.
  `btc::coinbase_parts_tagged` puts the tag after it; the upstream path needs
  a variant with the tag in `coinbase_prefix`. Outputs: the JDS's pool output
  carrying the whole `coinbase_value`, its other zero-value outputs, the
  optional `OP_RETURN "HBR1" || upstream root` (no rule depends on it), the
  witness commitment. No other non-zero output, or the pool may pay less.
- **Custom jobs.** Per job set: a pre-allocated token, `SetCustomMiningJob`,
  and in full-template mode `DeclareMiningJob` first (wtxids from GBT,
  `ProvideMissingTransactions` answered from the template). The hub mines
  optimistically; pool-target shares wait for `SetCustomMiningJob.Success`
  (spec 6.3.2), then go out as `SubmitSharesExtended`.
- **Difficulty cap.** A share earns the pool's channel difficulty and no more,
  so upstream jobs carry `max_difficulty` = the channel's, exactly as
  federation jobs carry the share chain's (amendment 14). This binds only for
  small hubs and the lab.
- **Acceptance.** A `pool_shares` table records each submitted share (hub
  share hash, sequence number, pool job id, target, verdict, error code).
  Rejections count in metrics and alert past a threshold; the daily totals and
  `new_shares_sum` go into the hub's statement (§5.5).
- **Outage.** Pool or JDS unreachable, or custom jobs refused: upstream jobs
  become solo jobs paying the hub (credited to the upstream ledger, the
  obligation unchanged) for `outage_solo_secs`; after that the hub routes all
  work to the federation path and records the interval, signed, in
  `/upstream/statements`. Backup pools listed in the terms (§5.6) are tried
  first.

### 5.3 The per-worker split

- **Password** (ADR-006 §6): `split=<0..100>` (upstream percent), `split=auto`,
  `path=federation` (= 0), `path=upstream` (= 100), `upstream=<pool username>`
  (arrangement 2, §5.5), `x` for the hub default. Conflicting options are
  refused. SV1 sends one job stream per connection, so a second worker on a
  connection with a different split is refused at authorize.
- **Routing.** Each worker keeps its accepted difficulty per path for the
  current UTC day, `W_fed` and `W_up`. Sessions follow both feeds. When either
  path has a new job, the session sends the job of the path furthest below
  its target: upstream if `W_up < s·(W_up + W_fed)`, else federation, ties to
  the current path. A switch goes out with `clean_jobs = false`, so shares in
  flight stay valid and are credited to their own job's path. On a new
  Bitcoin tip the first job on the new tip goes out with `clean_jobs = true`,
  whichever path it is, and balancing resumes on the next event. The
  accumulators reset at 00:00 UTC, so each day's split converges on that
  day's target.
- **Difficulty.** One session difficulty, capped by the ceiling of the job's
  path (§5.2); a switch may send `mining.set_difficulty` before the notify.
- The dashboard and `/miner` show each worker's split, current path and the
  day's work per path.

**As built (step 2, amendment 17).** A `[[stratum]] path = "split"` port
serves both feeds; `federation` and `upstream` ports keep serving one path
(§5.10 below). A worker's password resolves to `Fixed(bps)` or `Auto`, and
the connection's first worker fixes it: a later worker naming a different
one (`auto` and a fixed value that happens to equal it differ) is refused.
`split=auto` routed to `[split] auto_upstream_bps` until step 6, which
replaced it (§5.4, "As built"). The routing
rule and the session's job stream are `hub_api::split` (`choose`, `Router`):

- The accumulators are integers, `share_weight` units of the credited
  target per worker row (one per path) and UTC day, held in memory like the
  hashrate windows. A hub restart starts the day's from zero; since the
  work before and after the restart is each balanced, the day's split stays
  within about one job's worth of shares. A session routes by the sum over
  its workers.
- A job whose `prevhash` differs from the session's job goes out clean and
  moves the session to its path (§5.3's tip rule). Otherwise the session
  moves to the chosen path only if that path's newest job is on the
  session's tip, and stays put if not, so balancing never moves a session
  onto a feed that has not yet seen a new block. The router does not try to
  tell a feed lagging on the old tip from a reorg back to it: such a job
  also goes out clean, and the lagging feed's next job, within a tip poll,
  moves the session on. A tie keeps the current path; the first job takes
  the path with the larger target. A split of 0 or 100% never mines the
  other path, even while its own path has no job yet.
- One session difficulty, set to the job's path's ceiling before the notify
  when that lowers it, but never below the port's `min_difficulty` (step 3
  status below). A share is also credited at no more than its own
  job's ceiling, so one for a node job that arrives after the session's
  difficulty followed the upstream path is not over-credited (amendment 14).
- Extranonce1 values are unique across all listeners of the process: two
  ports now serve the same jobs, and sessions on two ports with one
  extranonce1 mined identical coinbases (the devnet test found duplicate
  shares).
- Precision: the property test in `hub_api::split` simulates days with
  random hashrates and steps in them, job and tip timings per feed, path
  difficulties and share latency; the realised split stays within one job's
  worth of shares of `s` (worst seen 0.08 of it). The devnet test measures
  the `split=50` worker at 50% ± 0.5 pp after 2,000 shares.

### 5.4 `split=auto`

The federation fraction for UTC day `t` comes from the share chain's main-chain
shares of day `t−1` (by share time), each of which carries its own share target
`T_s,i` and its Bitcoin parent's target `T_b,i`:

```
E_t = (2,592,000 / share_interval_s) · mean_i( T_b,i / T_s,i )   expected federation blocks per 30 days
f_t = clamp( E_t / target_blocks_per_month, floor, 1 )           upstream fraction s = 1 − f_t
```

`T_b/T_s` is `d_share/D_btc`, and `2,592,000/10 = 259,200`, so with 10-second
shares, `target = 10` and a 1 ZH/s network this gives ADR-006's figures: the
floor at 100 PH/s, about 43% at 1 EH/s, all federation from about 2.3 EH/s. In
integers: basis points, a Q64 mean of the per-share ratios, floors as written,
pinned by fixtures. A day with no shares takes the floor. One value per day keeps
the routing target fixed within the day (U3 compares like with like); ASERT
already smooths the input. Everything comes from the share chain, so the
auditor recomputes it. The node's read API must serve, per share, time, share
bits, the Bitcoin parent's bits and main-chain status. On the lab signet the
federation is the whole network (`E` in the thousands), so the lab raises
`target` to land `f` mid-range.

**As built (step 6, amendment 20; `hubledger::split_auto`, method
`hb-auto-1`).** As above, with these rules fixed where the text left room,
the same in the hub, the auditor and pyledger:

- *The day's shares.* A share is dated by its own `time`, which the node
  serves in `/share_headers` beside its bits and its Bitcoin header (main
  chain only). P2Poolv2's consensus checks that time (above the median of
  its 11 ancestors', at most 120 s ahead); nobody checks the Bitcoin header's
  time. So the share chain's median time past never falls, and it bounds the
  heights as Bitcoin's does for `hb-fpps-1`: day `d`'s shares are those
  dated in it among the heights from the first whose median time past is at
  least `start − 7200` to the first (`hi`) whose median time past is at least
  `end`. Every share above `hi` has a time above `MTP(hi) ≥ end`, so the top
  of the range is exact. A day is **final** once the share chain's tip is 10
  shares above `hi` (the depth the hub's node reader re-reads for
  reorganisations); a share dated in a day but below its range (a time more
  than two hours ahead of its chain) counts nowhere, the same for everyone.
- *Unchecked Bitcoin bits.* Nothing checks a share's Bitcoin bits against
  the Bitcoin chain either, so one cheap share carrying a regtest's bits
  would drive the mean, and `f`, to 1 for a day, for every hub. A share
  whose Bitcoin target `T` is more than 4× above or below `M`, the median
  Bitcoin target of the day's dated shares (256-bit targets, sorted, the
  upper middle one), is left out of the mean: kept when `T ≤ 4M` and `4T ≥
  M`. Bitcoin's retarget moves the target by at most 4×, so an honest day's
  shares are never left out; on a regtest devnet every share carries the
  same bits and all are kept. A chain that retargets several times in one
  day (the lab signet at its block rate) can lose its extremes, the same for
  the hub and the auditor. `/split/auto` reports `left_out`.
- *The formula.* `r_i = floor(T_b,i · 2^64 / T_s,i)` over the kept shares,
  `m = floor(Σ r_i / n)`, `f_bps = clamp(floor(2,592,000 · m · 10^4 /
  (share_interval_s · target · 2^64)), floor_bps, 10^4)`: one floor at the
  end, in 512-bit integers (a share's ratio may pass 2^256). A day without
  shares takes the floor.
- *Parameters.* `[split] auto_share_interval_secs` (10),
  `auto_target_blocks_per_month` (10) and `auto_floor_bps` (1000), published
  with `[split] default` in the terms (kind 1383 content's `split`). Day `t`
  uses the split terms in force at its start, or version 1's on the day it
  takes effect, so a change applies from the first full UTC day after its
  24 h. A version without them (from before step 6) gives no parameters.
- *Which hubs.* `split=auto` needs those terms and the share chain: a split
  port offers it only with `[upstream]` and `[sidecar] api_url`. Without
  them the hub refuses `[split] default = "auto"` on a split port at start
  and `split=auto` at authorize (a federation port still takes it, as the
  federation). Routing to the floor without a published parameter would
  leave rule 10 nothing to check against.
- *The hub's reads.* Outside the engine lock, in a loop like the FPPS one
  (`hub_api::engine::split_auto`): once a day, as soon as day `t − 1` is
  final, it reads that day's shares from the node, stores the value with its
  inputs (`split_auto`, database schema 7) and routes auto workers at `1 −
  f_t`. Until then (minutes after midnight at 10-second shares, or a whole
  day if the share chain stalls) auto carries yesterday's `1 − f_{t−1}`
  (falling back to the floor only when no prior day exists; amendment 48/52);
  the routing balances the day's whole work, so the day ends near `1 − f_t`
  once the value comes. `GET /split/auto?from=&to=` serves each day's value,
  signed, with the range searched, the shares counted and left out, the first
  and last dated in the day (height and time), the Q64 mean, `E` in
  thousandths, the parameters and the terms version; `/hub`'s `split` shows
  today's.
- *Known limitations* (§8 item 13). Until a day's value is computed, auto
  carries yesterday's `1 − f_{t−1}` (or the floor when no prior day exists);
  a miner whose day's work falls mostly inside the pending window, or a share
  chain that stalls across midnight when `|f_t − f_{t−1}| > 200 bps`, may
  fail rule 10 against the value computed later (ADR-0008). A change of the
  split parameters applies from the first UTC day that starts after its 24 h
  delay. A day's value is computed once and stored: a share chain
  reorganisation deeper than 10 shares after that makes the hub's value and
  the auditor's recomputation differ.

### 5.5 How upstream earnings reach miners

**Arrangement 1, FPPS (default).** The hub owes each miner U2's amount for each
UTC day's upstream receipts (§5.7), whatever the pool paid. `settle_days` after
the day closes it writes `ledger_entries` with `path = upstream`: `credit`
(the gross), `donation` and `hub_fee` (negative), and the project account's
donation, as amendment 5 does for federation dues. Mode A distribution pays the
combined balance. Pool payments go on-chain (not Lightning, which the chain
does not show) to a configured hub-wallet address; the hub records each
(`upstream_payments`: txid, vout, sats, height) and reconciles them with its
obligations. `settle_days = 1` matches a pool that pays the previous day each
morning, as Braiins does. This replaces ADR-006 §5.3's "records each upstream
payment against the snapshots" for FPPS: pool payments are reconciled, not
split. **Phantom miners cost the hub, not other miners,** since each miner's
obligation stands alone.

**Arrangement 1, PPLNS pass-through** (DMND-style upstreams; later, §7 step 8).
Each pool payment is split by the upstream snapshot current at the end of the
period it pays, through `miner_due`, like a window payout. Miners rely on the
pool's figures, which the hub republishes signed; a phantom miner dilutes
others here, so this mode also needs an F2-style bound of credited work
against the pool's reported accepted work.

**Arrangement 2** (`upstream=<pool username>`, opt-in, `allow_miner_accounts`, **amended as built in Amendment 53**).
Rather than multiplexing channels onto the hub's Arrangement 1 connection (which could take down the hub's own channel on a per-account fault or entangle with `btcagent` and failover), each active `pool_user` owns an isolated upstream session to the **primary** pool only (`sv2_link::connect` declaring the hub's shared single-flight cached template with no `HBR1` root, or `sv1_link::connect` with `AgentMode::Off` and password `"x"`). The pool pays the miner directly; no ledger credit, snapshot, hub fee, or FPPS obligation is written. Unlike the original draft ("neither receipted nor credited"), each accepted Arrangement 2 share receives a signed 209-byte `AccountReceipt` (`TaggedHash("hubledger/account-receipt", ...)`, keyed by `account_id = TaggedHash("hashbridge/pool-account", pool || 0x00 || pool_user)`) served at `GET /upstream/accounts/:miner/receipts`, and per-day pool shares/verdicts/outages are served at `GET /upstream/accounts/:miner`. This preserves Rule 2 receipt parity, Rule 10 split enforcement (with account outages merged under the 6 h daily cap), and enables **Rule 11** (11a exact delivery of pool-target receipts; 11b optional `pool_days_file` check within 5% + 5σ). While an account link is down, its sessions route immediately to the federation (no solo window).

**Arrangement 3** (per-identity payment by the pool) would ride extension
0x0002, whose identity is at most 32 bytes (an alias, not an address). The pool
sees only pool-target shares, so a small miner's pool-side count is far
noisier than its receipts. A question for pools in phase 4.

### 5.6 U1, upstream terms (rule 8)

The hub publishes a regular Nostr event, kind **1383 "Upstream terms"**,
hash-chained:

```
{ seq, prev: <event id of seq−1>, effective_from: <unix s>,
  pools: [ { name, mining_url, jds_url, authority_pubkey, scheme: "fpps"|"pplns",
             pool_fee_bps } ],                     primary first, then backups
  arrangements: [1] | [1, 2], hub_fee_bps, donation_bps, settle_days,
  fpps_method: "hb-fpps-1",
  split: { default: "auto"|<0..100>, target_blocks_per_month, floor_bps } }
```

`GET /upstream/terms` serves the whole chain, signed. A new version is
published from config at start or on reload with `effective_from ≥ now + 24 h`;
until then the old version applies. Switching between pools already listed is
not a terms change. **Receipts name their terms by time:** an upstream receipt
is valued under the version whose `effective_from ≤ unix_ms` is latest. That
needs no receipt-format change (ADR-006 §7 asked for receipts to name terms;
the signed `unix_ms` already does). The rule fails when a version was
created less than 24 h before it took effect, when two versions share a `seq`
or `prev` (a rewritten history), when the chain the auditor saw before differs
from what the hub serves, or when an upstream receipt predates the first
version.

**As built (step 5, amendment 19).** As above, with one change: version 1
takes effect when it is published, since no miner relied on earlier terms
(as a first payout binding takes effect at once, spec §10); every later
version waits 24 h. The event's content is the canonical JSON of `{seq,
prev, effective_from, pools, arrangements, hub_fee_bps, donation_bps,
settle_days, fpps_method, payout_address}`, each pool with `user_identity`;
`split` joins it with step 6, which makes the split a published term.
`[upstream]` gains `scheme`, `pool_fee_bps`, `payout_address` and
`settle_days` (`allow_miner_accounts` takes only `false` until step 7); the
hub publishes a version at start when they, or its fee and donation, differ
from the newest one (`Engine::sync_terms`). The auditor keeps the chain
between runs in `[rules] terms_file`. Rule 8 also fails a credit
`/upstream/days` reports under a version not published in time, or not in
force for the receipts it values.

### 5.7 U2, the obligation by work (rule 9, and rule 5 extended)

For miner `m`, UTC day `t` and terms version `k` (the receipts split by time
when terms change mid-day):

```
w_r   = share_weight(r.local_target)                       as rule 2
W     = Σ w_r over m's upstream receipts in (t, k)
R_t   = floor( Σ_b (subsidy_b + totalfee_b) / n_t )        blocks b with header time in day t
T_t   = min_b target(bits_b)                               the day's hardest target
V     = floor( W · T_t · R_t · (10^4 − pool_fee_bps) / (2^16 · T_1 · 10^4) )   512-bit intermediate
due   = miner_due(V, 1, 1, b_m, 0, hub_fee_bps)            amendment 5's split; T_1 = difficulty-1 target
```

`b_m` is the rate the miner's leaf commits in the day's closing upstream
snapshot (snapshot version 2, amendment 15), so the auditor computes from
committed data.

`W·T_t/(2^16·T_1)` is the expected number of blocks the receipted work would
have found, so `V` is FPPS at the pool's fee. Method `hb-fpps-1` fixes the fee
term as the day's mean actual fees from the chain (`getblockstats totalfee`),
not a pool's own estimate (Braiins also averages fees per day), and takes the
harder target on a retarget day, which favours the hub by at most one day's
difficulty change every two weeks. That
answers ADR-006's open question on the fee term: the auditor needs no pool API,
and the hub carries any difference from what its pool pays. A day with no
blocks takes the previous day's `R` and `T`.

Rule 9 recomputes every day's `due` from the miner's receipts and the chain
and compares it with the hub's signed `GET /upstream/days/:miner`; a lower
figure from the hub fails. Rule 5 then adds these dues to the federation dues:
by `day + 1 + settle_days`, plus the distribution policy and `grace_blocks`,
the miner's chain receipts must cover the sum. A PPLNS upstream is checked
like a window payout against the hub's signed statements, and the miner trusts
the pool's figure.

**As built (step 5, amendment 19; `hubledger::fpps`).** The method is as
above, with these rules fixed where the text left room, the same in the hub,
the auditor, pyledger and the lab's FPPS simulator:

- *The day's blocks.* Header time in the day, among the heights from the
  first whose median time past is at least `start − 7200` to the first whose
  median time past is at least `end` (the simulator's range). A day is
  **final** once that upper height exists: no later block can be dated in
  it. The hub settles a day only then, so it and an auditor that reads the
  chain later see the same blocks. The first blocks after a long gap carry a
  median time past from before it and fall outside every day's range; the
  rule counts them nowhere, consistently.
- *No blocks, no previous day.* A day without blocks takes the previous
  day's `R` and `T`. The first day is the UTC day terms version 1 took
  effect; without blocks it takes the newest block whose header time is
  before its end (source `tip`, as the simulator calls it). Every later day
  has a previous one, so a day's rate does not depend on where a hub or an
  auditor starts.
- *`b_m`.* The rate the miner's leaf commits in the upstream snapshot
  current at the day's close (the newest taken before its end, which
  retention keeps), else the terms' `donation_bps`.
- *What is compared.* Rule 9 compares the net due per day and terms version,
  and the day's ledger entries with the hub's figures. Rule 5's federation
  audit counts both paths' dues against the miner's chain receipts; its
  upstream audit counts the upstream dues alone (all a miner that mines only
  upstream is owed). On the upstream path the leaves must commit the miner's
  script and rate too (amendment 15).
- *Stale work.* A share on an upstream job whose tip the path has left is
  refused (§7, step 5 status), so `W` counts only work a pool could pay.

### 5.8 U3, the split (rule 10)

Per miner and UTC day, from both paths' receipts: `p = W_up / (W_up + W_fed)`
against the target `s`: the miner's declared split (auditor config), or
`1 − f_t` recomputed from the share chain and the terms in force. Routing
balances realised work, not time, so an honest hub ends each day within about
one job interval's shares of `s` (≪ 0.1 percentage point for a worker with
thousands of receipts); the randomness is in which jobs find shares, and the
controller corrects it. The rule fails when `|p − s| > 0.02` on a day with at
least 500 receipts, or `> 0.005` over 30 days. Intervals the hub's statement
marks as outages (§5.2) are left out and reported, so a hub that claims long
outages shows it. A day is judged once the auditor's clock has passed its end
(amendment 44): the day in progress is reported but not judged, since the rest of
the day could still bring it to `s`. Receipts count up to the earlier of the
auditor's two receipt reads (the hub's signed time on each), since a hub writes a
receipt with its share and the later read holds work the earlier could not.

A hub could route federation work but label the receipts upstream. U3 passes,
and rule 7 bounds hub-shares only from below. The hub then owes FPPS with no
pool income while its other federation miners gain the hub-shares, so the
cheat profits only an operator mining at its own hub, by about the pool fee.
Making rule 7 two-sided (fail above `1.1 λ + 5 √λ` too) closes it.

**As built (step 6, amendment 20).** Rule 10 runs in the federation audit,
for a miner that declares its split (`[miner] split`, `--split`): it already
reads the upstream receipts (rule 5) and the share chain (rules 3, 6, 7). A
day is the UTC day of each receipt's signed time and its work the receipts'
`share_weight(local_target)`, as rule 2 counts them; a day of at least 500
receipts fails beyond 2% of its target; the newest 30 days with a target
fail beyond 0.5% of their work-weighted target once they hold 15,000
receipts. For `auto` the auditor recomputes `f_t` from the node's
`/share_headers` and the terms (§5.4, "As built"); a day whose day before
is not final, or with no split terms in force, is not judged, nor is the
day in progress (amendment 44). The outages
`/upstream/outages` lists (the intervals the statements show) are left out
and reported, and the hub's routing leaves the work credited during an
outage out of its day's balance too, so a worker's day is balanced over the
hours the pool was up. Days older than the hub's receipt retention are not
judged (one path's receipts may be pruned before the other's). Rule 7's
upper bound is `1.1 λ' + 5 √λ' + 2`, `λ'` from the credited weight bounded
from above pair by pair of consecutive committed snapshots at the earlier
one's `D` (the lower bound's single `D` of the last snapshot undercounts
across decay windows: a span of three windows reads a third of its work),
and `+ 2` for hub-shares found on a span's last jobs and credited after it.

### 5.9 What the auditor needs

- Receipts, snapshots, proofs and rescales with `?path=upstream` (the existing
  endpoints and auditor code, by path); the kept upstream snapshots and their
  38381 events from `GET /snapshots?path=upstream`, and also from relays.
- The terms chain (`GET /upstream/terms`, kind 1383 from relays), stored
  between runs so a rewrite shows.
- Per-day chain terms: `getblockstats` (`subsidy`, `totalfee`, `time`) and
  `bits` from the miner's own node (`NodeSources`), Esplora later, `/chain/*`
  in the devnet.
- The share chain's per-share times and targets (§5.4) from the node's read
  API, and the miner's declared split.
- Its existing chain-receipt reading for rule 5.

### 5.10 Config (`hub.toml`)

> `[[upstream.backup]]`, `[upstream] name`, `failover_secs` and `failback_secs`
> are TDR 06b §4.1.

Step 2 builds `[split] default` and keeps `[[stratum]] path`, with a third
value: `federation` and `upstream` ports serve one path as in step 1, and
`split` serves both, routing each worker by its password's split. A hub with
a `split` or `upstream` port runs the upstream pipeline. Dropping `path` (one
port for both, as below) waits for `[upstream]`, which will say whether the
hub has an upstream path at all. Until step 6, `split=auto` sent
`[split] auto_upstream_bps` upstream; step 6 replaced the key with
`auto_target_blocks_per_month`, `auto_floor_bps` and
`auto_share_interval_secs` (§5.4, "As built"), and a config that still sets
it names them.

```toml
[[stratum]]                         # path is gone: one port serves both paths. A
listen = "0.0.0.0:3333"             # config that sets it fails and names [split].

[split]                             # P  published in the terms (U1)
default = "auto"                    #    auto | 0..100 (upstream percent)
auto_target_blocks_per_month = 10
auto_floor_bps = 1000

[upstream]                          # absent: no upstream path, splits above 0 refused
pool = "pool.example:3333"          # O  SV2 mining endpoint
jds = "pool.example:3334"           # O
authority_pubkey = "9auq..."        # O  the pool's SV2 authority key
user_identity = "hub1"              # O  the hub's account (arrangement 1)
mode = "coinbase_only"              # O  coinbase_only | full_template
scheme = "fpps"                     # P  fpps | pplns
pool_fee_bps = 250                  # P
payout_address = "bc1q..."          # O  where the pool pays the hub; a hub-wallet address
settle_days = 1                     # P
outage_solo_secs = 600              # O
commit_root = true                  # O  OP_RETURN root in upstream coinbases
allow_miner_accounts = false        # P  arrangement 2
# [[upstream.backup]]  pool, jds, authority_pubkey, user_identity, scheme, pool_fee_bps
```

### 5.11 API

| Endpoint | Body (signed) |
| --- | --- |
| `GET /upstream/terms` | Every terms version with its raw 1383 event |
| `GET /upstream/days/:miner?from=&to=` | Per day and terms version: `W`, `R_t`, `T_t`, `V`, `due`, the ledger entries written |
| `GET /upstream/statements?from=&to=` | Per day: pool shares submitted, accepted, rejected by code, Σ `new_shares_sum`; the pool's own statement as imported; payments received; outage intervals; obligations minus payments (what the hub carried) |
| `GET /split/auto?from=&to=` | `f_t` per day with its inputs (share count, first and last share, Q64 mean; as built also the height range searched, `E` in thousandths, the parameters and the terms version), and today's status |
| `GET /snapshots?path=&after=&limit=` (step 1) | The snapshots the hub keeps on the path, oldest first: sequence, time, `hub_ledger_root`, what references it, and its kind-38381 event |
| Existing | `/ledger`, `/proof`, `/receipts`, `/rescales` and `/miner` (its `receipts_recent`) answer `?path=upstream`; `/hub` gains `upstream` (pool, scheme, arrangements, terms seq) and `split` (default, target, floor, `f` today); `/miner` gains per-worker split and per-path work |

## 6. Lab topology

```
S21, Bitaxe, CPU ──SV1──▶ hub :3333 ──IPC──▶ hashbridge-node a ◀─P2P─▶ node b
                           │  GBT (RPC)            │ GBT
                           ▼                       ▼
                bitcoind (signet, 28.1 → 31.2) ◀──P2P──▶ pool-bitcoind (31.2, -ipcbind=unix)
                           │                                     │ node.sock (shared volume)
                           └── SV2 Noise :33333, JDP :33334 ──▶ sv2-pool (pool_sv2:v0.8.0, embedded JDS)
                                                                 │ monitoring :9090 (internal)
                                                       fpps-sim: daily FPPS from the pool wallet
                                                       to the hub's payout address, JSON statements
```

Two nodes, so the JDS validates against a mempool that is not the hub's and
`ProvideMissingTransactions` gets exercised (send transactions to the hub's
node while the peers are disconnected). `bitcoin.conf` needs `listen=1` and an
`addnode`; both nodes keep `signetchallenge=51`. Compose profile `sv2`, brought
up by a `lab/sv2-up.sh`. Miners: the S21 with `split=50`, a CPU miner with
`path=upstream`, one with `split=auto`.

## 7. Build plan and tests

| Step | Content | Test | Estimate |
| --- | --- | --- | --- |
| 0 (done) | Rename the node link's `upstream_*` to `node_*` (engine, metrics, `tests/upstream.rs` → `tests/node.rs`) | Existing tests | 0.5 d |
| 1 (done) | Per-path ledgers, snapshot sequences and rescales in the engine; `Job.path`; the API answers `?path=upstream`; day-close snapshots kept | Harness: an upstream pipeline of standalone jobs credited to the upstream ledger; rules 1–4 per path | 3–4 d |
| 2 (done) | Split routing in sessions: two feeds, password options, per-path ceilings, `clean_jobs=false` switches, UTC-day accumulators; fixed `f` until step 6 | Property test: random hashrates and job timings, the day's split within one job's shares of `s`; devnet `split=50` at 50% ± 0.5 pp | 3–4 d |
| 3 (done, full-template) | `hub_api::sv2_upstream`, coinbase-only: Noise, setup, channel, tokens, custom jobs, shares and verdicts, targets, prefix updates, outage handling; coinbase variant with the extranonce last | `harness::sv2_sim`, a mock pool and JDS on the SRI crates with fault flags (refused job, refused shares, reused token, prefix change, disconnect); a round trip that rebuilds our coinbase the way the pool does and gets the same txid; `scripts/sv2-smoke.sh` on Core 31.2 regtest with `pool_sv2:v0.8.0` | 1.5–2 w |
| 4 (done, in step 3) | Full-template mode: `DeclareMiningJob`, `ProvideMissingTransactions`, `PushSolution` | `sv2_sim` and the smoke test in full-template mode; lab with two nodes | 1 w |
| 5 (done) | Arrangement 1 FPPS: terms (kind 1383, 24 h rule, endpoint), daily obligations and entries, payment recording, statements; auditor rules 8 and 9 and rule 5 extended; the next database schema version after amendment 15's 3 (`pool_shares`, `upstream_terms`, `upstream_days`, `upstream_payments`, `ledger_entries.period_day`) | `fixtures/v1/upstream-fpps.json` in Rust and pyledger; cheats `fpps_short` (credits 90% of `due`: rule 9 / rule 5) and `late_terms` (applies a version 1 h after publishing it: rule 8); honest hub clean | 1.5 w |
| 6 (done) | `split=auto` from the read API; `/split/auto`; rule 10; rule 7 two-sided | Fixtures for `f_t`; cheat `skew_split` (3 pp more federation than declared: rule 10); lab 48 h with the FPPS simulator, `lab/audit.sh` rules 1–10 | 1 w |
| 7 | Arrangement 2: channels and tokens per account | `sv2_sim` with several identities; token-per-identity refusals | 1 w |
| 8 | PPLNS pass-through and its work bound, if a chosen upstream needs it | Fixtures; cheat `upstream_phantom` | 1 w |
| 9 | Phase 4.2: verify against Braiins, DMND and any newer JD pool; per-pool notes | Mainnet, small hashrate | — |

Steps 1 and 2 need no SV2 and land the split on the devnet. Every cheat flag
stays harness-only and maps to a named rule (`tests/cheats.rs`).

**Status (2026-10-31): steps 0 to 2 are built** (amendments 16 and 17).

- *Step 0.* The node link's names are `node_*`: `NodeJob` (`Job.node`),
  `NodeNotify`, `NodeSubmit`, `node_live`, `node_job`, `node_root_due`,
  `node_ack`, `node_down`, `apply_node_payout` and the rest, and the metrics
  `hb_node_jobs_total`, `hb_node_live`, `hb_node_window_payouts_total` and
  `hb_node_unattributed_sats_total`. `tests/upstream.rs` is `tests/node.rs`;
  `tests/upstream.rs` now tests the upstream path.
- *Step 1.* `HubState` holds a `PathLedger` per path (`federation`,
  `upstream`: `ScoreLedger`, `next_snapshot_seq`, `rescales` and the live
  snapshots), `Job` has `path`, and a share's receipt, rescale, `snapshot_seq`,
  share row, worker row and score are its job's path's. The upstream pipeline
  (`refresh_upstream`, `stratum::run_upstream_driver`) freezes an upstream
  snapshot, then builds a solo job on the hub's GBT template paying the hub and
  committing the upstream root, per refresh or new tip. Until step 2 a
  `[[stratum]] path = "upstream"` listener serves that feed (one feed per path;
  any number of listeners per path); its password takes `x`, `path=upstream`
  or `split=100` and refuses the federation path's options, as a federation
  port refuses the upstream path's. The API answers `?path=upstream` on
  `/ledger`, `/proof`, `/receipts`, `/rescales` and `/miner`, lists kept
  snapshots at `/snapshots`, and `/hub` gains `paths`, `upstream` and
  `stratum.upstream`; a hub that never served the upstream path answers 404.
  Metrics: `hb_path_{jobs,receipts,snapshots,blocks}_total{path=...}` and
  `hb_path_snapshot_age_seconds{path=...}`. Database schema 4 (above, and
  `docs/operator.md`). The auditor takes `[miner] path` or `--path`: rules 1 to
  4 on the upstream path, rule 3 against the hub's 38381 events and the roots
  upstream blocks commit; rules 5 to 7 stay federation-only until step 5.
  Tests: `tests/upstream.rs` (a federation and an upstream port, a CPU miner on
  each, separate ledgers and sequences, receipts by path, proofs, both audits,
  retention), store and state unit tests.
- *Step 2.* `[[stratum]] path = "split"` serves both feeds on one port;
  `federation` and `upstream` ports still serve one. `[split] default`
  (`"auto"` or 0 to 100, default `auto`) is the split of a password without
  one, and `[split] auto_upstream_bps` (default 0) what `auto` routes until
  step 6. Passwords: `split=<0..100>`, `split=auto`, `path=federation`,
  `path=upstream`, `x`; conflicting options, `upstream=` and a second worker
  with a different split on one connection are refused. Each session follows
  both feeds through `hub_api::split::Router` (§5.3, "As built"). Workers
  stay a row per path in the store; `/miner` shows each worker once, its
  counters summed, with `path` (its session's now), `split`,
  `split_upstream_bps` and `switches` while connected, `work_today` and
  `by_path`, and the dashboard shows split, path and today's upstream share.
  `/hub` gains `stratum.split` and `split` (`default`, `auto_upstream_bps`,
  `auto_from: "config"`). Metrics: `hb_path_accepted_work_today{path=...}`
  and `hb_split_switches_total`. Audit rule 2's receipt parity counts the
  miner's receipts on both paths against its accepted shares. Tests: the
  property test and router, password and ceiling unit tests in
  `hub_api::split` and `hub_api::stratum`, and `tests/upstream.rs`: a hub
  with a split port and an upstream port, CPU miners with `split=50`,
  `path=federation`, `path=upstream` and `x` (`auto` at a configured 25%)
  on the split port and `x` on the upstream port; `split=50` within
  ± 0.5 pp of 50% of its receipted work and `x` within ± 1 pp of 25% (two
  runs of 2,000 shares: 49.95% and 49.95%, 24.85% and 25.34%; about 220 s),
  the single-path workers on
  their path only, every share's path the path of its job's snapshot, the
  refusals over a raw connection, the API and metrics, federation audits
  (rules 1 to 7) for the split and federation workers and upstream audits
  (rules 1 to 4) for every worker that mined upstream.
- *Not yet:* publishing 38381 events to relays (no relay client; the events
  are served and can be rebuilt), the retention of upstream receipts (kept
  until step 5 settles their days), and `split=auto` from the share chain
  (step 6).

**Status (2026-10-31): steps 3 and 4 are built, in full-template mode**
(amendment 18). TDR 06a §0 moved step 4 into step 3: SRI's JDS refuses
coinbase-only, so the hub declares its whole template.

- *The link.* `hub_api::sv2_upstream` on the crate `sv2-link` (Noise
  transport, the Job Declaration client session, the SV2 coinbase, and the
  mock pool behind feature `sim`; SRI's stratum v1.12.0 / sv2-apps v0.8.0
  crates pinned with `=`), driven by `[upstream]` (§5.10's `pool`, `jds`,
  `authority_pubkey`, `user_identity`, `mode`, `outage_solo_secs` and
  `commit_root`, plus `nominal_hashrate`, `token_pool`, timeouts and
  `retry_secs`; the terms keys wait for step 5). One session: the pool's
  mining port (one extended channel, `max_target` the easiest target the
  hub's upstream ports allow, 8 bytes of extranonce for the hub) and its JDS,
  reconnected with backoff. Without `[upstream]` the path mines solo jobs as
  in step 1.
- *Job sets.* Per tip and per `template_refresh_secs`: an upstream snapshot,
  the node's template (GBT now parsed with wtxids, and every template carries
  a witness commitment), the coinbase of §5.2 with the extranonce last
  (`/hashbridge/` tag in `coinbase_prefix`, the pool's output carrying the
  whole value, the `HBR1` root, the witness commitment), `DeclareMiningJob`
  (answering `ProvideMissingTransactions`), `SetCustomMiningJob` at once. The
  Stratum V1 job goes out when the pool takes the job, with the bound
  target's difficulty as its ceiling; shares are credited at no more.
  `min_ntime` is fixed per tip and moves only when 6,600 s old. The ceiling
  never takes a session below its port's `min_difficulty` (lab, 2026-10-31:
  an idle channel's target fell to the CPU port's floor and an S21 sent
  1/65536 stopped hashing); a session held at its floor above the pool's
  difficulty is credited at the pool's, and once 16 such shares come in a
  minute the hub sends `UpdateChannel` (the larger of `nominal_hashrate` and
  the minute's work) and declares the next job set as soon as the new target
  arrives (TDR 06a §5.2).
- *Shares and blocks.* Pool-target shares are queued before local
  accounting; `pool_shares` keeps each one's verdict (`pending`,
  `submitted`, `accepted` by batch, `rejected` with code, `unconfirmed`,
  `dropped`). Shares on a tip the hub's node has left are not sent, and
  what is queued goes out before a job set on a new tip (the pool stales the
  older jobs when it takes it; the devnet test found the block's own share
  rejected `stale-share` before this ordering). A block on a custom job goes
  to the hub's bitcoind, then `PushSolution`, then the pool. Since step 5 a
  share on a tip the path has left is refused as stale before it is queued
  or credited (step 5 status below), so the `stale-tip` drop only counts
  races.
- *Outages* (§5.2). A changed channel re-declares at once; `stale-chain-tip`
  is retried on the hub's newer tip (at most twice in a row); every other
  failure, a repeat, a timeout or the link going down opens an outage: solo
  jobs for `outage_solo_secs`, then split ports route all work to the
  federation (upstream ports stay solo), until the pool takes a custom job.
  `upstream_outages` records each; `GET /upstream/outages` and
  `GET /upstream/statements` (per day: pool shares by verdict, rejections by
  code, accepted work, outages; §5.11's payments and obligations wait for
  step 5) serve them. `/hub` shows the upstream config and link; metrics
  `hb_upstream_*`. Database schema 5.
- *Tests.* Unit tests: the engine's coinbase rebuilt by SRI's
  `ExtendedChannel` to the miners' bytes and txid, a share validating there,
  the JDS's rebuild, the block with its witness commitment; `min_ntime`;
  failure classification; the router's move when a path closes; the store.
  `tests/sv2.rs` against `harness::sv2_sim` (the mock's tip follows
  `SimChain`, which now has a mempool): custom jobs, `ProvideMissingTransactions`,
  batches, blocks, rejections, a target change binding later jobs only, prefix
  changes, audits (federation rules 1 to 7, upstream 1 to 4) and the split;
  and the outage path for refused declarations (solo, then federation
  routing, then recovery), a refused custom job, a repeated
  `stale-chain-tip` and a dropped connection.
- *Coinbase-only* stays an optional later mode (TDR 06a §5.8) for a pool
  that accepts it; none is known. `[upstream] mode = "coinbase_only"` is
  refused until then.
- *For the lab run against `pool_sv2:v0.8.0`:* the `max_target` the hub
  sends (from its ports' `min_difficulty`) against SRI's vardiff and
  `shares_per_minute`; the `/hashbridge/` tag in `coinbase_prefix` (the
  probe's tag passed); `checkBlock` on our coinbase with the root and witness
  commitment; `stale-chain-tip` answers around new blocks (the JDS on the
  pool's node, which learns blocks the hub finds over P2P); share batches and
  the `pool_shares` verdicts against the pool's monitoring API; a block found
  on a custom job reaching both nodes; an outage when the pool is stopped and
  the recovery when it returns.
- *Not yet:* `UpdateChannel` following the upstream hashrate, backup pools,
  arrangement 2, pruning `pool_shares`, `scripts/sv2-smoke.sh`.

**Status (2026-10-31): step 5 is built** (amendment 19).

- *Terms.* `[upstream]` gains `scheme` (`fpps`), `pool_fee_bps`,
  `payout_address` (default the hub's payout script) and `settle_days`
  (default 1). The hub publishes its terms as kind-1383 events, hash-chained,
  at start whenever the config differs from the newest version: version 1
  in force at once, a change 24 h later (§5.6, "As built").
  `GET /upstream/terms`.
- *Obligations.* `settle_days` after a UTC day closes, and once it is final,
  the hub computes the day's rate from its node (`getblockheader`,
  `getblockstats`) and each miner's obligation per terms version from its
  upstream receipts (§5.7, "As built"), and writes the day's rate, the
  obligations (`upstream_days`) and the ledger entries (`path = upstream`,
  `period_day`: credit `V`, donation and hub fee off it, the project's
  donation) in one transaction. Mode A pays the miner's one balance.
  `GET /upstream/days/:miner`. The chain reads run outside the engine lock,
  in an accounting loop (`hub_api::engine::fpps::run`): a round is planned
  under the lock, the chain read without it (a day's headers and stats kept
  across retries), and the result applied under it, or dropped if the scan
  or the next day moved meanwhile. Under the lock stay the day's work summed
  in SQL on a partial index and the transaction: 0.95 s and 0.14 s for a day
  of a million receipts from 1,000 miners.
- *Stale upstream shares* (from the lab run against `pool_sv2:v0.8.0`,
  where 631 of 1,209 pool shares were dropped `stale-tip` yet credited on a
  chain with a block every 0.8 s). A share on an upstream job whose tip the
  path has left is refused as stale (Stratum error 21), with no receipt and
  no credit: the tip of the newest upstream job issued, and for a custom job
  also of the newest job set declared to the pool (`queue_pool_share`'s
  test, so credited upstream work and work sent to the pool agree). A block
  the hub's node took is not stale, and a path switch on one tip
  (`clean_jobs = false`) stays valid. The obligation covers only work a
  pool could pay; FPPS pools do not pay stale shares either.
- *Payments and statements.* The hub reads each new block for outputs
  paying its upstream payout script outside coinbases (`upstream_payments`,
  by the day of the block; a reorg rewinds the scan) and needs nothing from
  the pool but the chain. `GET /upstream/statements` gains per day the
  rate, the obligation, `pool_value_sats` (the FPPS value of the work the
  pool accepted, at the same rate), the payments, and running totals since
  the first day with `carried_sats` (obligations less payments): reconciled
  cumulatively. Importing a pool's statement is not built.
- *Audit.* Rule 8 and rule 9 on the upstream path, rule 5 with the upstream
  dues on both (§5.6 and §5.7, "As built"); `[rules] terms_file` keeps the
  terms chain between runs. `fpps_short` is caught by rule 9 as soon as its
  day is settled, and by rule 5 too once the day's dues are past due;
  `late_terms` by rule 8 alone.
- *Tests.* `fixtures/v1/upstream-fpps.json` (rates for a first day without
  blocks, a day after a gap, a retarget day, a day without blocks and a day
  not final; `V` past 256 bits; obligations across days and terms versions;
  the terms chain and a late version) in Rust, pyledger and
  `tests/fixtures.rs`; unit tests of the method, the terms chain, the
  engine's settlement, staleness and payment scan, and schema 6;
  `tests/fpps.rs`: a split hub mining for the mock pool on a clock started
  just before midnight, both workers mining both days, the days settled,
  the test paying as the pool, the hub paying its miners: an honest hub
  passes rules 1 to 5, 8 and 9 on the upstream path and its split miner's
  federation audit passes; `fpps_short` fails rule 9 (and 5 once due),
  `late_terms` rule 8 alone. `tests/sv2.rs` refuses a share on the old
  tip's custom job after a new job set is declared.
- *For the lab run:* a lab hub database from steps 3 and 4 holds upstream
  receipts from before terms version 1, which rule 8 fails (and the hub does
  not value); start the upstream audit from a fresh hub database, or accept
  that finding. Set `[upstream] pool_fee_bps = 200` and `settle_days` to
  what the simulator does (it settles a day 120 s after it closes: 0), and
  check the simulator's statements (`hb-fpps-sim-statement/1`) against
  `/upstream/statements`: per day its `rate` (`reward_per_block_sats`,
  `bits`, `source`) against the hub's, its `fpps_sats` against
  `pool_value_sats` (the pool counts `validated_work_sum`, the hub its
  accepted pool shares), its payment against the day's `payments`, and
  `carried_sats` over several days. The node needs `getblockstats` for
  every block of a day (not pruned past it).
- *Not yet:* importing pool statements, backup pools, PPLNS pass-through
  (step 8), arrangement 2 (step 7), and revisiting a settled day after a
  reorg deeper than its finality.

**Status (2026-10-31): step 6 is built** (amendment 20).

- *`split=auto`.* `hubledger::split_auto` (method `hb-auto-1`, §5.4 "As
  built"); `[split] auto_target_blocks_per_month`, `auto_floor_bps` and
  `auto_share_interval_secs` replace `auto_upstream_bps` and join `default`
  in the terms (`split` in the kind-1383 content); a split port offers auto
  only with `[upstream]` and `[sidecar] api_url`. The hub's loop
  (`hub_api::engine::split_auto::run`) reads the node's `/share_headers` off
  the engine lock once a day, stores the day (`split_auto`, schema 7) and
  routes auto workers at `1 − f_t`, at the floor until then; sessions read
  the day's value at each routing decision. `GET /split/auto`, `/hub`'s
  `split.auto` (parameters and today's status, `f` and upstream share), the
  dashboard's header strip, and metrics `hb_split_auto_upstream_bps` and
  `hb_split_auto_pending`. Work credited in an upstream outage is left out
  of the routing's day work.
- *Audit.* Rule 10 in the federation audit (§5.8 "As built"), with the
  auditor's `[miner] split` and `--split`, the outages reported and each
  day's work, target and verdict in the report; rule 7 two-sided.
- *Cheat.* `skew_split` routes every split strictly between 0 and 100%
  (`auto` included) 300 bps more to the federation: rule 10 alone.
- *Tests.* `fixtures/v1/split-auto.json` (a share chain over eight days: no
  shares, mid-range, a retarget with a drifting share target, one share with
  a regtest's Bitcoin bits left out, below the floor with a share dated
  ahead and below the next day's range, a gap, a day of regtest bits all
  kept and clamped at 1, not final; the Bitcoin-target filter at exactly 4×
  either way and just past it, and with an even count; the share ratios;
  the rounding at each boundary; the terms with split parameters, an
  unusable one and a legacy one) in Rust, pyledger and `tests/fixtures.rs`;
  unit tests of the method (ADR-006's figures, rounding, the range and
  finality, the filter, the parameters by day), the engine (the floor until the day's value, once a day, dropped
  across midnight, retried, `/hub` and `/split/auto`; the cheat; outage work
  left out), a split session's auto target, the store (schema 7), rule 10's
  day and 30-day checks with outages, and rule 7's bounds (the decay over
  three windows, half and all federation work receipted upstream);
  `tests/split_auto.rs`: a hub on `harness::pool_sim` and the mock SV2 pool,
  a clock started before midnight, `split=50` and `split=auto` miners: the
  first day at the floor, the second at `f = 40%` (60% upstream), both days
  settled and paid, rules 1 to 10 passing for both miners, and `skew_split`
  failing rule 10 alone.
- *For the lab run:* `lab/README.md` (`split=auto` on the signet): set
  `auto_share_interval_secs` to the node's share spacing and
  `auto_target_blocks_per_month` to about twice the day's `E` before the
  run; check that `/split/auto` gets a value a few minutes after each UTC
  midnight, its `left_out` (the signet retargets several times a day), and
  that the auditor's rule 10 recomputes the same `f` from `p2pool-a`'s API;
  audit each miner with `lab/audit.sh`'s `SPLIT=` (the S21's `split=50`, the
  auto CPU miner with `P2POOL_API`) across at least one midnight; stop the
  pool for longer than `outage_solo_secs` once and check that rule 10 lists
  the outage and still passes.
- *Not yet:* the known limitations of §8 item 13, and an hourly cadence
  (§8 item 7).

## 8. Open questions and risks

1. **No confirmed FPPS pool with JD.** DMND has JD in production and pays
   SLICE (PPLNS-like), where U2 does not apply. Braiins is FPPS, but its JD
   status is unconfirmed. Ask Braiins before step 5 is used on mainnet. If no
   FPPS pool takes declared jobs, arrangement 1 runs pass-through (step 8
   moves up) and the hub publishes that miners trust the pool's figures.
2. **Coinbase-only acceptance.** Each pool decides whether it takes
   coinbase-only jobs. A pool that takes only full-template jobs makes step 4
   a prerequisite.
3. **How FPPS pools pay custom jobs.** A pool may pay a declared job by the
   template's own fees rather than the day's mean. Our node's mempool then
   moves the hub's margin. This does not change U2, but the hub's statements
   should show it.
4. **`hb-fpps-1` choices:** the chain-mean fee term and the harder target on
   retarget days (§5.7). Confirm, or name a pool-reported term in the terms
   instead (unverifiable). *Decided in step 5: built as proposed, with the
   day's block range, finality and the first-day rule of §5.7's "As built".*
5. **Terms by time rather than a receipt field** (§5.6). It deviates from
   ADR-006 §7's wording. A receipt field would be a format change across Rust,
   fixtures and pyledger for little gain. *Decided in step 5: by time, and
   version 1 takes effect when published.*
6. **Outage policy:** the 10-minute solo window, then routing to federation,
   with outages exempt from U3 but published.
7. **`split=auto` cadence:** daily from the previous day's shares (proposed) or
   hourly. Hourly is more responsive but harder to audit. *Decided in step
   6: daily, one value per UTC day from the day before's main-chain shares
   once that day is final on the share chain, so rule 10 compares each day
   with one target; ASERT already smooths the input.*
8. **Arrangement 2 cost.** One token per account per job set, and one
   declaration each in full-template mode. Pools' per-connection channel
   limits are unknown, and so is KYC on miner accounts. ADR-006 already lists
   these questions.
9. **SRI churn.** Every protocol crate has bumped its major version at each
   release (`mining_sv2` reached 12 in September 2026; `main` is at 13). Pin
   exact versions of one release set and budget an upgrade per SRI release.
   The apps are labelled alpha.
10. **Bitcoin Core versions.** The pool side of the lab needs Core 30 or 31
    with IPC. `bitcoin_core_sv2` 0.6.0 refuses v32, and `sv2-tp` 1.1.2 dropped
    v30. The hub stays on GBT and is unaffected. The lab's 28.1 should move to
    31.2 anyway, as a separate change.
11. **Custody.** Arrangement 1 keeps the hub custodial for one distribution
    period of upstream earnings. The phase plan 4.3 gates apply to any hub with
    an upstream path.
12. **Statements.** There is no standard pool statement format: per-pool
    adapters or a manual import (`hb-hub upstream import-statement`). A
    read-only account view, where a pool offers one, could be listed in the
    terms.
13. **`split=auto`'s known limitations** (step 6, §5.4 "As built", updated
    amendment 48/52). *Pending carries yesterday's fraction:* until a day's
    value is computed (minutes after midnight, or longer if the share chain
    stalls), auto carries yesterday's `1 − f_{t−1}` (falling back to the floor
    only when no prior day exists), and a miner whose day's work falls mostly
    inside the pending window may fail rule 10 against `1 − f_t` when
    `|f_t − f_{t−1}| > 200 bps` (ADR-0008). *Parameters change the day after:* a change of the split terms
    applies from the first UTC day that starts after its 24 h delay, and a
    hub whose terms predate step 6 has no auto parameters until its new
    version is in force. *A value is stored once:* a share chain
    reorganisation deeper than 10 shares after a day was computed makes the
    hub's value and the auditor's recomputation differ (seen in the lab on
    2026-11-01: a share chain restarted from genesis after the hub had
    computed the day, so the auditor found no shares for the day before and
    recomputed the floor, and rule 10 failed a hub routing correctly by its
    stored value). Also, a day whose
    Bitcoin target moves more than 4× from its median loses its extreme
    shares from the mean.

Spec amendments to record when this lands (`implementation-status.md`): spec
§11's two listeners become one port with per-worker routing; the reference
`[[stratum]] path` and `[upstream] jd_client_endpoint` keys are replaced by
§5.10; Nostr kind 1383; audit rules 8–10 and rule 5's upstream dues; the
`ledger_entries.period_day` column.

## 9. Sources (checked 2026-10-31)

- crates.io API (`/api/v1/crates/<name>`): versions, dates, licences,
  `rust_version`, targets and dependencies of every crate in §2.
- `github.com/stratum-mining/sv2-apps` `main` and release v0.8.0
  (2026-09-17): README, `rust-toolchain.toml`, `miner-apps/jd-client/`
  (README, `src/lib/mod.rs`, signet config), `pool-apps/pool/` (README, signet
  configs), `pool-apps/jd-server/README.md`, `bitcoin-core-sv2/README.md`,
  `docker/`, `stratum-apps/src/monitoring/`,
  `integration-tests/tests/jdc_coinbase_only_custom_job.rs`.
- `github.com/stratum-mining/stratum` `main`: crate manifests,
  `sv2/channels-sv2/README.md`.
- `github.com/stratum-mining/sv2-spec` (last commit 2026-10-15): chapters 05,
  06, 09 and `extensions/0x0002-worker-specific-hashrate-tracking.md`.
- `github.com/stratum-mining/sv2-tp`: README, releases v1.0.4 to v1.1.2
  (2025-11-21 to 2026-09-30).
- Bitcoin Core: GitHub releases (2026-04-20 to 2026-10-28) and
  `bitcoincore.org/en/releases/30.0/` ("IPC Mining Interface").
- Docker Hub `stratumv2/*` tags.
- TFTC, 2026-06-25: `tftc.io/stratum-v2-job-declaration-first-block-dmnd-gomining/`.
- D-Central, support matrix (last reviewed 2026-08-20),
  `d-central.tech/data/stratum-protocol-matrix/`, against its deployment
  tracker `d-central.tech/stratum-v2-deployment-tracker/` on Braiins JD.
- Braiins Academy rewards FAQ, `academy.braiins.com/braiins-pool/faqs/rewards`
  (undated, read 2026-10-31).
- DMND, `dmnd.work/slice.html` ("Payout system — PPLNS + Job Declaration"),
  seen in search results; 404 on 2026-10-31.
- `github.com/OCEAN-xyz/datum_gateway`, release v0.5.1beta (2026-10-19).
