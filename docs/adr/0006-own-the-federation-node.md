# ADR-006: Own the federation node: a HashBridge fork of P2Poolv2

Status: **accepted**, 2026-10-30. Supersedes ADR-001's "fork only if declined"
for the sharechain, and ADR-005's stratum proxy once step 4 below lands (the
proxy stays as the interim path until then). Keeps ADR-004's payout rule as the
base of the window weights. Amends spec §11's fixed per-stage upstream ratios
and two-listener routing (§5 below). Code map: `docs/tdr/04-fork-code-map.md`.

## Context

- **P2Poolv2 is pre-mainnet, with no committed date** (TDR 01, lab 0.2). ADR-001
  planned to propose `hub_ledger_root` upstream and fork only if declined. The
  RFC is drafted but not posted, and waiting on it puts mainnet on someone
  else's timeline.
- **Two consensus changes we need are larger than a patch.** A validated ledger
  root in the share header, and per-share payee lists so the coinbase pays a
  hub's miners directly. Both change the share format and need a new genesis
  (TDR 01 §3). ADR-005's scriptSig root is a tag no peer checks.
- **Hub custody does not scale and is the hard part of going to mainnet.** In
  one day of lab 0.2, crediting every 120,960-share window to the hub's ledger
  grew the hub database to 3.2 GB and 6.9 million ledger entries, and made the
  hub CPU-bound. Custody is also what the wallet-hardening and legal gates
  (phase plan 3.7, 4.3) exist for. Paying miners in the coinbase removes most
  of it.
- **Adoption depends on onboarding and income, not on the sharechain.** Below
  about 1 EH/s the federation finds blocks rarely, so miners live on the SV2
  Job Declaration upstream path (spec, Stage 0). Miners will not install an
  app or manage keys to try a pool. Hub operators will not run a stack that
  takes a day to set up.
- **The code is MIT/Apache.** A fork can stay MIT/Apache and still ship inside
  this AGPL project, and fixes can still flow both ways.

## Decision

### 1. Fork P2Poolv2 at v0.16.2 and own the consensus

- Fork `de1c1c73` into a repository we control (working name `hashbridge-node`).
  The fork keeps the MIT/Apache licence.
- **New genesis and network magic per network** (private signet, Testnet4,
  mainnet). It never peers with upstream P2Poolv2.
- Consensus parameters move into a committed `params.toml` whose hash is in the
  genesis share (phase plan 2.5): share interval, window, maturity skip, uncle
  depth, output cap, dust floor and share version.
- Upstream fixes are cherry-picked where they apply. Generic improvements go
  back upstream: the per-session pool signature patch, and the RFC as
  information. There is no compatibility promise.

### 2. Cut what a hubs-only federation does not use

Only hubs connect to the node, and only over IPC. From the code map (TDR 04):

- **Keep:** P2P, headers-first sync, fork choice, the core store, validation,
  ASERT, and the mining pipeline inside `stratum/work/` (templates, coinbase,
  commitment, block submission) as node services behind IPC.
- **Cut:** the stratum server (sessions, vardiff, handlers), Hydrapool
  accounting and stats, the dashboard and websocket API, Kademlia and DNS
  seeds, and **the sharechain transaction layer**. That layer exists so miners
  can trade share units; no wallet or spend path uses it and the payout never
  reads it. Cutting it drops six column families, the UTXO store, script
  verification and the `bitcoinconsensus` C++ dependency.
- **Shrink:** the read API to what auditors need, the config, the CLI.
- **Fix:** a persistent node key (it regenerates on every start) and the DNS
  transport (only IP peers work today).

About 26,000 production lines become roughly 14,000 to 17,000. A smaller
codebase is also a smaller security review (phase plan 3.7).

### 3. The node is the sidecar again

The hub talks to its node over the spec §9 CBOR IPC (`fed_sidecar::ipc`, already
built and tested against the simulated sharechain). It no longer acts as a
Stratum client. The hub sends a snapshot root and its payee list, receives the
coinbase spec, submits hub-shares, and receives acks, blocks and payouts. The
proxy and `mining.set_pool_signature` become unnecessary on this path (removed
in step 6). As built, two pieces stay: window reconstruction from the read API
(`fedwatch`), because the IPC carries no payouts and the hub attributes each
block's window itself (TDR 05 §4), and `/hubshare` proofs, which audit rule 3
reads. The hub validates nothing the node validates.

**Amendment to spec §9 (step 3).** The node owns the template, not the engine.
P2Poolv2 builds its coinbase, commitment and template merkle branches from its
own `getblocktemplate`, and its peers check them, so an engine-owned template
would mean rewriting that pipeline for no gain. Hub and node share a bitcoind
in every deployment. The IPC keeps spec §9's framing (4-byte big-endian length,
CBOR envelope `{v, id, msg}`, refuse a version mismatch) with this message set,
version 2:

| Direction | Message | Purpose |
| --- | --- | --- |
| hub → node | `Hello {token, payout_address, agent}` | Authenticate (shared token) and name the hub's payout address |
| node → hub | `Welcome {extranonce1, extranonce2_size, version_mask, network, genesis}` | The hub splits `extranonce2` between itself and its miners, as the proxy did |
| hub → node | `SetRoot {snapshot_seq, root}` | Commit this snapshot root in every job until the next one |
| node → hub | `Work {job_id, …notify fields…, share_bits, snapshot_seq}` | Pushed after each `SetRoot` and on every new template or share-chain tip, never before the first root |
| hub → node | `Submit {job_id, extranonce2, ntime, nonce, version}` | A miner share that meets `share_bits` |
| node → hub | `SubmitResult {job_id, hash, share, block, reason}` | Whether it became a share and whether it met the bitcoin target |
| node → hub | `Error {message}` | Before closing |

Work names the snapshot it commits, so the hub never guesses from the coinbase
and never holds jobs. On the hub, the link calls the engine's existing upstream
hooks, so the ordering invariants and hub-share proofs are unchanged. Until
step 4 the root still travels in the coinbase scriptSig as `"HBR1" || root`.
The simulated sidecar's version-1 message set stays for the devnet until
step 6.

### 4. Consensus changes

1. **`hub_ledger_root` in the share header**, committed and validated for
   presence and length. Peers cannot check what a hub's ledger contains; the
   auditor does (rules 1 to 5).
2. **Per-share payee list.** A share carries up to `max_payees` entries of
   `(script, weight)`, committed by hash in the header. The share's window
   weight (ADR-004: `10·d`, uncle terms unchanged) is split across its payees
   by weight, then summed per script across the window as today. The hub
   derives the list from the snapshot it commits: miners whose expected payout
   clears the dust floor. A **fallback script**, the hub's own, takes the rest.
3. **Dust floor and output cap.** A payee whose amount in a block is below
   `dust_sats`, and the smallest payees beyond `max_outputs`, are folded into
   their share's fallback script. The hub holds only those folded amounts and
   credits them to its ledger, so custody is bounded to sub-dust balances.
4. **PPLNS stays.** It is the only scheme a sharechain can run without a
   reserve. Window length and maturity skip become per-network parameters. The
   two-week window is revisited for low hashrate before Testnet4.

### 5. Miners split work between federation and upstream, per worker, at the hub

Not consensus. There are two paths, and templates stay local on both:

| Path | Paid by | Custody | Variance |
| --- | --- | --- | --- |
| `federation` | The coinbase, directly (fallback to the hub below dust) | None above dust | High until the federation is large |
| `upstream` | The upstream pool (FPPS or PPLNS), through the hub's SV2 JD client | See 5.3 | The upstream's |

#### 5.1 A split per worker

A worker's work is divided between the paths by a ratio, `split=<upstream %>`.
`path=upstream` and `path=federation` are shorthands for 100 and 0. The hub
already builds one job per path, so it serves both on the same connection: each
new job goes to the path furthest below its target fraction of the worker's
accepted difficulty. The ratio therefore holds in work, not time. Switching
happens at the normal job refresh with `clean_jobs=false`, so the miner's
in-flight shares stay valid and stale shares do not rise.

This replaces the spec's two listeners per path and amends spec §11 ("Why SV2 JD
is the fallback"), which kept reassigning workers inside one pipeline out of
scope. One port serves both paths. Each accepted share is credited to the ledger
of the path whose job it solved, so the per-path ledgers (spec §8) are
unchanged.

#### 5.2 `split=auto`: the hub sets the ratio from the federation's size

The federation fraction is

```
f = clamp(E / target, floor, 1)
```

- `E` is the federation's expected blocks per month, from the sharechain
  difficulty (already averaged by ASERT) and the Bitcoin difficulty.
- `target` is the block rate the operator considers budgetable. At 10 blocks a
  month, monthly federation income varies by about ±30% (one standard
  deviation).
- `floor` is the minimum federation fraction (phase plan 4.2's 10%), so auto
  miners always add hashrate and the federation can grow from zero.

`f` moves continuously with federation hashrate, so miners move over gradually
as it grows and gradually back if it shrinks. There is no threshold: a switch at
a fixed hashrate would keep the federation from ever reaching it (the miners
waiting are the hashrate it needs) and would turn a dip into an exodus. This
replaces the fixed per-stage ratios in spec §11 with a formula that passes
through them. With `target` at 10 and a 1 ZH/s network, an auto miner sits at
the floor at 100 PH/s, mines about 40% federation at 1 EH/s, and mines all of
its work there from about 2.3 EH/s.

`auto` is the default for new miners. The operator can set a different default,
`target` or `floor`. The dashboard shows the live `f` and, for the federation
part, expected time to the next block rather than a daily figure (spec §11).

Moving work between paths costs no expected income under PPLNS: shares already
in the window keep paying after a miner moves away. What changes is timing.
Newly federated work starts paying after the maturity skip and spreads across
the window.

#### 5.3 How upstream earnings reach a miner

Three arrangements, from simplest to least custodial:

1. **Hub account (default).** The hub mines into its own account at the
   upstream pool, which pays the hub on the pool's scheme and schedule. The
   hub keeps the upstream ledger and publishes hub-signed snapshot headers
   (spec §8). It records each upstream payment against the snapshots for the
   period it covers, deducts the donation and any hub fee, and pays each miner
   by batched transaction to the address in their username on its distribution
   policy (7 days or a published minimum, phase plan 4.3). The hub holds funds
   between the pool's payout and its own distribution. The auditor checks the
   split. It cannot check the amount the pool paid, so the hub publishes signed
   copies of its pool statements, and the miner still trusts the pool's figure.
2. **The miner's own pool account (opt-in).** The miner adds
   `upstream=<pool username>`. The hub opens a separate SV2 channel under that
   username and still declares its own template, so the pool pays the miner
   directly. The hub holds nothing and there is nothing to audit on this path.
   This costs onboarding (a pool account, a fourth field), and the hub cannot
   take a fee in the payout, so it is meant for larger miners.
3. **Per-channel payment by the pool (future).** SV2 channels carry a user
   identity. If an upstream pays each identity under the hub's account
   directly, arrangement 1 loses its custody. This is a question for each pool
   in phase 4, not something the hub can build alone.

For a split worker, the upstream part follows the miner's upstream arrangement
and the federation part follows the coinbase rules in §4.

At today's federation sizes a small miner is custodial on both paths. A
Bitaxe's federation part falls below the dust floor and is folded to the hub.
"No custody" holds once the federation is large or the miner is.

### 6. Onboarding a miner takes three fields

- **URL:** the hub's Stratum address.
- **Username:** `<bitcoin address>[.worker]`. The address is the payout
  destination and the miner's identity. There is no app, key or binding step.
- **Password:** `x`, which takes the operator's default (`split=auto`), or
  options such as `split=70`, `path=federation`, `path=upstream`,
  `upstream=<pool username>` or `d=<difficulty>`.

Optional extras, for miners who want them: an npub binding (spec §8) for
privacy, alias usernames, a donation rate, and a stable identity across payout
address changes. The auditor runs from the address alone: hub URL, address,
and the miner's own Bitcoin node or a public block source.

Hub operators get one command: `docker compose` with Bitcoin Core, the node and
the hub, and a `join` step that writes the network's seeds and `params.toml`
(phase plan 3.1).

### 7. What the auditor checks on top of rules 1 to 5

The analyses below need five checks the spec does not have. Each uses only
signed hub data, the sharechain and the Bitcoin chain:

- **U1, upstream terms.** The hub publishes its upstream terms as a signed
  Nostr event: pool, payout scheme, arrangement (§5.3), pool fee, hub fee,
  donation and `effective_from`. A change takes effect no sooner than 24 hours
  after it is published, like payout script changes (spec §10). Receipts name
  the terms they were credited under. A credit under terms not published in
  time fails.
- **U2, upstream obligation by work.** With an FPPS upstream, what the hub owes
  a miner is fixed by the miner's receipted difficulty: the pool's FPPS rate
  for that day (subsidy and difficulty from the chain, the pool's published fee
  term), less the published hub fee and donation. What the pool actually paid
  the hub does not enter into it, so the hub carries any shortfall, as any FPPS
  reseller does. A PPLNS upstream is pass-through and rests on the pool's
  statements. Arrangement 1 therefore defaults to FPPS upstreams.
- **U3, split.** Receipts carry their path. Over a day, the miner's receipted
  difficulty per path must match the declared split, or the `auto` fraction the
  auditor computes from the sharechain and the hub's published `target` and
  `floor`, within a statistical bound.
- **F1, payee list.** Every hub-share's payee list must follow from the
  snapshot it commits, by a deterministic rule: leaves sorted by score, the
  largest `max_payees` listed at `score / total`, the rest folded to the
  fallback script. The miner's script must be the address in their username.
- **F2, work conservation.** The scores a hub credits over a period must be
  consistent with the work its hub-shares prove on the sharechain (a Poisson
  bound on hub-share count for the claimed difficulty). This is what catches
  scores credited to miners who do not exist.

## Scaling

Rough numbers for a 1 ZH/s network, 10-second shares and the current window.

**The sharechain does not grow with hashrate.** It makes 8,640 shares a day at
any size, and difficulty absorbs the rest. Bandwidth, storage and validation
are set by share size, not hashrate.

**Hubs need a minimum size to be paid smoothly.** A hub's miners are paid
through the hub's shares in the window. About 10 shares per window (±30% per
block) needs 1/12,000 of the federation: 83 TH/s at 1 EH/s, 830 TH/s at
10 EH/s. Smaller hubs are paid correctly but lumpily. This pushes small
miners toward larger hubs, as in any pool.

**The coinbase output cap is the real ceiling on non-custodial payout.**

- 500 P2TR outputs take about 21,500 vB, 2% of a block. At 50 sat/vB the fees
  displaced are about 0.01 BTC, 0.3% of a block's reward, shared by all payees.
- A miner's amount per block is about `reward × m / H_fed`. With a
  10,000-sat dust floor, a miner clears it from 31 TH/s at 1 EH/s of
  federation and from 310 TH/s at 10 EH/s. A Bitaxe never clears it above
  40 PH/s.
- Past 500 payees, the cap rather than the floor decides. With 5,000 equal
  miners, 90% fold. So the federation pays its largest ~500 payees directly at
  any size, and the long tail stays with each miner's hub, custodial but
  bounded per hub. Paying that tail without custody is mode B or Lightning
  work, not sharechain work.

**Window computation must be incremental.** A window of 120,960 shares with up
to `max_payees` entries each is millions of terms. The node keeps per-script
totals per chain tip, adding a new share's payees and evicting the oldest
share's, with an undo log for reorgs and uncles. `AddressKeys` becomes a hash
map (TDR 04 §2).

**Share bodies grow.** A payee entry is about 43 bytes. At 256 payees plus a
500-output coinbase, a share body is about 33 KB, a window's bodies about 4 GB,
and relay about 285 MB a day per peer link in the worst case. Pruning beyond
the window already exists. If it matters, a share can reference an unchanged
payee list by hash.

**The hub's own database is the next limit.** Window crediting goes away, but
receipts remain: about 5,760 per worker per day at one share every 15 s, so
1,000 workers make 5.8 million a day. They must be kept until their snapshot's
window is paid and audited (about three weeks). Snapshots need keeping only if
a hub-share committed them. Beyond a few hundred workers a hub needs receipt
aggregation per worker per snapshot, a longer share interval for receipts, or
Postgres (phase plan load test).

**Upstream.** Arrangement 1 is one SV2 channel per hub. Arrangement 2 is one
channel per opted-in miner, and pools' per-connection limits are unknown.

## Malicious hub operators

The spec's position stands: the hub stays trusted for a bounded amount, and
every cheat becomes a signed, publishable contradiction. What ADR-006 changes:

| Cheat | Caught by | What remains |
| --- | --- | --- |
| Point the upstream at another account or pool and keep the difference | U2: the hub owes the published FPPS rate on the miner's work, whatever the pool paid. U1: the pool and terms are published in advance. | A PPLNS upstream is pass-through, so the miner trusts the pool's figures. |
| Change pool, fee or scheme without notice | U1 | None, beyond the 24-hour notice. Miners leave if they object. |
| Move a miner's work to the path that suits the hub | U3 | Statistical: small skews show only over days. |
| Undercount or drop a miner's shares | Rules 1 and 2, and the device's accepted count against receipts | A miner who never runs the auditor. |
| Arrangement 2: open the channel under another username, or skim part of the work | The miner's own pool dashboard, against the device's hashrate | Skims within the pool's hashrate-estimate noise. |
| Omit, underweight or substitute a miner in the payee list | F1, on the proof-of-work sharechain, from the address alone | None. |
| Credit fake miners to dilute real ones | F2 | Statistical: `2% + 5.5/√λ` of federation work per audited span (`~57%` at `λ = 100` hub-shares/day, `~19%` at `λ = 1,000` over a two-week window for a 1% hub, `~9%` at `λ = 6,000`/month, `~5%` at `λ = 30,000`, approaching `2%` for large hubs; Amendment 55). |
| Inflate the dust or output cap to fold more into its own script | Consensus: both are `params.toml` values peers enforce | None. |
| Keep folded dust and upstream earnings (exit) | Rule 5 flags overdue balances | One distribution period of upstream earnings plus folded dust. This is the trust the hub keeps. |
| Change the payout rule in its own node | Peers reject a coinbase that does not match the window | None. |
| Withhold blocks | Nothing technical, as in any pool | Same as spec §10. |

The two statistical gaps (U3, F2) shrink with time and with the hub's size.
The only custody left is upstream arrangement 1 and folded dust. The direct
fixes are arrangement 2 or 3, and mode B for the tail.

## Consequences

- **We maintain a node.** About 26,000 lines of production Rust before cuts,
  probably 12,000 to 18,000 after (code map). Divergence from upstream grows
  with every cut, and cherry-picks get harder. The fork's toolchain (Rust 1.99,
  RocksDB, libp2p) stays in its own process and image.
- **Audit gets stronger and simpler.** Roots are validated by peers, and a miner
  above dust checks payouts straight from the chain: the coinbase paid their
  address. Rule 5 for the federation path becomes a chain lookup.
- **Hub load and custody shrink.** The hub no longer credits every window to
  its ledger, the problem lab 0.2 hit. It holds only folded dust and upstream
  earnings.
- **Address-as-identity is a format change.** Receipts and snapshot leaves are
  keyed by npub today. An address-identified miner needs an identity derived
  from its payout script, and its receipts are readable without NIP-98, since
  the address is public on-chain anyway. This touches `hubledger`, the
  fixtures and `tools/pyledger` together, as conventions require.
- **Upstream custody remains for most miners.** Until pools pay per channel,
  the hub-account arrangement (§5.3) keeps the hub custodial for upstream
  earnings, so the wallet-hardening and legal gates still apply to hubs with an
  upstream.
- **The hub serves two job pipelines on one connection.** Vardiff, job IDs and
  share routing have to track the path of each job, and the dashboard shows
  each worker's live split.
- **ADR-005 work is interim.** The proxy, `fedwatch` and `/hubshare` keep the
  lab running on stock P2Poolv2 until the fork's IPC path lands, and then go.

## Rejected

- **Rewrite from scratch.** Same control, but 9 to 12 months to a node fit for
  mainnet money, and a far larger review surface. P2P, sync, fork choice and
  storage are where P2Poolv2's two years went.
- **Stay on the thin patch branch.** It keeps the hub custodial for every
  federation payout, keeps roots unvalidated, and ties mainnet to upstream.
- **Link the node into the hub process.** It couples the hub to RocksDB and the
  node's toolchain, and one crash takes down both. The IPC boundary is already
  specified and tested.
- **A hashrate threshold that swaps miners between paths.** The federation
  cannot reach the threshold while the miners waiting on it stay upstream, and
  falling below it drives them away at once. §5.2's continuous fraction with a
  floor avoids both.
- **FPPS in consensus.** A per-share guarantee needs a reserve and a payer, and
  a coinbase only exists when a block is found. FPPS is offered through the
  upstream path instead.

## Open questions

- The window length and maturity skip for low hashrate.
- `max_payees`, `max_outputs` and `dust_sats` values, sized against the
  200 KiB share-body limit. Starting points from the scaling section: 256,
  500 and 10,000 sats.
- Receipt aggregation for large hubs, and whether it changes rule 2's format.
- How the auditor gets a pool's daily FPPS fee term for U2 (pool API, or a
  fixed term in the hub's published terms).
- Whether the sharechain transaction layer has a use for us (code map).
- How an address-identified miner changes payout address: start a new account,
  or require an npub binding for continuity.
- Whether upstream pools can pay per channel (spec, phase 4), which would
  remove the last custody on the upstream path.
- The defaults for `split=auto`: `target` (10 blocks a month is a starting
  point) and `floor` (10%).
- Which upstream pools accept a hub-declared template on a channel opened under
  a miner's own account (§5.3, arrangement 2), and whether any require KYC for
  those accounts.
- How a hub charges a fee on work it routes to a miner's own pool account, if
  at all.

## Build order

1. Code map and cut list (`docs/tdr/04-fork-code-map.md`).
2. Fork, new genesis and protocol prefix, persistent node key, DNS transport.
   Share-address HRPs are left alone: share addresses go with the transaction
   layer in step 4. The
   node builds and runs two-node on the lab signet with the hub still on the
   ADR-005 proxy. The stratum server stays until step 6, because the proxy
   uses it.
3. IPC seam in the node, where hub-shares enter, and the hub's `SidecarLink`
   to it. Cut Hydrapool accounting and the dashboard.
4. Consensus changes 4.1 to 4.3, with fixtures in Rust and `tools/pyledger`.
   The transaction layer is cut here, since 4.2 repurposes its witness root.
   `params.toml`.
5. Address-as-username onboarding, the per-worker split and `split=auto` in
   the hub, and audit checks U1 to U3, F1 and F2 (§7). Upstream arrangements 1
   and 2 (§5.3) come with the SV2 JD client (phase plan 3.3).
   Status: address usernames are built (implementation status, amendment 12),
   and F1 and F2 are audit rules 6 and 7; the split, `split=auto` and U1 to U3
   wait for the upstream path.
6. Remove the proxy path and the node's stratum server; the lab runs entirely
   on the fork.
   Status: done. The hub side is amendment 13. In `hashbridge-node` the
   stratum server, Hydrapool accounting, the dashboard and WebSocket API,
   Kademlia and the DNS seeds are cut (§2's list; peers come from
   `dial_peers` only), and the hub link waits for the share chain to be
   current unless `[hub_ipc] wait_for_chain_sync = false`, which a
   federation's first node needs. The lab runs entirely on the fork.
