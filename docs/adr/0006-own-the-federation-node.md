# ADR-006: Own the federation node: a HashBridge fork of P2Poolv2

Status: **proposed**, 2026-10-30. Supersedes ADR-001's "fork only if declined"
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
proxy, `mining.set_pool_signature`, window reconstruction from the read API
(`fedwatch`) and `/hubshare` proofs become unnecessary on this path. The hub
validates nothing the node validates.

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
  200 KiB share-body limit.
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
2. Fork, new genesis, cuts. The node builds and syncs two-node on the lab
   signet with the hub still on the ADR-005 proxy.
3. IPC seam in the node, where hub-shares enter, and the hub's `SidecarLink`
   to it.
4. Consensus changes 4.1 to 4.3, with fixtures in Rust and `tools/pyledger`.
5. Address-as-username onboarding, the per-worker split and `split=auto` in
   the hub. Upstream arrangements 1 and 2 (§5.3) come with the SV2 JD client
   (phase plan 3.3).
6. Remove the proxy path; the lab runs entirely on the fork.
