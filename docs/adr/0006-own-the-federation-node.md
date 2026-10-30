# ADR-006: Own the federation node: a HashBridge fork of P2Poolv2

Status: **proposed**, 2026-10-30. Supersedes ADR-001's "fork only if declined"
for the sharechain, and ADR-005's stratum proxy once step 4 below lands (the
proxy stays as the interim path until then). Keeps ADR-004's payout rule as the
base of the window weights. Code map: `docs/tdr/04-fork-code-map.md`.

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

### 5. Miners choose federation or upstream, per worker, at the hub

Not consensus. Each worker runs one of two paths:

| Path | Paid by | Custody | Variance |
| --- | --- | --- | --- |
| `federation` | The coinbase, directly (fallback to the hub below dust) | None above dust | High until the federation is large |
| `upstream` | The upstream pool (FPPS or PPLNS), through the hub's SV2 JD client | Hub (spec "upstream-path earnings") unless the upstream pays per channel | The upstream's |

The hub operator sets the default path. A miner overrides it per worker, so a
miner with several devices can split between the two. Templates stay local on
both paths. Splitting one device by time-slicing between pipelines stays out of
scope (spec §5).

### 6. Onboarding a miner takes three fields

- **URL:** the hub's Stratum address.
- **Username:** `<bitcoin address>[.worker]`. The address is the payout
  destination and the miner's identity. There is no app, key or binding step.
- **Password:** `x`, or options such as `path=federation`, `path=upstream` or
  `d=<difficulty>`.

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

## Build order

1. Code map and cut list (`docs/tdr/04-fork-code-map.md`).
2. Fork, new genesis, cuts. The node builds and syncs two-node on the lab
   signet with the hub still on the ADR-005 proxy.
3. IPC seam in the node, where hub-shares enter, and the hub's `SidecarLink`
   to it.
4. Consensus changes 4.1 to 4.3, with fixtures in Rust and `tools/pyledger`.
5. Address-as-username onboarding and per-worker path selection in the hub.
6. Remove the proxy path; the lab runs entirely on the fork.
