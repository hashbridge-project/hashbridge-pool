# TDR 04: P2Poolv2 v0.16.2 code map for the HashBridge fork

Date: 2026-10-30. Input to [ADR-006](../adr/0006-own-the-federation-node.md).

**Status (2026-10-31): the cut list is done** in `hashbridge-node`: the share
transaction layer (66af46c), the share chain address (1cc915d), the stratum
server, Hydrapool accounting, the dashboard and WebSocket API (bcf85ba), and
Kademlia, the DNS seeds and external-address detection (5e4747d and after).
The map below describes upstream v0.16.2 as read before the fork.
Source: P2Poolv2 `de1c1c73` (v0.16.2). This map comes from reading the code;
nothing was built or run for it. Paths are relative to `p2poolv2_lib/src/`
unless they name a crate. Line counts are non-test lines (code before each
file's `#[cfg(test)]`), so they are rough. Items marked *unsure* need checking
during the fork.

## Summary

| Area | Non-test lines | Verdict |
| --- | --- | --- |
| P2P, sync, fork choice (`node/`) | ~7,000 | **Keep.** Swap the stratum seams for IPC, add a persistent node key. |
| Core storage (`store/` DAG, organise, writer) | ~5,200 | **Keep.** Drop transaction-layer and accounting column families. |
| Sharechain transaction layer | ~2,000 across `store/transaction_store.rs`, `shares/validation`, `shares/transactions` | **Cut.** Nothing in the payout uses it. Largest single cut, about a week. |
| Consensus core (`shares/`, `pool_difficulty.rs`, `accounting/payout/`) | ~4,500 | **Keep and modify:** our fields, multi-payee window, parameters. |
| Mining pipeline inside `stratum/work/` | ~1,500 | **Keep as node services** behind IPC. |
| Stratum server (sessions, vardiff, handlers) | ~3,200 | **Cut.** |
| Hydrapool accounting and stats | ~2,000 | **Cut.** |
| API, CLI, config, wallet, bitcoind RPC | ~5,100 | **Shrink.** |

About 26,000 production lines before the fork; roughly 14,000 to 17,000 after
the cuts. Dependencies dropped: `bitcoinconsensus` (C++), probably `zmq`
(C), the dashboard assets and Kademlia.

## 1. Where a share enters, and the IPC seam

Locally mined shares follow stratum `submit` (`stratum/message_handlers/submit.rs:46-270`)
→ `Emission` (`stratum/emission.rs:17`) → `EmissionWorker`
(`node/emission_worker.rs:50-70`) → `handle_stratum_share`
(`shares/handle_stratum_share.rs:22-77`) → `add_share_block_and_organise_header`
→ `ValidationEvent::ValidateShareBlock`. Locally mined blocks skip the peer
DoS checks and are always broadcast (`node/validation_worker.rs:253-281`).

**Seam:** a new IPC worker replaces `Emission`/`EmissionWorker` (wired at
`node/actor.rs:72,473` and `p2poolv2_node/src/lib.rs:287,371`), and an IPC
sender replaces `NotifyCmd::NewNotify` from the organise worker
(`node/organise_worker.rs:896`).

**What stratum does today that the node must keep** (`stratum/work/`):
templates from bitcoind (`gbt.rs:99`, triggered by ZMQ and a poll), the
coinbase and commitment (`notify.rs:68`, `prepared_notify.rs:309,468`,
`coinbase.rs:194`), job tracking and dedupe (`work/tracker/mod.rs:54`), share
checks and the `CoinbaseProof` (`submit.rs:175-184`), and block submission
(`submit.rs:150-158,273`). *Unsure:* no other block-submission path was found,
so the node may not submit blocks it learns from peers. In our design the hub
submits to its own bitcoind first anyway (spec §3).

**IPC messages**, mapping to `fed_sidecar::ipc`:
- `TemplateUpdate` / `CoinbaseSpec`: the hub sends its snapshot root and payee
  list; the node answers with the template, coinbase parts, parent share,
  uncles, share `bits` and the commitment.
- `HubShareFound` → validate, build the `CoinbaseProof` and the share block,
  submit to bitcoind if the block target is met → `HubShareAck`.
- Tip, block and payout events from the existing `MonitoringEvent` stream
  (`monitoring_events.rs:51`). With payees in the coinbase, `WindowPayout`
  carries only the hub's fallback amount.
- Coupling to fix: the payout API takes `&StratumConfig` for
  `bootstrap_address`, donation and fee (`payout_distribution.rs:86`).

## 2. Consensus core

**Header and commitment.** `ShareHeader` (`shares/share_block/mod.rs:59-106`,
encode 247-274, decode 278-332). The share hash covers the whole header
(221-226). The commitment digest (`shares/share_commitment.rs:136-197`) binds
the header to proof of work through `CoinbaseProof::verify`
(`shares/coinbase_proof.rs:164-168`).

**Adding `hub_ledger_root`:** a header field, and the commitment digest too, or
one proof of work could stand behind many share hashes
(`share_commitment.rs:221-223`). Producer in `prepared_notify.rs:376-385,481-486`
and `handle_stratum_share.rs:52`; checks in `validation/mod.rs:1198,1230-1273`;
header sync reuses the encoder (`node/messages.rs:274,325`).

**Adding the payee list:**
- Commit it through `CoinbaseProof.share_witness_root`, the one commitment
  input not on the header. It already has a proof and a check, and it is free
  once the transaction layer goes.
- Window: `ConfirmedEntry`, `UncleEntry` and `add_entry_difficulty`
  (`accounting/payout/sharechain_pplns/pplns_window.rs:130-161,543-560,811-837`)
  assume one payee per share and must split weight per payee with integer
  rounding, uncle 9/10 and nephew 1/10 included.
- `AddressKeys::key_for` is a linear scan (`address_keys.rs:28-47`); with N
  payees over a 120,960-share window that turns quadratic. Replace it with a
  hash map.
- Producer and validator share `append_proportional_distribution`
  (`payout_distribution.rs:124-163`), which keeps them in lockstep.
  `build_expected_outputs` is at `validation/mod.rs:999-1035`.
- **There is no dust rule anywhere**; zero and tiny outputs are emitted as-is
  (`payout_distribution.rs:147-160`). ADR-006's dust fold must sit in that
  shared function.
- Size: the 200 KiB body limit counts the bitcoin coinbase
  (`validation/mod.rs:169,1129-1137`), roughly 4,500 to 6,500 outputs. The
  output cap should be far lower, for bitcoin block weight.

**Genesis and identity.** `GenesisData` per `bitcoin::Network`
(`shares/genesis/mod.rs:15-76`), built in `share_block/mod.rs:430-520`, hard-wired
to four networks (434-440). There is no network magic: the libp2p protocol
string carries the network and the first 8 hex digits of the genesis hash
(`node/behaviour/request_response.rs:15-56`), so a new genesis isolates the
network by itself. Share-address HRPs are in `p2poolv2_wallet/src/lib.rs:100-103`.

**Constants to move into `params.toml`:**

| Constant | Where | Value |
| --- | --- | --- |
| `MAX_POOL_TARGET` | `share_block/mod.rs:32` | `0x1b384bd7` |
| `MAX_TARGET_CONSENSUS` | `pool_difficulty.rs:35` | `0x1b4188f5` |
| Share interval, ASERT half-life | `sim_overrides.rs:16,19` | 10 s, 600 s |
| `PPLNS_WINDOW_SHARES`, `COINBASE_MATURITY` | `pplns_window.rs:40,53` | 120,960, 6,048 |
| `PAYOUT_DEPTH`, `PRUNE_DEPTH` | `pplns_window.rs:62,97` | sums of the above |
| `MAX_UNCLES`, `MAX_UNCLES_DEPTH` | `validation/mod.rs:161`, `store/dag_store.rs:19` | 3, 3 |
| MTP window, max future time | `validation/mod.rs:163,165` | 11, 120 s |
| Donation and fee | `StratumConfig` | per node today |

The window and maturity are already fields on `PplnsWindow`
(`pplns_window.rs:242-245`). `PAYOUT_DEPTH`, `PRUNE_DEPTH` and
`MAX_POOL_TARGET` are compile-time constants used in six to eight files each
across `node/` and `store/`; threading a `ConsensusParams` through is
mechanical but wide. Validation tiers (`check_pplns_zone`) and the prune
boundary derive from the payout constants, so changing the window moves them
too.

## 3. The sharechain transaction layer

Each share's own coinbase pays one unit of "share value" to the miner's P2TR
share key (`shares/transactions/coinbase.rs:14,61-93`). The design intent
(README) is to let miners trade shares. Nothing but that coinbase is ever
created: the producer passes an empty list (`handle_stratum_share.rs:35-39`,
`prepared_notify.rs:384`) and there is no wallet or spend path. PPLNS is keyed
on `miner_bitcoin_address`, never on share outputs.

It still costs: script verification through `bitcoinconsensus`, prevout
maturity and expiry checks (`validation/mod.rs:637-864,1052-1127,1395-1436`),
a UTXO store (`store/transaction_store.rs`, 1,185 lines), six column families,
double-spend checks at confirmation (`store/organise/confirmed.rs:234,324,376-394,595`),
compact blocks and short IDs.

**Verdict: cut it.** Keep a minimal body record (the bitcoin coinbase, the
merkle branches and the payee list), repurpose the witness-root slot, and
adjust `ShareCommitment` and `CoinbaseProof`. About a week, coordinated across
`store/` and `shares/validation`.

## 4. Node, P2P and storage

**Actors.** `NodeActor` (`node/actor.rs:310,529-583`) owns the libp2p swarm and
supervises OrganiseWorker, ValidationWorker (one task per CPU),
BlockFetcher, BlockReceiver, ResponseWorker and EmissionWorker. A single
`StoreWriter` does all writes (`store/writer/mod.rs:96`).

**P2P.** Request-response with a custom codec; no gossipsub. Blocks are pushed
to every peer, de-duplicated per peer (`senders/share_block.rs:22`).
Headers-first sync with a locator (`receivers/handshake.rs:40-101`,
`share_headers.rs:190,565`); bodies below the prune height are never fetched.
Kademlia bootstraps every five minutes. Peer blocks are relayed only while the
node is current (tip under 300 s old, `chain_store_handle.rs:316`).

**Fork choice.** Candidate chain by chain work, uncle work included
(`store/organise/organise_header.rs:24,238`); the confirmed chain follows
(`store/organise/confirmed.rs:186,584`).

**DoS.** Per-peer rate limit on inbound requests (`service/mod.rs:68-150`),
connection limits, an IP blocklist, ping failures. Responses bypass the rate
limit.

**Findings that matter for operators:**
- The node key is regenerated on every start (`node/mod.rs:143`), so peer IDs
  change. Lab 0.2 hit this. The fork needs a persistent key.
- The transport is never wrapped with DNS (`node/mod.rs:169`), so `/dns4/`
  peers fail; only IPs work (inferred from the code, matches lab 0.2). Hub
  operators need hostnames. Add the DNS transport.
- The only DNS seed is for Testnet4 (`node/dns_seeds.rs`).

**Column families** (`store/column_families.rs:7`):

| Keep | Cut |
| --- | --- |
| Header, BlockMetadata, BlockIndex, BlockHeight, Uncles (DAG and fork choice) | Tx, Inputs, Outputs, TxidsBlocks, SpendsIndex (transaction layer) |
| BlockTxids → body record, TemplateMerkleBranches, BitcoinCoinbase | Share, User, UserIndex (Hydrapool accounting) |
| FoundBlocks (optional, stats) | BitcoinTxids, Metadata (never written, *unsure*) |

Pruning deletes bodies beyond `PRUNE_DEPTH + PRUNE_INTERVAL` (254,016 + 360
shares) every six hours while current; headers stay forever
(`store/prune_blocks.rs:60,153-311`). *Unsure* whether TemplateMerkleBranches
are left unpruned on purpose.

## 5. Edges

| Module | Verdict |
| --- | --- |
| `stratum/` server, session, message handlers, vardiff, username and password parsing | Cut (~3,200 lines). |
| `accounting/stats/`, `accounting/calc.rs`, Hydrapool mode (`simple_pplns`, `PplnsShareWorker`, feature `hydrapool-pplns-accounting`) | Cut. |
| `p2poolv2_api` | Shrink to the auditor's reads: `/chain_info`, `/shares`, `/share_headers`, `/share`, `/health`, `/metrics`. Cut the dashboard, `/ws`, `/pplns_shares`. Consider an unauthenticated read-only mode for auditors. |
| `p2poolv2_cli` | Keep the store inspection and `gen_auth`, drop Hydrapool commands. |
| `p2poolv2_config` | Refactor: drop `[stratum]` miner-facing keys, `store.pplns_ttl_days`, `logging.stats_dir`; move consensus values to `params.toml`. |
| `p2poolv2_wallet` | Keep (share-address codec); new HRPs. |
| `bitcoindrpc` | Keep. |
| `p2poolv2_sim`, `src/sim` | Keep as test-only; the `sim` feature stubs out proof of work and must never ship. |
| `p2poolv2_tests` | Keep the sharechain and P2P tests. |

## 6. Build and licences

- Toolchain pinned to Rust 1.99.0, edition 2024. It stays in its own image.
- Heavy dependencies: RocksDB 0.25 (C++), libp2p 0.56, zmq 0.10 (C),
  bitcoinconsensus 0.106 (C++, goes with the transaction layer), bitcoin 0.32,
  axum 0.8.
- The code is MIT OR Apache-2.0, and `deny.toml` allows only permissive
  licences. Our fork keeps that licence. If any AGPL crate is linked into it,
  `deny.toml` must allow AGPL-3.0. Keep LICENSE-MIT, LICENSE-APACHE, AUTHORS
  and SPDX headers. *Unsure:* the licences `cargo deny` reports for the
  RocksDB and zmq `-sys` crates. Dropping ZMQ (poll, or let the hub push tip
  changes over IPC) removes a C dependency.

## 7. Upstream direction

Upstream's README aims for a sharechain that pays the top miners in the
coinbase and lets "market makers" buy shares from small miners by atomic swap
(`docs/atomic-swap/`). That is the closest analogue to a hub, and the reason
for the transaction layer. Upstream also plans a consensus change ("mine on the
current bitcoin chain", issue #652) and a chain reset, and has reset the chain
for format changes several times (CHANGELOG). No mainnet date appears. Upstream
notes that its `docs/architecture` was LLM-generated, so its claims need
checking against the code.

## Effort for the fork's first milestone

| Work | Estimate |
| --- | --- |
| Fork, new genesis and HRPs, persistent key, DNS transport | 3–4 days |
| Cut stratum server, Hydrapool accounting, dashboard | 3–4 days |
| Cut the transaction layer | ~1 week |
| IPC worker and node services (`p2poolv2_node/src/lib.rs` rewrite) | 1–1.5 weeks |
| `ConsensusParams` and `params.toml` | ~1 week |
| `hub_ledger_root` field and checks | 2–3 days |
| Multi-payee window, dust fold, output cap, with fixtures in Rust and Python | 2–3 weeks |
| Two-node lab federation with the hub on IPC | ~1 week |

Roughly 8 to 11 weeks for one developer, consistent with the ADR's estimate.
