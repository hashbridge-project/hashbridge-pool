# ADR-005: The hub reaches its P2Poolv2 node over Stratum

Status: **superseded** by ADR-006, 2026-10-31 (its build order step 6). The hub
reaches its node over the node IPC; the Stratum client (`hub_api::upstream`),
`[sidecar] stratum_url` and `patches/p2poolv2/` are removed (implementation
status, amendment 13). Step 3's window attribution and step 4's `/hubshare`
proofs stay on the IPC path. Proposed 2026-10-30, amending spec §4 and §9
("Share engine ↔ sidecar IPC").

## Context

Spec §9 has the engine and a sidecar exchange CBOR messages over a Unix socket.
The sidecar wraps a P2Poolv2 node, the engine builds every coinbase from the
sidecar's `CoinbaseSpec`, and the root travels as a ninth committed value.
`fed_sidecar::ipc` and the in-process federation implement that against a
simulated sharechain. TDR 01 and lab 0.2 showed what a real node offers:

- **No IPC to wrap.** P2Poolv2's stratum↔controller channel is in-process
  tokio channels (TDR 01 §6, "IPC").
- **Coinbases come from the node.** Peers rebuild the whole Bitcoin coinbase
  from the window and the share header and require byte equality (TDR 01 §4/§5).
  The node builds a per-session coinbase for each stratum client: it splits
  coinbase2 around the per-miner nsecs push and commitment hash
  (`stratum/work/prepared_notify.rs`). It submits blocks itself.
- **The node's public interface is Stratum V1.** A session gets a 4-byte
  extranonce1 and an **8-byte extranonce2** (`stratum/session.rs:15,17`). That
  is exactly the hub's own extranonce1 (4) plus extranonce2 (4).
- **The root fits only in the scriptSig** `pool_signature` push without a
  format change (TDR 01 §2 fallback). Peers read it back verbatim and do not
  validate it. Today it is a static, node-wide config string capped at 16 bytes.

## Decision

**The hub is a Stratum V1 client of its own P2Poolv2 node and proxies its
miners into that session.** The username is the hub's payout address, so
P2Poolv2's coinbase pays the hub. The node's `miner_address` (sharechain owner)
is the hub's. Mapping:

| Spec §9 message | Over Stratum |
| --- | --- |
| `TemplateUpdate` / `CoinbaseSpec` | The hub sends its new snapshot root. The node answers with a `mining.notify` whose scriptSig carries `"HBR1" ‖ root`. The hub issues that job to its miners as `coinb1 ‖ extranonce1_up`, with its own 4-byte extranonce1 and the miners' 4-byte extranonce2. |
| `HubShareFound` | `mining.submit` of each miner share that meets the session target, with extranonce2 = hub extranonce1 ‖ miner extranonce2. It is sent before local accounting, as now. |
| `HubShareAck` | The submit response. |
| `SnapshotReferenced`, `WindowPayout`, `PeerBlockFound` | Derived by the hub from the node's read API (`/shares`, `/share`, `/chain_info`) and the chain. A block's payment to the hub is split across the hub's window shares by the ADR-004 weights. Each part pays the snapshot its share committed. |

**One small P2Poolv2 patch**, kept on a branch rebased per release and offered
upstream, MIT/Apache-licensed. It adds a per-session `pool_signature` override
of up to 40 bytes, set by a client stratum method (working name
`mining.set_pool_signature`), and a fresh notify when it changes. The node
already builds coinbase2 per session, so the change is a third per-session
part next to nsecs and the commitment hash. Without the patch the federation
runs, but no root is committed, and the auditor's rule 3 fails for federated
blocks.

The upstream RFC's twelfth committed value stays the long-term path. With it,
peers validate the root.

## Consequences

- **Spec §9's CBOR IPC is retired for the P2Poolv2 path.** It stays the
  devnet's interface to the simulated sharechain.
- **The engine gains a second job source**, upstream notifies, beside its own
  GBT templates. Standalone mode and the standalone fallback are unchanged.
- **Ordering invariants.** "Root in the coinbase before the job is issued"
  holds: the hub issues a job only after the node's notify carries the
  snapshot's root. "Block to bitcoind first" becomes the node's job: P2Poolv2
  submits blocks it sees in shares.
- **Process isolation.** The node is a separate, mostly unmodified upstream
  binary, as TDR 00 favoured (v0.12/v0.16 format churn, the 1.99 toolchain,
  RocksDB). Its Stratum is stable and version-independent.
- **One hub per node.** Session targets come from P2Poolv2's vardiff on the
  hub's aggregate hashrate. Sharechain shares still need the federation's
  difficulty floor (~1,164, lab 0.2 finding 7).

## Rejected

- **Linking `p2poolv2_lib` into the sidecar:** it couples us to internal APIs
  that change every minor release, drags RocksDB and libp2p into our build,
  and needs the 1.99 toolchain.
- **Carrying the root in extranonce space:** extranonce2 is fixed at 8 bytes.
- **Waiting for the RFC:** nothing runs federated until upstream ships a new
  genesis.

## Build order

1. **Upstream job source in the engine and a stratum client link.** Done
   (`hub_api::upstream`). Tested against `harness::pool_sim` and against lab
   node A without the patch.
2. **The P2Poolv2 patch**, then roots in federated coinbases. The patch is
   `patches/p2poolv2/0001-…` (`mining.set_pool_signature`). The hub sends
   `"HBR1" ‖ root` after each snapshot and binds a job to a snapshot only when
   the node's coinbase carries that root (`hb_upstream_uncommitted_jobs_total`
   counts the rest). Still to do: the auditor reading hub-shares from the node
   API and roots from the scriptSig.
3. **Window attribution.** Done (`hub_api::fedwatch`, `fed_sidecar::p2pool`).
   With `[sidecar] api_url` set, the hub indexes the node's sharechain from
   `/shares`, `/share_headers` and `/share?hash=`, and scans the chain for
   coinbases that pay its script. For each, it finds the paying share by
   Bitcoin header hash and rebuilds the window: from the parent, skip
   `min(6047, p − 6048)` shares, take 120,960. It checks every window payee's
   output against the ADR-004 rule, and splits its own output across its
   shares by weight (`10·d` plus `d_u` per included uncle, `9·d_u` per uncle;
   floors in Bitcoin-hash order, remainder to the last). At coinbase maturity
   the parts go to `apply_window_payout`, by the snapshot each hub-share
   committed. A window that does not reproduce the coinbase pays nothing and
   alerts. Parts for shares the hub has no accepted hub-share for stay in its
   wallet (`hb_upstream_unattributed_sats_total`). `apply_window_payout` now
   splits once per snapshot instead of per share, which floors less and never
   pays below the auditor's per-share sum.
4. **The auditor on the P2Poolv2 path.** Done. P2Poolv2's API does not expose a
   share's Bitcoin coinbase, so the hub keeps each forwarded hub-share's
   header, coinbase and merkle branch (`hub_share_proofs`) and serves them,
   signed, at `/hubshare/{hash}` with the snapshot the share committed. With
   `[sources.bitcoind] p2pool_api` set, the auditor rebuilds each paid block's
   window from the node itself (`fed_sidecar::p2pool::attribute`, the hub's
   own code) and, for every hub share in it, checks that the header hashes to
   the share, the branch takes the coinbase to the header's merkle root, and
   the scriptSig's `"HBR1" ‖ root` is the root of the snapshot the hub names.
   Rule 3 now checks every share that commits a snapshot, not only the first.
   Rule 5 uses the auditor's own split. A share the hub has no proof for fails
   rule 3. So the hub holds an upstream job until the node's coinbase carries
   one of its roots (`hb_upstream_held_jobs_total`); only a node that refuses
   `mining.set_pool_signature` gets uncommitted jobs.
