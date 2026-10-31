# Implementation status (v0.1, 2026-10-28)

What is built, what is simulated, and what is not started, against the spec
(`01 - Build Spec.md`) and the phase plan (`02 - Phase Plan.md`).

## Built and tested

| Spec item | Where | Evidence |
| --- | --- | --- |
| Canonical serialization, tagged hashes (§6) | `hubledger::{ser,types,hash}` | unit tests; `fixtures/v1`; Python reproduces |
| BIP-340 receipts, rescale events (§6) | `hubledger::{keys,types}` | BIP-340 vector 0; fixtures |
| Snapshot Merkle tree + proofs (§6) | `hubledger::merkle` | property test (every leaf proves, n = 1..40) |
| Integer scoring, Q64.64 `D`, rescale (Phase 1.2) | `hubledger::scoring` | 1,000-share trace reproduced by Python |
| Per-miner payout split, fee + donation (§7, rule 5) | `hubledger::due` | fixtures; sum never exceeds `V_s` |
| Consensus payout rule: P2Poolv2's, with uncles (ADR-004, Phase 2.2) | `fed_sidecar::payout` | 100 fixture windows and 3 real P2Poolv2 coinbases from lab 0.2 reproduced by Rust and Python; property tests |
| Engine↔sidecar IPC (§9) | `fed_sidecar::ipc` | framing tests; every devnet message crosses it |
| Hub engine: receipt before accounting, snapshot per job refresh, root in coinbase, hub-share to sidecar before accounting, block to bitcoind first (§3, §5) | `hub_api::engine` | devnet tests |
| Sidecar outage → standalone fallback after one missed refresh, and recovery (§9) | `hub_api::engine` | `tests/hub.rs` |
| Stratum V1 ingress, vardiff, version rolling, alias usernames (§4) | `hub_api::stratum` | devnet; `hb-miner` client |
| Hub HTTP API with signed envelope, NIP-98 miner pages, rate limit (§9, Reference schemas) | `hub_api::api` | `tests/hub.rs` |
| Payout bindings (kind 38380): validation, alias first-come, change delay (Phase 1.5) | `hub_api::engine::apply_binding` | `tests/hub.rs` |
| Mode A distribution with dust carry-forward (§7) | `hub_api::engine::distribute` | devnet: due == received |
| Auditor: rules 1–5, receipt parity, evidence events (§6, Phase 1.6) | `auditor` | `tests/cheats.rs`, `scripts/devnet-smoke.sh` |
| Cheating-hub harness, all six flags (Phase 1.8) | `harness`, `hub_api::config::CheatFlags` | `tests/cheats.rs`: each caught; honest hub clean |
| `hb-miner init` (Phase 1.12) | `hb-miner` | `scripts/devnet-smoke.sh` |
| Prometheus metrics: receipts vs accepted, snapshot age, sidecar failures (Phase 1.9) | `GET /metrics` | manual |
| bitcoind backend: GBT (segwit witness commitment, signet rule), submitblock, `sendmany` | `hub_api::bitcoind` | `scripts/regtest-smoke.sh`; the signet miner lab (`lab/`) |
| Auditor against a standalone hub on a real node: hub blocks found by their coinbase, commitments checked against signed headers, payouts read from raw blocks (rules 1–5) | `auditor::node`, `hubledger::btc::parse_block` | `scripts/regtest-smoke.sh` (honest run passes; `CHEAT=underpay`/`substitute_script` caught by rule 5, `stale_proof` by rule 3); `lab/audit.sh` on the signet lab |

## Simulated (stand-ins until the integrate work lands)

| Real component | Stand-in | Gap |
| --- | --- | --- |
| P2Poolv2 sharechain + P2P (§5) | `fed_sidecar::federation`, in-process | Linear chain: no uncles, no retarget, no P2P, no peer validation by proposal mode. Phase 2.1/2.3. |
| bitcoind for federated hubs | `harness::chain::SimChain` | Federated hubs run only in the devnet; `hb-hub` runs standalone against a real node. |
| Esplora / sidecar read API for auditors | devnet `/fed/*`, `/chain/*` | Production auditors need the sidecar's read API and an Esplora adapter. |
| Nostr relays | devnet `/relay/events`; `POST /binding` | No websocket relay client yet; bindings arrive over HTTP. |

## Not started

Hydrapool integration (Phase 0.5 / 1.3), P2Poolv2 share-format extension and
upstream RFC (0.6 / 2.1), SV2 translator and Job Declaration upstream path (3.3),
Cashu mode B (3.4), BDK wallet (1.7; `sendmany` on a bitcoind wallet stands in),
miner web UI (1.13), Grafana dashboards (1.9), SQL storage and the load test
(1.10; state is one JSON file today), key rotation (kind 1382), release
engineering (3.5).

## Spec amendments this build makes (to fold into `01` and `03`)

1. **Receipt** gains `path: u8` after `hub_npub` and `d_fp_after: u128` after
   `scale_gen`; scores widen to u128 (Phase plan 1.2 already allowed this).
   Without `D` on the receipt, rule 2 (`credit == w/D`) cannot be checked by
   the miner alone. The auditor also rejects a `D` that rises within one `scale_gen`.
2. **SnapshotHeader** gains `path: u8` and `donation_bps_committed: u16`, so
   rule 5's donation adjustment uses committed data.
3. **Rescale** gains `path: u8`.
4. **CoinbaseSpec** returns `outputs` + `commitment` instead of raw coinbase
   bytes: the engine owns the scriptSig, and the sidecar re-checks the
   assembled coinbase on `HubShareFound`.
5. **Per-miner due, and who pays the donation** (ADR-004, replacing spec §7's
   window-weighted donation output). No coinbase carries a donation. Each hub
   splits `V_s` by the committed snapshot and charges each miner its own rate
   `b_i` there: `gross = floor(V_s · score · (10000 − b_i) / (total · 10000))`,
   then `fee = floor(gross · fee_bps / 10000)`. The hub credits
   `floor(V_s · score / total) − gross` to a project account and pays it to
   `project_address` in its distribution batches. Standalone hubs do the same,
   with `[identity] project_address` in `hub.toml`. `GET /hub` reports
   `project_address` and `donation_owed_sats`.
6. **Commitment** (sidecar) = `TaggedHash("hashbridge/share-commit", version ||
   prev_share || hub || payout_script || hub_ledger_root || donation_bps ||
   template_id || federation_bits || coinbase_value)`, carried in an
   `OP_RETURN "HBR1" || commitment` coinbase output. Provisional until TDR 01
   says where P2Poolv2 puts its commitment.
7. **Rule 5 timing**: a miner's chain receipts must cover every block that
   matured more than `grace_blocks` ago, within the hub's published
   `max(min_sats, dust_sats)`. Payments for recent blocks can mask a shortfall
   on older ones until they too pass the grace period.
8. **Standalone audit path.** With no sharechain, a standalone hub's blocks are
   its hub-shares. The auditor finds them on the chain (coinbase pays the hub's
   `payout_script` from `GET /hub` and carries `OP_RETURN "HBR1" || hub_ledger_root`)
   and asks `GET /window/:block` which snapshot each committed. `/window` therefore
   also answers for standalone blocks before maturity, and its body gains
   `matured: bool`. A hub block that `/window` does not know fails rule 3. The
   auditor config takes `[sources.bitcoind]` (the miner's own node) in place of
   `[sources] network`.
9. **Hub <-> node IPC, version 2** (ADR-006 step 3). The node owns the
   template; the hub sends `Hello`, `SetRoot` and `Submit`, and the node sends
   `Welcome`, `Work`, `SubmitResult` and `Error`, over �9's framing. The hub
   side is `fed_sidecar::node_ipc` and `hub_api::node_link`
   (`[sidecar] node_url`, `node_token`); the node side is `p2poolv2_lib::hub_ipc`
   in the node repository (`[hub_ipc] listen`, `token`). Both codecs are
   pinned by `fixtures/node-ipc-v3.txt` since version 3 (amendment 10).
   Version 1 (amendment 4) remains for the simulated sidecar until ADR-006
   step 6.
10. **Payee lists** (ADR-006 step 4, TDR 05). A hub-share commits the payee
   list the hub derives from its snapshot (TDR 05 �4), and the node's coinbase
   pays each window by the lists, with the dust fold and output cap (�2, �3).
   `fixtures/v1/payout-lists.json` pins those rules for the Rust, pyledger
   and the node. Hub <-> node IPC version 3: `SetRoot` carries the list, and
   `SubmitResult.share` says the share chain accepted the share, not that it
   was queued. A hub-share's value `V_s` is what the coinbase paid through the
   hub (its output, plus its part of each listed script's output), and
   `PaidShare` gains `paid_on_chain`, the listed scripts the coinbase paid,
   which the hub does not credit again. Rule 5 leaves those dues out, and
   coinbase outputs are not chain receipts. Rule 6 (ADR-006 F1) checks that
   each hub-share with a list lists the miner at no less than its due part.
11. **Work conservation** (ADR-006 F2), audit rule 7. Between the first and
   last snapshot a hub's visible hub-shares commit (one scale generation),
   the weight it credited is at least `(total_b - total_a) * d_b / 2^64`;
   divided by the hub-shares' mean `share_weight`, that is the expected
   hub-share count `lambda`, and the rule fails below `0.9 lambda - 5
   sqrt(lambda)` hub-shares. Hub-shares the sharechain does not show count
   too: in a burst many are refused past median time or orphaned, yet were
   mined and credited. The hub lists all of its hub-shares by snapshot
   (`GET /hubshares?from_seq=&to_seq=`, signed), and the auditor counts one
   whose `/hubshare` proof holds, commits the root of the snapshot it names,
   and meets the span's easiest share target; the mean weight comes from
   the on-chain shares only. The `phantom_miner` cheat (credits a miner who
   does not exist) is caught by it alone, `short_list` by rule 6 alone
   (`tests/upstream.rs`).
12. **Address miners** (ADR-006 section 6, build order step 5). A Stratum
   username `<address>[.worker]`, where the address is a segwit address on
   the hub's chain paying a standard script a payee list can carry (P2WPKH,
   P2WSH or P2TR; base58 addresses do not parse), names a miner whose ledger
   id is `TaggedHash("hashbridge/address-miner", script)`. The id stands
   wherever an npub does (receipts, snapshot leaves, `/receipts/:npub`,
   `/proof/:seq/:npub`, `/miner/:npub`) but is not a key, so those paths
   take any 32 bytes, as `npub1...` or 64 hex, or the address itself. At
   authorize the hub binds the address to its own script with no event, at
   the hub's donation rate and public, so leaves, payee lists and
   distributions pay the address. The binding is a `bindings` row whose
   `event_id` is the id and whose `raw_event` is `null`: database schema
   version 2, and a version-1 database is upgraded in place. An alias that
   parses as an address is refused. The password takes `x`,
   `path=federation`, `split=0` or `split=auto` (all the federation path on
   this hub) and ignores `d=`; `path=upstream`, `split=<n>` above 0 and
   `upstream=` are refused until the upstream path exists. The auditor's
   `[miner]` may give `payout_address` (or `payout_script`) without `npub`:
   the miner id is derived from it, and rule 5's bound script is the
   address's by construction. `fixtures/v1/keys.json` pins three ids
   (P2WPKH, P2WSH, P2TR) for Rust and pyledger.
13. **No Stratum proxy** (ADR-006 build order step 6, hub side). The hub
   reaches its node only over the node IPC (amendment 9). ADR-005's Stratum
   client of a P2Poolv2 node (`hub_api::upstream`) is removed, with
   `[sidecar] stratum_url`, `stratum_user` and `stratum_password` (a
   `hub.toml` that sets one fails to load and names `node_url` and
   `node_token`), the `mining.set_pool_signature` root handshake, held
   jobs, and the `hb_upstream_held_jobs_total` and
   `hb_upstream_uncommitted_jobs_total` metrics. Node work whose coinbase
   carries no root the hub sent is refused, not held. `fedwatch` and
   `/hubshare` stay: the hub still rebuilds each window from the node's read
   API to credit what the coinbase did not pay (TDR 05 section 4).
   `harness::pool_sim` keeps only the IPC and the read API, and
   `patches/p2poolv2/` is gone (the patch is in git history and the node
   repository). The node's own stratum server is a separate change there.
14. **Federation work is mined at no more than the share chain difficulty.**
   A hub-share earns the hub the share chain difficulty and no more, so a
   miner whose vardiff rose above it was credited more than its work
   earned, diluting everyone else. Jobs from the node carry
   `max_difficulty` (the share chain's), and a session's difficulty never
   exceeds it, even below `min_difficulty`. Audit rule 7 found this on the
   lab (2026-10-31), where the share chain difficulty is tiny. Also, a
   hub-share the node first refused still marks its snapshot referenced and
   is still attributed if a window pays it: one can enter the chain later as
   an uncle, and the lab had two whose snapshots retention then pruned.

## Phase 0 code reading (TDRs 00–02, 2026-10-28)

This reading covers P2Poolv2 v0.16.2 (`de1c1c73`) and v0.12.0 (`8eca024b`), and
Hydrapool v2.6.0 (`f7674e4a`). The detail is in `docs/tdr/00-build.md`,
`01-sharechain.md` and `02-hub.md`. The upstream RFC draft, not yet posted, is
`docs/tdr/rfc-hub-ledger-root.md`. Lab 0.2 (two P2Poolv2 v0.16.2 nodes on the
private signet, `docs/tdr/lab-0.2-p2poolv2-signet.md`) confirmed the commitment
placement and the payout rule, uncles included, to the satoshi.

| Provisional item | Verdict | v0.1 change |
| --- | --- | --- |
| Serialization slot | **No slot; a format break is required.** P2Poolv2 has no version field and isolates formats by genesis. Its commitment is an 11-value SHA-256 in the last coinbase output, and peers reject any extra output. | Amendment 6 above (`share_commitment`, `OP_RETURN "HBR1"`) is a stand-in no peer would accept. Phase 2.1 replaces it with upstream's digest plus `hub_ledger_root` (RFC) or the scriptSig `pool_signature` fallback. `SHARE_VERSION` maps to a genesis, not to a wire field. |
| Scoring arithmetic | **Keep v0.1.** Neither upstream has score/decay PPLNS. Hydrapool uses integer PPLNS over a pruned log, which offers nothing to adopt. | None to `hubledger::scoring`. Amend spec §4 and §6 so they stop attributing α, D and rescale to P2Poolv2. |
| Payout algorithm | **ADR-003 differs from upstream.** Upstream has no cap, dust floor, roll-over or unpaid weight. It orders by address string, gives the remainder to the last output, applies the paying share's own donation and fee rate, and gives uncles 9/10 and nephews +1/10. | **Done: ADR-004** adopts the upstream rule (fixtures, Rust and Python regenerated together; real lab coinbases reproduced). Donations move to the hubs: shares commit none, and each hub pays its miners' rates at distribution. Amendment 5's gross-up goes (follow-up commit). |
| IPC | **Internal upstream** (in-process tokio channels, no wire format). | None. `fed_sidecar::ipc` stands as HashBridge-defined. Amend spec §9. |

Other spec amendments to fold in:
- **Window and maturity:** 120,960 shares plus a 6,048-share maturity skip, not 25,920. This re-derives the custody bound and retention.
- **Peer validation:** peers do not check "coinbase total = subsidy + fees" (§5 rule 5).
- **Peers per node:** 50 + 50 by default, not 1,000.
- **Licence:** P2Poolv2 became MIT OR Apache-2.0 at v0.15.3. HashBridge stays AGPL, but upstream patches must be MIT/Apache.
- **SRI:** the role crates have left `stratum-mining/stratum`.

To confirm in lab 0.1: Hydrapool v2.6.0 appears never to enable its
`mode = "hydrapool"` PPLNS (TDR 02 §0).
