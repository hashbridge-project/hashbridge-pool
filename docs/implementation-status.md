# Implementation status (v0.1; tables updated 2026-12-21; Amendments 1–63 and Phase 0 folded into `01` and `03`)

What is built, what is simulated, and what is not started, against the spec
(`01 - Build Spec.md`) and the phase plan (`02 - Phase Plan.md`).

> **Spec fold status:** Amendments 1–63 and the Phase 0 code-reading resolutions below have been folded into `docs/01 - Build Spec.md` and `docs/03 - Reference Schemas.md`, including Amendment 61's ruleset 2 / `max_payees = 16` / B6 node rules and fork guard, Amendment 62's B9 payment anchor / B11 FPPS exposure / ADR-0010 found blocks (schema v16), and Amendment 63's work-clock scoring v2 / `hb-auto-2` / Rule 2 and Rule 7 modes / V6 node gateway (schemas v17–v18). The amendment log below is preserved intact as the historical change record and traceability ledger.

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
| Backup upstream pools: failover, failback, the vetted list, every port to the federation in an outage, rule 10's outage cap (TDR 06b, amendment 43) | `hub_api::{sv2_upstream,pools}`, `hubledger::outage`, `auditor::split` | `tests/sv2.rs` (failover, failback, every pool down, `fake_outage`), `tests/fpps.rs` (rules 8 and 9 across a failover), engine unit tests, `scripts/test-hub-up.sh` |
| Payout bindings (kind 38380): validation, alias first-come, change delay (Phase 1.5) | `hub_api::engine::apply_binding` | `tests/hub.rs` |
| Mode A distribution with dust carry-forward (§7) | `hub_api::engine::distribute` | devnet: due == received |
| Auditor: rules 1–12 per path, receipt parity, evidence events (kind 1381) (§6, Phase 1.6; ADR-006 F1, F2, U1 to U4, amendments 53 and 54) | `auditor` | `tests/cheats.rs`, `tests/node.rs`, `tests/fpps.rs`, `tests/split_auto.rs`, `tests/accounts.rs`, `tests/ehash.rs`, `scripts/devnet-smoke.sh` |
| Cheating-hub harness, twenty-one flags (Phase 1.8, amendments 53, 54 and 62) | `harness`, `hub_api::config::CheatFlags` | each caught by its named rule, and the honest hub clean: eight in `tests/cheats.rs`, `short_list` and `phantom_miner` in `tests/node.rs`, `fpps_short` and `late_terms` in `tests/fpps.rs`, `skew_split` in `tests/split_auto.rs`, `equivocate_header` in `tests/relay.rs`, `fake_fallback` in `tests/node_link.rs`, `fake_outage` in `tests/sv2.rs`, `skim_account` and `skew_split` (Arrangement 2) in `tests/accounts.rs`, `ehash_refuse` (rule 5), `ehash_bad_sig`, `ehash_hide_issuance` and `ehash_short_redeem` (rule 12) in `tests/ehash.rs` |
| Mode B eHash, experimental (`[ehash]`, `HB_EXPERIMENTAL_EHASH=1`, B#8, amendment 54): the hub's own NUT-00/01/02/03/06/07/09/12 mint at `/ehash`, schema v15, rule 12, `hb-miner ehash-*`, `hub-up.sh --mint` and cdk-mintd in the `mint` profile | `hubledger::ehash`, `hub_api::{ehash,engine::ehash,api::ehash}`, `auditor::ehash`, `hb_miner::ehash` | `tests/ehash.rs`, `auditor::mock` (12(a) to 12(d)), store and engine unit tests, `scripts/test-hub-up.sh` (n), `MINT=1 scripts/regtest-smoke.sh` |
| Arrangement 2 miner-owned pool accounts (`allow_miner_accounts`, TDR 06 step 7, amendment 53): isolated per-account SV2/SV1 links, `AccountReceipt`s, schema v14, `/upstream/accounts/:miner`, Rule 11 | `hubledger::account`, `hub_api::accounts`, `auditor::account` | `fixtures/v1/account-receipt.json` (Rust, `pyledger`, `web/hb.js`), `auditor::mock`, `tests/accounts.rs` |
| SQLite storage (WAL): crash recovery, retention jobs, load test (Phase 1.10) | `hub_api::store` | `tests/storage.rs` (a hub killed without shutdown reloads exactly what it committed); `tests/load.rs` and `hb-loadtest` (results in `docs/operator.md`) |
| The payment anchor, `spend_journal`, `hb-hub reconcile`; found blocks on disk; limits on upstream FPPS (amendment 62, schema v16) | `hub_api::{engine::anchor, reconcile, engine::blocks, engine::exposure, store::v16}` | `tests/wallet.rs`, `tests/sv2.rs`, `tests/fpps.rs`, `tests/cheats.rs` (`double_settle`); `scripts/regtest-faults.sh` on Bitcoin Core's, BDK's and a watch-only wallet |
| `hb-miner init` (Phase 1.12) | `hb-miner` | `scripts/devnet-smoke.sh` |
| Miner web UI: Workers, Earnings, Audit and Payouts, compiled into the hub; every response verified in the browser (Phase 1.13) | `web/`, `hub_api::api` (`/ui/`) | `web/hb.test.js` against the BIP-340 vector and `fixtures/v1` |
| Prometheus metrics: receipts vs accepted, snapshot age, sidecar failures (Phase 1.9) | `GET /metrics` | manual |
| bitcoind backend: GBT (segwit witness commitment, signet rule), submitblock, distributions signed by its wallet (`fundrawtransaction`, amendment 45) and sent once recorded | `hub_api::bitcoind` | `scripts/regtest-smoke.sh`; the signet miner lab (`lab/`) |
| Auditor against a standalone hub on a real node: hub blocks found by their coinbase, commitments checked against signed headers, payouts read from raw blocks (rules 1–5) | `auditor::node`, `hubledger::btc::parse_block` | `scripts/regtest-smoke.sh` (honest run passes; `CHEAT=underpay`/`substitute_script` caught by rule 5, `stale_proof` by rule 3); `lab/audit.sh` on the signet lab |
| The HashBridge node (P2Poolv2 fork, ADR-006): node IPC version 3, the hub serving the node's work, a payee list committed in each hub-share (TDR 05), federated blocks paid from the window (ADR-005 step 3) | `fed_sidecar::node_ipc`, `hub_api::{node_link, fedwatch, p2pool_api}`; the node in `hashbridge-node` | `tests/node.rs` against `harness::pool_sim`; two nodes and the hub on the private signet (`lab/fed-up.sh`) |
| Auditor for the federation path on a real node: rules 6 (payee lists) and 7 (work conservation, two-sided) from the node's read API and raw blocks | `auditor::node` (`NodeSources`) | `tests/node.rs` (`short_list`, `phantom_miner` caught); `lab/audit.sh` against the signet federation |
| Address miners: `<address>[.worker]` binds the address at authorize (ADR-006 §6) | `hub_api::engine` | `tests/onboarding.rs`; `tests/storage.rs` |
| One ledger per path; each worker's split between the paths on one port (TDR 06 steps 0 to 2) | `hub_api::{split, engine}` | `tests/upstream.rs` |
| SV2 upstream link: Job Declaration client (full-template), custom jobs, pool share verdicts, outage fallback (TDR 06 steps 3-4) | `sv2-link`, `hub_api::sv2_upstream` | `tests/sv2.rs` against the mock pool and JDS (`harness::sv2_sim`, SRI's channel code); `sv2-link` against `pool_sv2:v0.8.0` in the lab |
| Upstream FPPS accounting, arrangement 1: terms chain (kind 1383), daily obligations by work, pool payments and statements; audit rules 8 and 9, rule 5 with upstream dues (TDR 06 step 5) | `hubledger::fpps`, `hub_api::engine::fpps`, `auditor::upstream` | `fixtures/v1/upstream-fpps.json` reproduced by pyledger; unit tests; `tests/fpps.rs` over simulated UTC days (honest hub clean, `fpps_short` and `late_terms` caught) |
| `split=auto` from the share chain, `GET /split/auto`; audit rule 10 (the split) and rule 7 two-sided (TDR 06 step 6) | `hubledger::split_auto`, `hub_api::engine::split_auto`, `auditor::split` | `fixtures/v1/split-auto.json` reproduced by pyledger; unit tests; `tests/split_auto.rs` across a simulated UTC midnight (honest hub passes rules 1 to 10 for `split=50` and `split=auto` miners, `skew_split` caught by rule 10 alone) |
| Both paths end to end on ASIC hardware: an Antminer S21 on the private signet through the hub, the HashBridge node and SRI's SV2 pool, at `split=auto` | `lab/` | on the final build, rules 1 to 7 and 10 (federation, 60,412 receipts) and 1 to 5, 8 and 9 (upstream) pass, rule 9 for the FPPS day of 2026-11-02 (`lab/README.md`) |

| Nostr relays: a hub publishes its announcement, headers, rescales, terms and rotations and takes bindings; rule 3 compares headers against relays; evidence and bindings go to them (Phase 1.4, amendment 21) | `hub_api::relay`, `hub_api::engine::relay`, `auditor` | `tests/relay.rs` against `harness::relay_sim`; `equivocate_header` caught by rule 3 alone; a real `nostr-rs-relay` in `lab/two-hubs` |
| Hub key rotation, kind 1382: `hb-hub rotate-key`, audits across it, a hidden rotation caught from relays (Phase 2.8, amendment 22) | `hubledger::keyrot`, `hub_api::store`, `auditor` | `fixtures/v1/key-rotation.json` reproduced by pyledger and `web/hb.test.js`; `tests/rotation.rs` |
| Esplora for auditors: each block checked against its hash, proof of work and merkle root (amendment 23) | `auditor::esplora` | unit tests with forged blocks; field names and `mediantime` checked against a public instance; a full audit through `lab/two-hubs/esplora-shim.py` |
| A hub joining a federation mines standalone until its node has work; blocks below the share target reach the node (amendment 24) | `hub_api::engine` | `tests/node.rs`; `lab/two-hubs` |
| Decoders survive random and damaged bytes (Phase 2.8, with `cargo-fuzz`) | every decoder of outside input (`fuzz/` in both repos) | `tests/hostile_bytes.rs`; 4 `cargo-fuzz` ASan targets in `fuzz/` + 2 in `hashbridge-node/fuzz/` |
| Production hardening (Milestones 1–2, amendments 46–48): SQLite `synchronous = "full"` + group commit + schema 13 retention pruning; BIP-125 RBF, multi-tx batching, `HBENC1` encrypted & watch-only `psbt_dir` descriptors; job-declaring SV2 probes, make-before-break failback, `split=auto` midnight carry; node multi-batch DAG sync + PEX + DNS seeds | `hub_api::{store,wallet,walletcrypt,engine,sv2_upstream}`, `hashbridge-node` | `tests/storage.rs`, `tests/wallet.rs` (33 tests), `scripts/core-rbf-check.sh`, `tests/sv2.rs`, `tests/split_auto.rs`, `hashbridge-node` `header_sync_test` & `node_swarm_test` |
| Running a hub: one script, Compose profiles, alert rules and a Grafana board, operator and miner guides, OpenAPI, NIP draft (Phase 1.4, 1.9, 1.11, 3.6) | `scripts/hub-up.sh`, `docker-compose.yml`, `docker/monitoring`, `docs/` | run on the server in a fresh directory (`docs/operator.md`) |
| Faults against that federation: a node, a hub and a Bitcoin node killed, a partition, a silently dead link, latency and loss (Phase 2.6's list, in minutes rather than 72 h) | `lab/two-hubs/chaos.sh` | all ten miners pass rules 1 to 7 afterwards, across a live key rotation (`lab/README.md`) |
| The federation itself, on real software: two hubs, each with its own Bitcoin Core and HashBridge node, peered over P2P, ten CPU miners (`HASHBRIDGE_SHARE_FLOOR_BITS` for the hashrate) | `lab/two-hubs` | every miner audited on its own hub (`lab/README.md`) |

## Simulated (stand-ins)

The devnet and the tests keep fast stand-ins for parts that now run for real
in the miner lab: `fed_sidecar::federation` (in-process and linear) and
`harness::pool_sim` for the HashBridge node, `harness::chain::SimChain` for
bitcoind, `harness::sv2_sim` for the SV2 pool and JDS. Still without a real
counterpart:

| Real component | Stand-in | Gap |
| --- | --- | --- |
| An SV2 pool that pays FPPS | SRI's `pool_sv2:v0.8.0`, which has no payout accounting, and `lab/fpps-sim.py`, which pays `hb-fpps-1` from a wallet | Not run against a production pool's payments and statements. |

## Not started

Software that could be written and is not:

- Mode B for real funds (3.4): the experimental mint (amendment 54) is refused on mainnet
  without `HB_ALLOW_MAINNET_EHASH=1`, and the plan item still depends on the legal opinion in 3.8.
- Published artifacts (3.5): `RELEASING.md` has the policy, and nothing is signed or
  published until the project has a key and a registry. Config migration tooling.
- `join.sh`'s public seed list and status page (3.1), and changing a running network's
  parameters (2.5): these need a public network to exist first. The parameter files are built
  (amendment 26).
- Vetted pools: every `pools/<chain>.toml` ships empty until a pool is verified (phase plan 4.2).

Not software, and not something a build can finish. Each needs people, money or a decision:

- The upstream RFC (0.6): drafted (`docs/tdr/rfc-hub-ledger-root.md`), not posted.
- Testnet4 with five outside operators (3.1, 3.2), external security review (3.7),
  legal opinion (3.8), a block drill on a public chain (3.9), and everything in Phase 4:
  mainnet, and verifying a production SV2 pool (Braiins, DMND).

Gates in the plan not yet run at their stated length: ASICs other than the S21 for 48 h (Phase 1's
gate 3), three hubs for 72 h under injected faults (2.6). The load test ran its 24 h and passed
(`docs/operator.md`, Results).
Phase 1's gate 5, a coinbase distributed to ten miners with rule 5 passing for all ten, is met across
two hubs of five rather than one hub of ten.

Hydrapool integration (0.5 / 1.3) is dropped: ADR-006 cuts Hydrapool accounting from the
node.

## Spec amendments this build makes (folded into `01` and `03`; retained for traceability)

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
   `Welcome`, `Work`, `SubmitResult` and `Error`, over §9's framing. The hub
   side is `fed_sidecar::node_ipc` and `hub_api::node_link`
   (`[sidecar] node_url`, `node_token`); the node side is `p2poolv2_lib::hub_ipc`
   in the node repository (`[hub_ipc] listen`, `token`). Both codecs are
   pinned by `fixtures/node-ipc-v3.txt` since version 3 (amendment 10).
   Version 1 (amendment 4) remains for the simulated sidecar until ADR-006
   step 6.
10. **Payee lists** (ADR-006 step 4, TDR 05). A hub-share commits the payee
   list the hub derives from its snapshot (TDR 05 §4), and the node's coinbase
   pays each window by the lists, with the dust fold and output cap (§2, §3).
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
   (`tests/node.rs`). The auditor indexes the share chain down to the
   window of the oldest block it attributes: indexing only one window below
   the tip (until 2026-11-01) attributed just a block at the tip, so a
   one-shot audit left older windows' hub-shares uncounted and rule 7
   unjudged in about one `phantom_miner` run in fifteen.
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
   exceeds it, though not below the port's `min_difficulty` (amendment 18):
   a share above the share chain difficulty is credited at it, what the
   hub-share earns. Audit rule 7 found this on the
   lab (2026-10-31), where the share chain difficulty is tiny. Also, a
   hub-share the node first refused still marks its snapshot referenced and
   is still attributed if a window pays it: one can enter the chain later as
   an uncle, and the lab had two whose snapshots retention then pruned.
15. **Snapshots commit each miner's donation rate** (TDR 05's open item).
   Snapshots are versioned, and version 1 (every snapshot before this) keeps
   its exact bytes, so roots already committed on chain keep verifying.
   Version 2 adds `donation_bps: u16` to each `LedgerLeaf`, after
   `stored_score` (`npub || CompactSize(len) || script || score_le128 ||
   donation_bps_le16`), and appends a version byte (`0x02`) to the
   `SnapshotHeader`, after `taken_at_ms`. A version-1 header has no version
   byte: 117 bytes against version 2's 118, so the length tells them apart
   (a trailing `0x01`, an unknown version or any further byte is refused).
   The header's version fixes its leaves' layout. The JSON forms gain
   `header.version` (absent reads as 1) and `leaf.donation_bps` (absent in
   version 1). The hub now takes version-2 snapshots, each leaf at the
   miner's rate when the snapshot is taken (its binding's, else the hub's
   default), and `donation_bps_committed` is the score-weighted average of
   those leaf rates. The payee list (TDR 05 section 4) and the ledger split
   of a block (amendment 5) use the rate the leaf commits, so a rate change
   between a snapshot and its block no longer makes them disagree, and
   anyone holding a snapshot's leaves can check the project's part; a
   version-1 leaf still uses the miner's rate now. Audit rules 5 and 6
   compute with the committed rate, and rule 5 fails a leaf whose committed
   rate differs from the miner's (`[miner] donation_bps`, else the hub's
   published rate), with evidence; version-1 leaves are audited as before.
   Database schema version 3: `snapshots.version` (`INTEGER NOT NULL
   DEFAULT 1`), added in place to a version-1 or version-2 database, whose
   stored snapshots are all version 1. `fixtures/v1/snapshots.json` keeps
   its first snapshot at version 1, byte for byte as before, and its others
   are version 2; pyledger and `web/hb.js` read both. The `wrong_rate` cheat
   (commits each rate 500 bps high, and lists and pays by it) is caught by
   rule 5 alone (`tests/cheats.rs`). A miner who changes its rate audits
   older snapshots with the old rate, as rules 5 and 6 already required.
16. **One ledger per path; the node link's names** (TDR 06 build-plan steps
   0 and 1). The engine's `upstream_*` names, which meant the HashBridge
   node, are `node_*` (`NodeJob`, `NodeNotify`, `NodeSubmit`, `node_live`,
   `apply_node_payout`, ...), with metrics `hb_node_jobs_total`,
   `hb_node_live`, `hb_node_window_payouts_total` and
   `hb_node_unattributed_sats_total` (were `hb_upstream_*`), and
   `tests/upstream.rs` is `tests/node.rs`. The hub keeps a ledger per path
   (spec §8): scores, snapshot sequence and rescales for the federation and
   for the upstream path, each path numbering its own snapshots. Every job has
   a path, and a share is credited to its job's path: its receipt, rescale
   and `snapshot_seq` carry that path. The federation pipeline is unchanged.
   An upstream pipeline freezes an upstream snapshot per job set and builds a
   solo job on the hub's own GBT template, paying the whole coinbase to the
   hub and committing the upstream root, until the SV2 link (TDR 06 step 3)
   replaces it. A `[[stratum]] path = "upstream"` listener, refused before,
   serves that path's jobs (one job feed per path) until the per-worker split
   (step 2) retires the key; on it the password takes `x`, `path=upstream` or
   `split=100`, and a federation port refuses the upstream path's options as
   before (amendment 12). A block found on an upstream job is the hub's: it is
   kept as a standalone block with `path = upstream`, nothing is split from
   it, its snapshot is kept, and `/window` names its path. The API answers
   `?path=upstream` on `/ledger`, `/proof`, `/receipts`, `/rescales` and
   `/miner` (whose `receipts_recent` follow the path; it shows both ledgers
   and `balance.by_path`), and `GET /snapshots?path=&after=&limit=` lists the
   snapshots kept on a path, each with its kind-38381 event (`d =
   <path>:<seq>`, the header bytes as content), signed by the hub and built
   from the stored header. `/hub` gains `paths`, `upstream` and
   `stratum.upstream`. A hub that never served the upstream path answers it
   with 404, as before. Retention runs per path: an upstream snapshot is kept
   while live, referenced or newest, or when it was the last of its UTC day
   (TDR 06 §5.1); upstream receipts are not pruned until step 5 sets their
   retention; the share cutoff keeps two decay windows of each path's shares.
   A miner has one balance across paths, which mode A pays in one output;
   ledger entries carry the path that earned them, and a payout is written
   as one entry per path, clearing each part. Database schema version 4:
   `standalone_blocks.path` (`TEXT NOT NULL DEFAULT 'federation'`) and the
   receipts index `(npub, path, seq)`; a version-1, -2 or -3 database is
   upgraded in place, everything in it federation, and gains an empty
   upstream ledger. The version is raised because an older build reads one
   ledger and would prune upstream snapshots and receipts. The auditor audits
   one path (`[miner] path` or `--path`, default federation): rules 1 to 7 on
   the federation path, where a block the hub names upstream is left out, and
   rules 1 to 4 on the upstream path, where rule 3 is hub-signed: each kept
   snapshot's 38381 event must verify under the hub's key and name it, and the
   header the hub serves must hash to the root it signed, as must the root an
   upstream block commits. Rules 5 to 7 stay federation-only until upstream
   payouts (step 5). Per-path metrics: `hb_path_jobs_total`,
   `hb_path_receipts_total`, `hb_path_snapshots_total`, `hb_path_blocks_total`
   and `hb_path_snapshot_age_seconds`, labelled by path. No audit format
   changes: receipts, snapshot headers and rescales carried the path byte
   already, so `fixtures/v1` and pyledger are unchanged. Not yet: publishing
   38381 events to relays (the hub has no relay client). Tests:
   `tests/upstream.rs` (a federation and an upstream port with a CPU miner on
   each: separate ledgers and sequences, receipts by path, proofs, both
   audits pass, before and after retention), store and state unit tests.
17. **The per-worker split** (TDR 06 build-plan step 2, ADR-006 section
   5.1). Spec section 11's two listeners per path become one port with
   per-worker routing: `[[stratum]] path = "split"` serves the federation's
   and the upstream path's job feeds on one port, while `federation` and
   `upstream` ports serve one path as before (amendment 16), so the
   reference `[[stratum]] path` key keeps these three values until
   `[upstream]` lands (TDR 06 section 5.10). A hub with a `split` or
   `upstream` port runs the upstream pipeline. New `[split]`: `default`
   (`"auto"` or an upstream percent, 0 to 100; default `auto`), the split of
   a worker whose password names none, and `auto_upstream_bps` (default 0),
   what `split=auto` sends upstream until step 6 computes it from the share
   chain; the reference keys `auto_target_blocks_per_month` and
   `auto_floor_bps` stay refused. Password options (separated by commas,
   semicolons or spaces, case-insensitive): `split=<0..100>` (the upstream
   percent), `split=auto`, `path=federation` (0), `path=upstream` (100), and
   `x` or nothing for the default; options naming different splits conflict
   and are refused, as is `upstream=<pool username>` (arrangement 2, not
   built); `d=` and other words are ignored. SV1 sends one job stream per
   connection, so the first worker fixes the connection's split and a second
   worker with a different one is refused at authorize. Routing: each worker
   row (miner, name, path) accumulates the `share_weight` of its credited
   shares since 00:00 UTC (integers, in memory like the hashrate windows: a
   restart starts the day from zero). When either feed has a new job, a
   session sends the job of the path furthest below its target, the upstream
   path when `W_up * 10^4 < s_bps * (W_up + W_fed)` over the connection's
   workers, the current path on a tie. A switch goes out with `clean_jobs =
   false`, and shares in flight are credited to their own job's path; the
   first job on a new Bitcoin tip goes out clean whichever path it is, and
   the session moves to the chosen path only once that path's newest job is
   on its tip. One session difficulty, capped by the ceiling of the job's
   path, with `mining.set_difficulty` before the notify when a switch lowers
   it; a share is credited at no more than its own job's ceiling (for node
   work the share chain difficulty, amendment 14). Extranonce1 values are
   unique across all of a process's listeners, since two ports can now serve
   the same jobs. Workers stay a row per path in the store (no schema
   change); `/miner` shows each worker once, its counters summed, with
   `path` (its session's path now, else its newest share's), `split`,
   `split_upstream_bps` and `switches` while it is connected, `work_today`
   per path (decimal strings, share-weight units) and `by_path`, and the
   dashboard shows its split, path and today's upstream share. `/hub` gains
   `stratum.split` and `split` (`default`, `auto_upstream_bps`,
   `auto_from`). Metrics: `hb_path_accepted_work_today{path=...}` and
   `hb_split_switches_total`. Audit rule 2's receipt parity counts the
   miner's receipts on both paths against its accepted shares. No audit
   format changes: `fixtures/v1` and pyledger are unchanged. Tests: a
   property test of the routing (random hashrates and steps in them, job and
   tip timings per feed, path difficulties and share latency: a day's
   realised split within one job's worth of shares of the target), router,
   password and per-path ceiling unit tests, and `tests/upstream.rs` (a
   split port and an upstream port: `split=50` within 0.5 pp of 50% of its
   receipted work, `x` at a configured 25%, single-path workers on their
   path only, each share on its job's path, federation audits passing rules
   1 to 7 and upstream audits rules 1 to 4).
18. **The SV2 upstream link** (TDR 06 build-plan steps 3 and 4, in
   full-template mode; TDR 06a). New `[upstream]` (unknown keys refused):
   `pool` and `jds` (`host:port`), `authority_pubkey` (base58check, version
   1; both connections' Noise certificates must verify under it),
   `user_identity` (the hub's account at the pool; SRI's `sri/...` syntax
   refused), `mode` (`full_template`; `coinbase_only` is refused, since
   SRI's JDS refuses it), `nominal_hashrate` (h/s, default 0),
   `outage_solo_secs` (600), `token_pool` (2), `commit_root` (true),
   `connect_timeout_secs`, `reply_timeout_secs`, `declare_timeout_secs` and
   `custom_job_timeout_secs` (10 each), `share_ack_timeout_secs` (600) and
   `retry_secs` (5). It needs an `upstream` or `split` port. The rest of TDR
   06 section 5.10 (`scheme`, `pool_fee_bps`, `payout_address`,
   `settle_days`, `allow_miner_accounts`, backup pools) is refused until
   step 5. Without `[upstream]` the upstream path mines solo jobs, as in
   amendment 16. This replaces the reference `[upstream] jd_client_endpoint`
   and phase plan 3.3's SRI `jd_client`: the hub is its own Job Declaration
   client (`hub_api::sv2_upstream`, on the new crate `sv2-link`, which pins
   SRI's stratum v1.12.0 / sv2-apps v0.8.0 crate set). A session is one
   Noise connection to the pool's mining port (`SetupConnection` with
   REQUIRES_WORK_SELECTION and version rolling, then one extended channel
   whose `max_target` is the target of the lowest `min_difficulty` among the
   hub's upstream ports, and `min_extranonce_size` 8) and one to its JDS
   (DECLARE_TX_DATA), reconnected with backoff (1 s doubling to 60 s). On
   each new tip and each `template_refresh_secs` the engine freezes an
   upstream snapshot, takes its node's template and declares a job set:
   `DeclareMiningJob` with every wtxid, `ProvideMissingTransactions`
   answered from the template, then `SetCustomMiningJob` at once. The
   coinbase is version 1 with scriptSig `BIP34(height) ||
   PUSH("/hashbridge/") || PUSH(N) || extranonce` (the extranonce ends it,
   since the pool rebuilds the scriptSig as prefix || extranonce) and
   outputs the pool's first output carrying the whole coinbase value, the
   pool's other outputs, `OP_RETURN "HBR1" || upstream root` (with
   `commit_root`) and the witness commitment; the declared coinbase is
   SegWit-serialized. The full extranonce is the pool's prefix, the rest of
   its rollable bytes less 8 (zeros the hub fixes), the session's
   extranonce1 (4) and the miner's extranonce2 (4). The Stratum V1 job is
   issued only when the pool takes the custom job, with the difficulty of
   the target the pool bound to it as its ceiling (`max_difficulty`, as for
   node work, amendment 14; `SetTarget` binds later job sets only), and a
   share is credited at no more than that difficulty. The port's
   `min_difficulty` is a floor under the ceiling (lab, 2026-10-31: after an
   idle hour the pool's vardiff sent 1/65536 and an S21 stopped hashing). A
   session held there mines shares the pool credits at its own difficulty,
   and 16 of those within 60 s send `UpdateChannel` with the larger of
   `nominal_hashrate` and the measured rate, at most once a minute; the job
   set after the pool's `SetTarget` is declared at once
   (`hb_upstream_retargets_total`).
   `SetCustomMiningJob.min_ntime` is constant per tip (SRI stales every
   earlier job of the channel when it changes) and moves to the template's
   time only when it is 6,600 s old (a share's ntime must be at most
   `min_ntime + 7200` at the pool); the job takes no share with an earlier
   ntime. A share meeting its job's pool target is queued for the pool
   before local accounting and recorded in the new `pool_shares` table with
   each verdict: `pending`, `submitted` (with its sequence number),
   `accepted` (by a batch `SubmitShares.Success`, with the batch's
   `last_sequence_number`; the pool acknowledges only in batches),
   `rejected` (with the pool's code), `unconfirmed` (no verdict within
   `share_ack_timeout_secs` or before the session ended) or `dropped` (never
   sent: the session ended, the hub's node left the job's tip, or the
   session's own check refused it). Queued shares and solutions go out
   before a job set on a new tip, since the pool stales every earlier job of
   the channel when it takes one (the devnet test caught the share that
   found a block rejected as `stale-share` without this). A block on a
   custom job goes to the hub's bitcoind first, then `PushSolution` to the
   JDS, then the share to the pool (nobody else propagates it: the pool does
   not submit blocks found on custom jobs, and `PushSolution` is a no-op at
   SRI v0.8.0). It pays the pool, so it is not kept as one of the hub's
   standalone blocks, but its snapshot is kept. Failures: a changed channel
   (extranonce prefix or its length, pool outputs) makes the hub declare
   again at once; `stale-chain-tip` is retried on the hub's newer tip when
   its node has one, at most twice in a row; anything else (a repeat, a
   refusal, a timeout, the link going down) opens an outage. In an outage
   the upstream path's jobs are solo jobs paying the hub (credited to the
   upstream ledger, as before) for `outage_solo_secs`; then split ports
   route all work to the federation (a split session's split counts as 0,
   `path=upstream` included, and it moves at once; upstream ports keep
   mining solo jobs) until the pool takes a custom job again, which ends the
   outage. Each outage is recorded in the new `upstream_outages` table
   (start, end, when routing moved to the federation, reason), and one still
   open when the hub stopped is closed at its next start. `GET
   /upstream/outages?from=&to=` lists them; `GET
   /upstream/statements?from=&to=` gives per UTC day the pool shares by
   verdict, rejections by code, drops by reason, the accepted work (count
   times `share_weight` of each job's pool target, a decimal string; not the
   pool's truncated `new_shares_sum`) and the day's outages: TDR 06 section
   5.11 as far as step 4 (pool statements, payments and obligations come
   with step 5). Both are signed and answer 404 without `[upstream]`.
   `/hub`'s `upstream` shows the pool, JDS, authority key, account, mode,
   `commit_root`, `outage_solo_secs` and `nominal_hashrate` (there is no
   secret in `[upstream]`), the link's state, `jobs` (`sv2`, `solo` in an
   outage, `none` before the first custom job), the channel (id, prefix,
   extranonce size, difficulty) and the open outage; `upstream_pool` names
   the pool, and `/health` gains `upstream`. Metrics: `hb_upstream_link_up`,
   `hb_upstream_outage` (0 none, 1 solo, 2 federation routing),
   `hb_upstream_outages_total`, `hb_upstream_sessions_total`,
   `hb_upstream_declares_total{result=declared|active|failed|redeclared}`,
   `hb_upstream_missing_tx_rounds_total`,
   `hb_upstream_pool_shares_total{verdict=...}`,
   `hb_upstream_rejections_total{code=...}`, `hb_upstream_shares_sum_total`,
   `hb_upstream_solutions_total{result=pushed|not_pushed}` and
   `hb_upstream_pool_difficulty`; an alert fires when 10% or more of the
   last 100 verdicts are rejections. Templates: the bitcoind backend reads
   each transaction's wtxid (GBT `hash`) and always carries a witness
   commitment (GBT's, or computed from the wtxids), and the devnet's
   `SimChain` gains a mempool, carries the commitment and takes SegWit
   blocks with transactions; so federation and solo coinbases on the hub's
   own template now always end with the witness commitment, which the
   in-process federation accepts as the coinbase's last output. Database
   schema version 5: `pool_shares` and `upstream_outages`; a version 1 to 4
   database gains both, empty, on open. No audit format changes:
   `fixtures/v1` and pyledger are unchanged. Not yet: coinbase-only mode,
   `UpdateChannel` following the upstream hashrate beyond that re-target,
   backup pools,
   arrangement 2, pruning `pool_shares`, and step 5's terms and FPPS. Tests:
   the coinbase the engine builds, rebuilt by SRI's pool-side
   `ExtendedChannel` (the same bytes and txid as the miners' Stratum V1
   coinbase; a share ground on it validates there; the JDS's rebuild parses
   with our outputs; the block deserializes with its Merkle root and witness
   commitment); the `min_ntime` rule, the failure classification, the
   router's move when a path closes or reopens, and the store's new tables;
   and `tests/sv2.rs` against `harness::sv2_sim` (the mock pool and JDS on
   SRI's channel code, its tip following the chain): custom jobs declared
   and taken with `ProvideMissingTransactions` rounds, shares accepted in
   batches and recorded verdict for verdict, blocks to the hub's node and
   the JDS, rejections with the pool's code, a new target binding later jobs
   only, extranonce prefix changes (one arriving between a declaration and
   its custom job), federation audits (rules 1 to 7) and upstream audits
   (rules 1 to 4) passing and the split holding; and an outage's solo jobs,
   federation routing and recovery for refused declarations, a refused
   custom job, a `stale-chain-tip` repeated after its retry, and a dropped
   connection with its reconnect.
19. **Upstream terms and the FPPS obligation, arrangement 1** (TDR 06
   build-plan step 5; ADR-006 U1 and U2; audit rules 8 and 9). A hub with
   `[upstream]` mines into its own account at an FPPS pool and owes each
   miner, per UTC day, the FPPS value of the miner's receipted upstream work,
   whatever the pool paid; the hub carries the difference. **Terms (U1).**
   New `[upstream]` keys (refused until now): `scheme` (`fpps`; `pplns` is
   step 8), `pool_fee_bps` (0), `payout_address` (where the pool pays the
   hub; default the hub's payout script), `settle_days` (1, at most 7) and
   `allow_miner_accounts` (only `false`; arrangement 2 is step 7); backup
   pools stay refused. The hub publishes its terms as a hash chain of Nostr
   events of the new kind 1383, signed by the hub: the content is the
   canonical JSON of `{seq, prev, effective_from, pools: [{name, mining_url,
   jds_url, authority_pubkey, user_identity, scheme, pool_fee_bps}],
   arrangements: [1], hub_fee_bps, donation_bps, settle_days, fpps_method:
   "hb-fpps-1", payout_address}` (`prev` the event id of version `seq - 1`,
   null for version 1), with tags `seq`, `effective_from`, `method`, `chain`
   and `prev`. At start (`Engine::sync_terms`, also callable after a config
   change) the hub publishes a version when `[upstream]` or its fee and
   donation differ from the newest one. Version 1 takes effect when it is
   published; every later version no sooner than 24 h after it, and until
   then the version before applies. (TDR 06 section 5.6 asked 24 h of every
   version; the first has no earlier terms a miner relied on, as a first
   payout binding takes effect at once, spec section 10.) An upstream receipt
   is valued under the version whose `effective_from` is the latest at or
   before its signed `unix_ms`: terms by time, no receipt field (TDR 06
   section 8 item 5, decided). `GET /upstream/terms` serves the chain, each
   version with its event and status (`in_force`, `pending`, `superseded`).
   **Rate (U2, method `hb-fpps-1`, `hubledger::fpps`).** For UTC day `t`
   (`[t * 86400, (t + 1) * 86400)`): its blocks are the main-chain blocks
   whose header time is in the day, looked for from the first height whose
   median time past is at least `start - 7200` to the first whose median
   time past is at least `end` (the lab FPPS simulator's range; one rule for
   the hub, the auditor and pyledger, so they agree on the set even for
   blocks dated far from their neighbours, such as the first blocks after a
   day without any). `R_t = floor(sum(subsidy + totalfee) / n)` from
   `getblockstats`, `T_t` the hardest block's target (the harder one on a
   retarget day). A day is final once that upper height exists: no later
   block can be dated in it. A day without blocks takes the previous day's
   `R` and `T` (source `previous`); the first day, the UTC day terms
   version 1 took effect, has no previous day and takes the newest block
   whose header time is before its end (source `tip`, the simulator's word),
   so every later day has a previous one and the rule does not depend on
   where an auditor starts. `V = floor(W * T_t * R_t * (10^4 -
   pool_fee_bps) / (2^16 * T_1 * 10^4))` in 512-bit integers, `W` the sum of
   `share_weight(local_target)` over the miner's upstream receipts in the
   day under one terms version; `due = miner_due(V, 1, 1, b_m, 0,
   hub_fee_bps)` (amendment 5's split: donation `V - gross`, fee, net), `b_m`
   the rate the miner's leaf commits in the upstream snapshot current at the
   day's close (the newest taken before its end; retention keeps it), else
   the terms' `donation_bps`. TDR 06 section 8 item 4 (the chain-mean fee
   term, the harder target on retarget days) is built as proposed.
   **Settlement.** `settle_days` after a day closes and once it is final,
   the hub settles it, in order from the first day: in one transaction the
   day's rate (`upstream_rates`), each miner's obligation per terms version
   (`upstream_days`: `W`, receipts, the snapshot and rate used, `V`, gross,
   donation, fee, net) and the ledger entries, `path = upstream`,
   `period_day = t`: `credit` `V`, `donation` and `hub_fee` negative, the
   project account's donation; the miner's payout script comes from its
   leaf (else its binding). Mode A pays the miner's one balance (TDR 06
   section 5.1). The chain reads run outside the engine lock: an accounting
   loop (`hub_api::engine::fpps::run`, spawned on a hub with terms) plans a
   round under the lock (the scan position, the next day due, the previous
   day's rate), reads the chain without it (the day's headers and
   `getblockstats`, kept across retries with the rates computed; up to 20
   blocks of the payment scan) and applies the result under it, dropping
   it if the scan or the next day moved meanwhile; `tick` reads nothing for
   it. Under the lock stay the day's work summed in SQL (on a partial index
   of upstream receipts by time) and the settlement transaction: 0.95 s and
   0.14 s for a day of 1,000,000 receipts from 1,000 miners among 4,000,000
   (`store::tests::upstream_day_timing`, by hand), growing with the day's
   receipts. Receipts before version 1 are not valued, and alerted.
   `GET /upstream/days/:miner?from=&to=` serves, per settled day, the rate,
   the obligations and the entries written.
   **Stale upstream shares.** A share on an upstream job whose tip the path
   has left is refused as stale (Stratum error 21, counted stale), with no
   receipt and no credit: the tip of the newest upstream job issued, and
   for a custom job also of the newest job set declared to the pool (the
   test `queue_pool_share` makes, whose `stale-tip` drop now only counts
   races). A block the hub's node took is not stale; a switch between paths
   on one tip stays valid. So the obligation covers only work a pool could
   pay; FPPS pools do not pay stale shares either (the lab found 631 of
   1,209 pool shares dropped `stale-tip` yet credited, on a chain with a
   block every 0.8 s). The CPU miner counts error 21 as stale, not rejected.
   **Pool payments and statements.** The hub reads each new block for
   outputs paying its upstream payout script outside coinbases and records
   them (`upstream_payments`, by the UTC day of the block's header time; a
   block the chain no longer has rewinds the scan 10 blocks). It does not
   read the pool's files: the chain is enough. `GET /upstream/statements`
   gains, per day from the first terms day: `settled`, the `rate`, the
   `obligation` (miners, value, gross, donation, hub fee, net),
   `pool_value_sats` (the FPPS value of the work the pool accepted that
   day, at the same rate and the pool fee in force at its close),
   `payments` and `payments_sats`, and `cumulative` running totals since the
   first day (`obligation_sats`, `pool_value_sats`, `payments_sats`,
   `carried_sats` = obligations less payments): reconciled cumulatively,
   since a pool may carry small amounts. Importing a pool's own statement
   is not built. `/hub`'s `upstream` gains `scheme`, `arrangements`,
   `fpps_method`, `terms_seq`, `terms_pending`, `pool_fee_bps`,
   `settle_days`, `payout_address` and `settled_through`; metrics
   `hb_upstream_terms_seq`, `hb_upstream_stale_shares_total`,
   `hb_upstream_days_settled_total`, `hb_upstream_obligation_sats_total`
   and `hb_upstream_payments_sats_total`. Upstream receipts are pruned
   `receipts_days_after_maturity` days after their day was settled. A hub
   without `[upstream]` (solo upstream jobs, amendment 16) publishes no terms
   and owes nothing by U2. Database schema version 6: `upstream_terms`,
   `upstream_rates`, `upstream_days`, `upstream_payments`,
   `ledger_entries.period_day` and the partial index
   `receipts_upstream_time`; a version 1 to 5 database gains them on open. **Audit.** Rule 8 (upstream audit): the served chain verifies,
   numbers from 1, each version names its predecessor, `effective_from`
   rises, version 1 is in force no sooner than published and each later
   version no sooner than 24 h after; it extends the chain the auditor kept
   (`[rules] terms_file`); no upstream receipt predates version 1; and every
   credit `/upstream/days` reports is under a version published in time and
   in force for the receipts it values. Rule 9 (upstream audit): for every
   settled day, the due recomputed from the miner's receipts and the chain
   alone (`getblockheader` and `getblockstats` from the miner's node, or the
   devnet's `/chain/header/:height`) per terms version is no more than the
   hub's figure, and the day's ledger entries credit what the hub's figures
   say. Rule 5 now also counts the upstream dues of each day once the
   chain's median time past is `1 + settle_days` days past the day's start
   plus the distribution interval, and `grace_blocks` more blocks are on
   top: the federation audit counts both paths' dues against the miner's
   chain receipts (the whole balance), the upstream audit the upstream dues
   alone; and on the upstream path too the leaves must commit the miner's
   script and rate (amendment 15). Cheats: `fpps_short` (credits 90% of each
   obligation) is caught by rule 9 as soon as the day is settled, and by
   rule 5 as well once its dues are past due; `late_terms` (applies a terms
   change an hour after publishing it) is caught by rule 8 alone
   (`tests/fpps.rs`). `fixtures/v1/upstream-fpps.json` pins the method
   (median time past, the day's block set, rates from a first day without
   blocks, a day after a gap, a retarget day, a day without blocks and a day
   not final; `V` with intermediates past 256 bits; the obligations of three
   miners' receipts across days and terms versions) and the terms chain
   (events, ids, signatures, the 24 h rule) for Rust, pyledger and
   `tests/fixtures.rs`. The engine and the devnet chain take a clock
   (`Engine::with_clock`, `SimChain::with_clock`) so tests cross UTC days
   without waiting. Not yet: importing pool statements, backup pools, PPLNS
   pass-through, arrangement 2, and revisiting a settled day after a reorg
   deeper than its finality.
20. **`split=auto` from the share chain; audit rule 10; rule 7 two-sided**
   (TDR 06 build-plan step 6; ADR-006 sections 5.2 and 7, U3). **The
   fraction (method `hb-auto-1`, `hubledger::split_auto`).** For UTC day
   `t`, `f_t` comes from the share chain's main-chain shares of day `t - 1`,
   each dated by its own `time`, which P2Poolv2's consensus checks (above
   the median of its 11 ancestors; nobody checks the Bitcoin header's time).
   Day `d`'s shares are those dated in `[d * 86400, (d + 1) * 86400)` among
   the heights from the first whose share chain median time past (the
   median, sorted index `len / 2`, of the share times at heights `h - 10 ..=
   h`; it never falls) is at least `start - 7200` to the first (`hi`) whose
   median time past is at least `end`, as Bitcoin's bounds `hb-fpps-1`'s
   blocks (amendment 19); every share above `hi` has a time above `end`, so
   the top of the range is exact. A day is final once the share chain's tip
   is at least `hi + 10`. Of those shares, one whose Bitcoin target `T` is
   more than 4 times above or below `M`, the median Bitcoin target of the
   day's dated shares (256-bit targets, sorted, index `len / 2`), is left
   out (kept when `T <= 4M` and `4T >= M`): nothing checks a share's Bitcoin
   bits, and one cheap share with a regtest's bits would otherwise drive `f`
   to 1 for a day for every hub; Bitcoin's retarget moves the target by at
   most 4 times, so an honest day loses nothing, and a regtest devnet, whose
   shares all carry the same bits, keeps them all, while a chain that
   retargets several times in one day (the lab signet) can lose its
   extremes, the same for the hub and the auditor. Over the kept shares:
   `r_i = floor(T_btc,i * 2^64 / max(T_share,i, 1))`, `m = floor(sum(r_i) /
   n)`, `f_bps = clamp(floor(2,592,000 * m * 10^4 / (share_interval_s *
   target_blocks_per_month * 2^64)), floor_bps, 10^4)` in 512-bit integers,
   one floor at the end; a day without shares takes `floor_bps`; auto's
   upstream fraction is `10^4 - f_bps`. A HashBridge node's `/share_headers`
   serves everything this needs (each confirmed share's `time`, `bits` and
   `bitcoin_header` with its `bits`); the node is unchanged, and
   `harness::pool_sim` now serves each share's `time` (its header time raised
   above its ancestors' median, as the consensus requires). **Parameters and
   terms.** New `[split]` keys `auto_target_blocks_per_month` (10),
   `auto_floor_bps` (1000) and `auto_share_interval_secs` (10) replace
   `auto_upstream_bps` (a config that still sets it is refused with a
   pointer to them). They are terms: the kind-1383 content gains `split:
   {default, share_interval_s, target_blocks_per_month, floor_bps}`, last,
   omitted from versions before this one (whose events and ids are
   unchanged), so a hub that published those publishes a new version, in
   force 24 h later. Rule 8's chain check also fails split terms that cannot
   be used (a default that is neither `auto` nor a percent 0 to 100, a zero
   interval or target, a floor above 10,000). Day `t` uses the split terms in
   force at its start, or version 1's on the day version 1 takes effect; a
   version without them gives none. **Which hubs.** A split port offers
   `split=auto` only with `[upstream]` (the terms) and `[sidecar] api_url`
   (the node's read API): without them `[split] default = "auto"` on a split
   port is refused at start and `split=auto` at authorize; a federation port
   still takes `split=auto` as the federation. **The hub.** A loop
   (`hub_api::engine::split_auto::run`, spawned on a hub that offers auto)
   plans under the engine lock, reads the node's `/share_headers` outside it
   (a binary search on the median time past, then the day's range in pages
   of 100) and applies under it, dropping a result whose day ended
   meanwhile: once day `t - 1` is final it stores day `t`'s value (`split_auto`)
   and routes auto workers at `10^4 - f_bps`; until then (minutes after
   midnight at 10-second shares, or the whole day if the share chain stalls)
   at `10^4 - floor_bps`, and the routing, which balances the day's work,
   brings the day to its target once the value comes. A session reads the
   day's value at each routing decision. Work credited while an upstream
   outage is open no longer counts in the routing's day work (rule 10 leaves
   the outages out). `GET /split/auto?from=&to=` (signed; 404 on a hub
   without auto) gives each stored day: `day`, `from_day`, `terms_seq`,
   `params`, the range searched (`lo`, `hi`), `shares` (kept) and
   `left_out`, the `first` and `last` dated in the day (height, share time),
   `mean_q64` (decimal), `expected_milli`
   (`E` in thousandths of a block per 30 days, saturated), `f_bps`,
   `upstream_bps` and `computed_ms`, and today's status. `/hub`'s `split`
   is now `{default, auto: {available, method, share_interval_s,
   target_blocks_per_month, floor_bps, terms_seq, today: {day, status
   (computed, pending or no_terms), f_bps, upstream_bps}}}` (was `{default,
   auto_upstream_bps, auto_from}`); the dashboard shows today's value;
   metrics `hb_split_auto_upstream_bps` and `hb_split_auto_pending`.
   Database schema version 7: `split_auto` (day, from_day, terms_seq, the
   three parameters, lo_height, hi_height, shares, left_out, first_height,
   first_time, last_height, last_time, mean_q64, expected_milli, f_bps,
   computed_ms); a
   version 1 to 6 database gains it, empty, on open. **Rule 10 (U3).** The
   federation audit runs it when the miner declares its split (auditor
   `[miner] split = <0..100>` or `"auto"`, or `--split`): it already reads
   both paths' receipts. Per UTC day of the receipts' signed time, `p =
   W_up / (W_up + W_fed)` with each receipt weighing
   `share_weight(local_target)`, against `s`: the declared percent, or for
   auto `10^4 - f_bps` recomputed from the node's share chain (the auditor's
   `p2pool_api`) and the hub's terms. A day of at least 500 receipts fails
   when `|p - s| > 2%`; the newest 30 days with a target fail when the work's
   upstream share is more than 0.5% from the work-weighted target, once they
   hold 15,000 receipts. Both paths count up to the earlier of the two
   receipt reads, by the `signed_at_ms` of each read's last page: the hub
   signs its responses at its engine's clock, the one receipts carry, and
   reads `/receipts` and its time under one lock, so every receipt issued
   before that time is in the read. Receipts inside the outages the hub lists
   (`/upstream/outages`, the intervals `/upstream/statements` shows) are left
   out and the outages reported; days older than the hub's receipt retention,
   days whose day before is not final on the auditor's share chain, and days
   without split terms are not judged (and noted). The report gains `split`
   (each day's receipts, work per path, upstream share, target, `f` and
   verdict; the outages; the 30-day check; notes). **Rule 7, two-sided.**
   Besides fewer than `0.9 L - 5 sqrt(L)` hub-shares, the rule fails more than
   `1.1 L' + 5 sqrt(L') + 2`, `L'` the hub-shares the credited federation
   work implies from above: the weight credited between consecutive
   committed snapshots read at the earlier one's `D`, summed (`L`, the lower
   bound, reads the whole span at the last snapshot's `D`, which across decay
   windows undercounts: three windows read a third), and 2 for hub-shares
   found on a span's last jobs and credited after it. A hub that receipts
   federation work as upstream fails it. **Cheat.** `skew_split` routes every
   split strictly between 0 and 100%, `auto` included, 300 bps more to the
   federation than its split: caught by rule 10 alone
   (`tests/split_auto.rs`). **Fixtures and tests.**
   `fixtures/v1/split-auto.json` (a share chain over eight UTC days: no
   shares, a mid-range day at ADR-006's 1 EH/s on a 1 ZH/s network, a
   Bitcoin retarget with a drifting share target, one share with a
   regtest's Bitcoin bits left out, a day below the floor with a share dated
   ahead into the next day but below its range, a gap, a day whose shares
   all carry a regtest's bits (all kept, `f` clamped at 1), a day not final;
   two parameter sets; the Bitcoin-target filter at exactly 4 times either
   way (kept), just past it (left out) and with an even count; share ratios;
   the rounding at and below each boundary for three parameter sets; terms
   with split parameters by day, an unusable one and one without) for Rust,
   pyledger and `tests/fixtures.rs`; the other fixtures are unchanged.
   `lab/audit.sh` takes `SPLIT=` for the auditor's `--split`. **Known
   limitations** (TDR 06 section 8 item 13). Pending routes at the floor:
   until a day's value is computed (minutes after midnight, or all day if
   the share chain does not finalise the day before), auto routes at the
   floor rather than at yesterday's `f`, and a day spent wholly pending may
   fail rule 10 against the value computed later. Parameters change the day
   after: a change of the split terms applies from the first UTC day that
   starts after its 24 h delay, and a hub whose terms predate this amendment
   has no auto parameters until its new version is in force. A value is
   stored once: a share chain reorganisation deeper than 10 shares after a
   day was computed makes the hub's value and the auditor's recomputation
   differ. Not yet: an hourly cadence (TDR 06 section 8 item 7: daily,
   decided).

21. **Relays** (Phase plan 1.4). `hub_api::relay` is a NIP-01 client over one blocking
   websocket, used by the hub, the auditor and `hb-miner`. `[identity] relays` gets its own
   thread per relay: it publishes what `Engine::relay_batch` says that relay has not taken,
   with a cursor per relay in `hub_meta`, and applies the kind-38380 events it finds. The
   spec's `sources.relays` is `[sources] relays` in `auditor.toml`. **Rule 3 grows a check:**
   the header a relay holds for a snapshot, signed by the hub, must equal the one the API
   serves. A relay having nothing proves nothing, so the check can only fail on a header
   the hub really signed. Federation headers are published once a hub-share references
   them; one unreferenced after 10 minutes is passed over. Kind 1380's `at_seq` tag names
   `at_snapshot_seq`. `CheatFlags::equivocate_header` is caught by rule 3.

22. **Key rotation** (Phase plan 2.8). Kind 1382 as the schema has it, with one tag added:
   each path has its own snapshot sequence, so `effective_seq` is the federation path's and
   `effective_seq_upstream` the upstream's. `GET /key/rotations` is new, and so is database
   schema 8 (`key_rotations`). `hub_meta.hub_npub` moves to the new key, and a store resolves
   each row's key by its sequence, since it keeps no key per row (`HubKeys::key_at`). An auditor
   anchors on any key in the chain; older events stay valid because each link was signed by the
   key it replaced. It stops when its relays hold a confirmed rotation the hub's API does not
   serve. `snapshot_event` signs with the current key, so an upstream header from before a
   rotation is served under the new key's event signature with the old key in its header: the
   copy on relays, under the old key, is what binds it, and rule 3's comparison covers it. The
   devnet's in-process federation keys hubs by `hub_npub` and does not follow a rotation.

23. **Esplora** (the schema's "bitcoind RPC, or an Esplora base URL"). `[sources.esplora]`, with
   the same `from_height` and `p2pool_api` as `[sources.bitcoind]`. `reward` reads the coinbase,
   so a block that claims less than its fees differs from `getblockstats` there; rule 9 reports
   that day against this reader, and a node settles it.

24. **Node link states.** `node_live` means the link is up. The hub mines standalone until the
   node's first work on that link (`hb_standalone_fallback` is 1 until then, and `GET /hub`'s
   `mode` says so), rather than leaving miners on its last job. A hash meeting the Bitcoin target
   but not the share chain's now goes to the node, which submits the block and refuses the share.
   Only chains whose difficulty trails the share floor see these, but a share-block orphaned with
   no later share taking it as an uncle looks the same, on any chain. A node that says nothing for
   three template refreshes (at least 90 s), while it has work or shares to answer, is treated as
   gone: a dead TCP path tells neither end for up to half an hour.

   **Attributing a block that is no share** (`fed_sidecar::p2pool::attribute_by_tip`, found by
   the first two-hub run). Such a block pays the federation's window, whichever hub found it, so
   every hub in that window is paid by a block its node has no share for. Rule 3 called this
   "the hub does not account for it", which is wrong for every hub but the finder, and the hub
   could not credit those sats (ADR-005's unattributed sats). Now hub and auditor try the shares
   within 600 s before and 60 s after the block's time, newest first, for the tip whose window
   the coinbase pays exactly, and treat the block like any other on that window. A block the hub
   itself found still has its root checked. Uncles are tried too, since their tips are often why.

   If no tip explains the coinbase, as when its tip lost a partition and this node never held it,
   the auditor reports it ("unexplained blocks") and no rule fails. Failing would accuse every hub
   in that window, and would catch little: a hub keeping a block for itself would pay another script,
   which no scan can find. A hub's own standalone block, and a block the hub says it found, still
   answer to rule 3. The hub retries for 144 blocks past maturity, then counts what it was paid as
   `hb_node_unattributed_sats_total`. Those sats stay with the hub and are not owed by any rule, which
   is a real gap, small because lists pay miners directly and only dust and fee reach the hub's output.

   Hub-share rows are written before the share leaves, so a hub killed before the node answers still
   knows a share that enters the chain and is paid.

   A hub's share index heals from a reorg of any depth: a sync goes on down until the chain joins
   what it has. It stopped at 10 shares, so a partition left holes, and each later window failed
   with "share is not indexed" until the hub restarted.

   Rule 7 counts a refused hub-share whatever snapshot it names, and reads every page of
   `/hubshares`, which gains `offset`. It read only snapshots the chain shows a share for and ignored `truncated`, so when
   hashrate far outran the share chain, proven work went uncounted and an honest hub failed (an S21
   at 100% on the share floor, nine hub-shares in ten refused).

   `node_link` reads frames on their own task. Reading inside a `select!` with a timer lost the bytes
   of a frame split across packets, and the stream its place: it first showed under 100 ms of latency.

25. **A test network's share floor.** `HASHBRIDGE_SHARE_FLOOR_BITS`, set when building the node,
   replaces `MAX_POOL_TARGET`, ASERT's ceiling and the genesis's anchor, so the network gets its own
   genesis hash and its nodes refuse every other network. Unset, nothing changes. A chain's first
   share is at the genesis's target, since ASERT measures from the parent's time.

26. **Launch parameters** (Phase plan 2.5). The spec's `params.toml` is `networks/<chain>.toml`, one
    per network. The keys are the node's actual constants: `window_shares = 120960` and `maturity_skip`,
    `uncle_depth`, `max_payees`, `max_outputs`, `dust_sats`, `floor_bits`, `asert_halflife_secs`,
    `genesis_time`, `genesis_share_hash`, `seeds`. There is no `network_magic`, since the protocol string
    carries the genesis hash, and no `share_version`, `project_address` or activation keys: none of them
    does anything yet, and config rejects what is not implemented.
    `federation_id` is TaggedHash("hubledger/federation", canonical JSON of the file without its seeds),
    pinned in `fixtures/v1/network-params.json` and pyledger. The plan commits the file's hash in the
    genesis share; here it is the other way round, since the node compiles these values in: the file
    names the genesis hash, and the hash commits the start time and the floor. The other values are
    held only by the node's source, so two builds that differ in `window_shares` share a genesis. The
    hub compares its own payout constants with the file (`check_build`).
    A hub with `[network] params_file` refuses a node whose Welcome names another network or genesis,
    and mines standalone. Without it, it still refuses another network. `GET /hub` adds
    `genesis_share_hash`, `GET /network` serves the file, and the auditor stops if the hub's genesis is not
    that of the node it reads, or (`[rules] network_file`) the hub's federation is not the miner's.
    `HASHBRIDGE_GENESIS_TIME`, a build argument beside amendment 25's floor, sets the start time, and
    `p2poolv2_cli genesis --network <n>` prints the resulting hash. `scripts/new-network.sh` does both.
    The file's values reach the node's build through `HB_GENESIS_TIME` and `HB_SHARE_FLOOR_BITS`.

27. **A block with no share** (amending the attribution in ADR-005 and amendment 24). Three rules, in
    order, run by hub and auditor alike (`fed_sidecar::p2pool::attribute_no_share`): a tip around its
    time whose window the coinbase pays exactly; if the hub found the block, its own hub-share; else
    the hub's latest confirmed share at or before the block's time, within one payout depth. All of what
    the block paid the hub goes to that one share's snapshot, so rule 5 covers it. Before this, such a
    block's sats stayed with the hub and no rule looked at them. Payees the coinbase paid directly are
    not known then, so a miner listed there is credited as well: a small error against the hub's
    other miners, in a case that needs a reorganisation deeper than the maturity skip once the chain
    has 6,048 shares, since every tip at a height has the same window until then. Nodes do not keep or
    serve losing branches for this: the winning side never received them.
    Two more things follow. The hub decides at maturity from the chain as it is then, not from
    what it saw when the block was found, and only shares still on the chain count (confirmed, or named
    as an uncle), since an auditor starting later never saw the others. And the question waits until
    the chain has gone 60 seconds past the block's time, so that its tips are indexed.
    A known limit: a share chain partition still unsettled when the first block found during it
    matures. The side that loses decides those blocks without the branch that wins, and an auditor
    reading the chain afterwards can get another answer, in either direction. On a real chain that takes
    a partition of about 17 hours; on the two-hub lab's signet maturity is 3 to 8 minutes. Measured
    there block by block against the auditor's dues, on one chain: a 5-minute partition left 118 blocks
    attributed differently, the hub crediting more on 74 (11.9e9 sats) and less on 44 (7.3e9), so its
    miners received 0.39% to 0.51% more than due. Three more 5-minute partitions left 12 blocks (net
    −0.25e9 sats), none, and 10 (net +0.49e9): the first and third ones' blocks matured within 2½
    minutes of the partition ending, the second one's, mined more slowly, after about 3. 100-second
    partitions left none. Hub and auditor agreed on every other block, through node, hub and Bitcoin
    node kills, a silent link and latency. Since the net can fall either way, rule 5 can fail on it,
    and a later run did: 237 blocks, net −1.88e9 sats, each of the losing hub's miners 0.04% short.
    Amendment 34 closes this: the hub decides those blocks again once the chain changes under them.

28. **Audit cost and hub-share retention.** Hub-shares no longer live in memory: `/hubshare` and
    `/hubshares` read SQLite, with a new index on `snapshot_seq`. `[storage] hub_share_days` (90 by
    default, at least 30, 0 keeps them) prunes rows and proofs, except blocks'. The reference schema's
    list of tables never pruned loses `hub_shares`. `GET /hub` publishes the value. The auditor's
    federated scan starts there, and leaves out a block newer than that whose window reaches a share
    older than that, whose proof may be gone. It reports what it left out (`blocks_before_retention`).
    A missing proof for a share newer than the cutoff still fails rule 3.
    `POST /hubshares/proofs` serves 500 proofs in one request, so rule 7 and the block scan no longer
    make one request per hub-share. `[rules] state_file` keeps the proofs, which cannot change, and
    the blocks that matter up to 12 below the tip, checked against the chain when next read. A run then
    reads only what is new. It still attributes every block from the share chain. On the S21's history
    an audit took 403 s, and 376 s from the state file: the 27 s saved is 430 blocks of chain, and 335 s
    of what is left is 221 blocks with no share, 1.5 s each, since each tries every tip within 11 minutes
    of its time, against 10 ms for a block with a share. A block misses the share target only where
    Bitcoin's target is easier than the share floor, as on this signet, and otherwise has no share only
    if it lost a race and no later share took it as an uncle. So that search stays as it is. A hub runs it
    outside the engine's lock.
    The 24-hour load test found the hourly retention job scanning `shares` under the engine's lock,
    a 22 s stall at 10 million rows. Timing the prunes it had not reached puts a row at about 0.2 ms, so
    a batch of 10,000 would hold the lock for 2 s. Snapshots are deleted 5 at a time, since each holds
    every miner's leaf.
    `shares_path_id` is added, without a schema bump since an index changes no row. A prune finds its
    end by bisecting the key rather than walking the rows, skips what it kept for hub-shares, and deletes
    50 rows at a time for at most a fifth of the time, on a 100 ms timer of its own.

29. **The BDK wallet** (Phase plan 1.7). `[wallet] descriptor_file`, as the schema has it, plus
    `state_file`, `birth_height`, `fallback_fee_sat_vb`, `max_fee_sat_vb`, `cold_sweep_min_sats` and
    `cold_keep_sats`. `cold_sweep_address` replaces the schema's `cold_sweep_script`, as everywhere else
    the config takes addresses. It reads blocks through the hub's own RPC client, not `bdk_bitcoind_rpc`,
    so tests can drive it with blocks they build. `bitcoin` 0.32 is now in `hb-hub`, through `bdk_wallet`.
    `Engine::distribute` is split into `plan_distribution` and `apply_distribution`, and a transaction
    is written to `wallet_txs` with its ledger entries before it is sent. Without `descriptor_file`
    the hub pays through `sendmany` as before. It selects coins oldest first, since BDK's default looks
    for an exact match, and does nothing but check for new blocks until there is one or a payment comes
    due. A sweep too heavy to relay takes half as much; a distribution that heavy raises an alert.

30. **A window payout's ledger entries.** One entry of each kind per account per block, with
    `snapshot_seq` set only if the block paid one snapshot, rather than one per snapshot. In the two-hub
    lab, five miners and about 180 snapshots a block came to 910 rows, and a hub of 500 miners and 12,000
    snapshots would have written 18 million for each block. Dues are unchanged, the same integer
    sums, and nothing read those rows by snapshot. `window_payouts` keeps its shares in the store only.
    The hub splits a block 32 snapshots at a time, letting go of the engine's lock in between. Older
    rows are left as they are. The rest of `ledger_entries` is still held in memory.

31. **What a list's rounding costs** (no change; the two-hub lab showed it). A share weighs
    `10 × integer difficulty`, each payee's part of that is floored (`payee_weight`), and the rest goes
    to the share's fallback script. A miner the coinbase pays is not credited again, so the hub keeps up
    to one unit per payee per share. A miner of hashrate `H` holds at least `100·H/2^32` units of a
    hub-share, so it loses at most `2.1e7/H` of what it earns: 0.004% at 500 GH/s, 0.2% at 10 GH/s. The
    project's part loses the same way. Below one unit a payee's part is nothing, and if it has no
    output at all the hub credits it in full, as it does a folded payee.
    The lab's CPU miners on signet have integer difficulties of 3 to 9, so 30 to 90 units a share. There
    the hubs' outputs came to 5.8% of what their shares earned rather than 0.99%, the project's 1% was
    under a unit, and the hubs paid it from their ledgers. Recomputing a coinbase from its window with
    these floors gives its outputs to within the window's edge. Changing it would change the consensus
    rule, for an amount that no real miner would see, so it stays.

32. **Following a distribution `bitcoind` sent** (no audit format change; the two-hub lab found it). Without
    `descriptor_file` the hub paid with `sendmany` and, once it had a txid, never looked again. Bitcoin
    Core resends its wallet's unconfirmed transactions only every 12 to 36 hours. In the lab a
    distribution sent two seconds before its node was killed never left the node, which came back on a
    chain rewound to genesis (it flushes its chain state hourly) with the transaction in its wallet and
    not its mempool. The ledger had paid five miners 0.95e9 to 1.01e9 sats each that no block had, and rule 5
    failed for three of them. Now, at each new block, the hub looks up each distribution no block is
    known to have (`gettransaction`): one in a block is marked `confirmed` with its height, columns the
    schema had and nothing set; one in none is sent again (`sendrawtransaction`); one a transaction
    spending its coins replaced is marked `replaced` and alerted, since the ledger counts it paid and its
    miners were not. One still in no block an hour after it was sent is alerted once. It reads 25 a block,
    oldest first, so a hub's first block on this build reads its earlier distributions a few at a time.
    The BDK wallet already resent from `wallet_txs`. A crash between `sendmany` returning and the
    ledger's write would have paid those balances again (reasoned from the code, not seen), so the hub
    no longer calls `sendmany`. The wallet funds and signs without sending (`walletcreatefundedpsbt`
    with `lockUnspents`, `walletprocesspsbt`, `finalizepsbt`); the hub writes the distribution as
    `built`, with its ledger entries and the transaction in a new column, `distributions.raw`, in one
    database transaction, and then sends it (`sendrawtransaction`) and marks it `broadcast` with its
    `broadcast_ms`, the schema's own states. Sent, it is in Core's wallet as `sendmany`'s were. One
    still `built` at a block, because the hub died or the send failed, is followed first and sent from
    `raw`, which `gettransaction` does not know. While one is `built` no other is signed: the locks are
    in Core's memory, and a restarted `bitcoind` would let a new distribution spend its coins. One the
    hub cannot write is not sent and its coins are unlocked, and a hub whose database has failed pays
    nothing. Database schema 9, so that an older build, which would never send a `built` one, refuses
    the file. The BDK wallet had two gaps of the same kind, also reasoned and not seen: its `wallet_txs`
    row was written in a statement of its own before the distribution's, so a crash between them left
    a transaction it would send again with the balances still owed, and a distribution whose write
    failed was sent all the same. The row is now written in the distribution's transaction, and what is
    not written is not sent.

33. **Fallbacks and rule 7** (the two-hub lab found it). A federated hub that loses its node or
    sidecar mines standalone, and credits that work on the federation path, since its standalone blocks
    pay by federation snapshots. No hub-share can show that work: there is no share chain to send one
    to. Rule 7 counted it all the same, and after 48 minutes standalone an honest hub failed with 202
    hub-shares for work worth 433; a harness test does the same in two minutes. The hub now records
    each fallback (`federation_fallbacks`) and the snapshots its standalone jobs paid
    (`fallback_snapshots`), one row each, and serves them signed at `GET /federation/fallbacks` as
    inclusive ranges. Only those snapshots: a root it sends a node that has not sent work yet is
    federation work once the node's work names it. A fallback opens at the first standalone job and
    closes at the first federation job, and a restart closes one left open. Rule 7 ends a span before
    work credited on a declared snapshot and starts the next after it, and fails a hub one of whose
    hub-shares on the share chain commits a declared snapshot: declaring federation work standalone
    to keep it from the rule costs the hub that work's share chain income, and is caught when it
    does not. The report lists the fallbacks and the CLI prints how long they lasted. A hub that serves
    no list declares none. Cheat flag `fake_fallback`, caught by rule 7 (`tests/node_link.rs`).
    Database schema 10. In the two-hub lab on 2026-11-06 hub B declared three fallbacks (its start
    before its node had work, a node kill, a silent link) and its miners passed rule 7.

34. **A paid block decided again** (the two-hub lab found it, amendment 27). The hub decides a
    federated block at maturity from the share chain as it is then. When the chain later changes under
    it (`ShareIndex` notes a confirmed share replaced or gone, with the earliest such share's time), the
    hub decides again every paid block it received since 660 s before that time, the most by which a
    block's tip can precede it, with the same `attribute` and `attribute_no_share` the auditor runs.
    One that pays other hub-shares now is split again in steps, as a payout is, and for each account the
    entries that take what the block credited before to what it credits now are written in the same
    kinds, with the block's `payout_shares` replaced, in one database transaction. Paid out stays paid: a
    balance taken below zero is made up from later credits, and the miner was paid more than due
    meanwhile, which rule 5 allows. One round of them raises one alert, with the blocks and the sats
    credited anew, and `hb_node_reattributed_blocks_total` counts them. A block whose new answer is
    gone, or nothing explains, keeps the one it had. A block keeps more than one set of entries, so
    amendment 30's one entry of each kind per account per block holds per decision. Nothing new is
    stored: the candidates are the window payouts the engine holds. In the two-hub lab on 2026-11-06
    hub B, on the losing side of a 5-minute partition, decided 129 paid blocks again when its node
    took the other branch, and every miner's received then equalled its due. A restarted hub builds a
    new index, which cannot see a change from before it, so on its first sync it decides again the
    blocks it paid in the last day, the newest 500; one that pays the same hub-shares costs a
    comparison. Re-decisions run 32 a pass, so new payouts do not wait behind them.

35. **An upstream snapshot pruned while an audit reads** (the S21's upstream audit found it). The
    upstream audit lists the hub's published upstream snapshots (`/snapshots?path=upstream`), then
    loads each one, which on the S21's history took 85 s. The hub's hourly retention deletes upstream
    snapshots that no pool share names, except the last of each UTC day, and one run listed at least
    20 that were deleted before it loaded them, and failed rule 3 ("not served") on an honest hub.
    The auditor now notes which listed snapshots that retention may delete (unreferenced, committed by
    no block, not the last of their day) and leaves out any of those the hub answers `gone` for,
    counting them (`snapshots_pruned_meanwhile`): deleted a minute sooner, they would not have been
    listed. Any other snapshot not served still fails rule 3.

36. **A pruned node, and what the Build Spec's 60 GB covers** (amending §4's and §8's sizing). The
    spec says a hub and its node fit in 60 GB with pruning. The node does: the full chain is over
    700 GB to download once, but pruned it keeps the UTXO set (about 12 GB) and its newest blocks.
    The hub's database does not, past a few hundred workers: receipts grow with the share rate, about
    1.3 TB for 25,000 workers at the default 15 s per share (`docs/operator.md`, Sizing). And no
    lab node was ever pruned, so a gap went unseen: after a restart the block watcher read every
    block from the hub's first hub-share with `getblock`, which on a pruned node fails for a pruned
    block, and failing there on every pass it paid no federated block again. Now:
    - `ChainBackend::prune_height` reads `getblockchaininfo`'s `pruneheight` (checked on Core 28.1:
      the lowest height still held; `getblockheader` still answers below it, `getblock` fails
      with "Block not available (pruned data)").
    - The watcher keeps its position (`hub_meta.fedwatch_scan_from`, the oldest block it still waits
      on) and resumes there; it starts no lower than the prune height, and alerts once for a stretch
      it could not read, whose unpaid blocks stay unpaid. The re-check of the last day's paid blocks
      after a restart (amendment 34) drops those the node has pruned.
    - The scan for the upstream pool's payments, when more than 288 blocks behind (what Core always
      keeps), skips to the prune height and alerts.
    - A standalone block's maturity check reads its header, not its block.
    - The BDK wallet cannot skip blocks: when the node has pruned ones it has not read it alerts once
      (`PrunedBehind`) and pays nothing until a node that holds them serves it.
    Harness `SimChain::prune_below` prunes the hub's node; tests restart the watcher on a pruned node
    (it failed to pay again before), and run the wallet behind one.

The amendments from 37 on come from a review of the whole MVP (2026-11-06), five reviewers each
reading one part of the code against the spec, with the hub, a peer hub, a miner, a relay and an
explorer as the adversaries; each finding was confirmed in the code and covered by a test.

37. **Payee addresses and lists as the node takes them** (amending ADR-004 step 3 and TDR 05 §1).
    The payout rule names each window script as rust-bitcoin's `Address::from_script(script,
    network)` prints it on the federation's chain: base58check for P2PKH and P2SH (versions
    0x00/0x05 on mainnet, 0x6f/0xc4 on testnet4, signet and regtest), lowercase bech32 or bech32m for
    a witness program (version 0 only with a 20- or 32-byte program). Any other script has no address
    form, and a window paying one is refused. Before, legacy scripts had none, so one peer's share
    to a P2PKH address made every window holding it unattributable, for every hub and auditor.
    - The node rebuilds every window address from its script on its own network, so a peer's share
      naming its miner on another network sorts the same. The hub reads the node's address strings
      on any network (`btc::any_address_to_script`); a share whose address or list it cannot read
      refuses only the windows holding it (`AttributionError::Unreadable`), where before it failed
      the whole sync, and with it every federated payout.
    - A payee list takes only P2PKH, P2SH, P2WPKH, P2WSH and P2TR scripts (`payee::check_list`,
      exactly the node's `check_payees`). The hub leaves any other leaf, and a project script of
      another kind, to its fallback output and its ledger; rule 6 expects a listing only for those
      scripts. Lists read from the node are checked by the same rule.
    - `from_compact` is 0 for a zero mantissa at every exponent, as Core's `SetCompact` and the
      Python already gave it; it saturated for exponents above 34.
    - `fixtures/v1` gains, appended with every existing vector unchanged: windows over every address
      kind (seed 0x48425033) and three refusals in `payout.json`; windows with legacy fallbacks and
      payees (seed 0x48425034) and 19 list checks (`checks`) in `payout-lists.json`; 63 compact
      targets (`compact`) in `scoring.json`. pyledger reproduces all of them. The node's own
      `vectors.json` should gain the new list windows and checks.
    - Release builds check integer overflow (`[profile.release] overflow-checks`).

38. **Payment paths** (no audit format change, no schema version).
    - The block watcher keeps the hashes of the last `maturity + 1` heights it read and reads again
      from the fork when the chain leaves them. It saves `hub_meta.fedwatch_scanned` (height and
      hash) beside `fedwatch_scan_from`; a restart that no longer finds that block rescans
      `maturity + 1` blocks further back. Before, a block that won a race at a height already read
      was never paid. It checks maturity by header, and skips blocks pruned while it runs, with an
      alert (amendment 36 covered only a start).
    - The upstream payment scan records each block's `getblockstats` subsidy and fees in
      `block_rewards` (height, hash, time; dropped once no unsettled day can count them), from the
      first terms day's blocks on, and settlement takes a block's recorded figures when its header
      hash matches, the node's otherwise. On a pruned node settlement had asked for blocks already
      gone, and stopped for good. The figures are those the auditor reads: rules 8 and 9 are
      unchanged.
    - Distributions and BDK sweeps are committed with `synchronous = FULL`, whatever `[storage]
      synchronous` says, before the transaction leaves.
    - With `bitcoind`'s wallet, every distribution not yet in a block is sent again before a new one
      is signed, since a restarted node forgets the locks on its coins. A signing failure waits for
      the next block and alerts once. A payout script with no address is left out of every
      distribution, its balance kept, and alerted once per script.
    - A hub-share's snapshot is marked referenced when the hub-share is sent, not when the node
      answers, so retention cannot take it in between.
    - The BDK cold sweep also holds back what the pool paid for days not yet settled.
    - `/miner` payouts give the txid as explorers show it and `confirmed_height`; with `bitcoind`,
      `vout` is the transaction's output index when the payout scripts are all different, the plan
      position otherwise.
    - `/upstream/statements` keeps per-day sums that can no longer change (pool-share counts once
      every verdict is final or the day is a week old, settled obligations). New indexes
      `entries_block`, `distribution_outputs_npub`, and `receipts_upstream_work` (covering;
      replacing `receipts_upstream_time`).
    - The HTTP agent gives up after 10 s connecting and 120 s per read or write.
    - Harness: `SimChain::reorg` returns what it removes and `reconnect` puts it back; `prune_keeping`
      prunes as the tip moves; `restart_node`; `reward_at` honours pruning.

39. **What the auditor holds a hub to, across runs and against its own word.** The auditor took
    several of the hub's own figures for what it checks, and a cheating hub could choose them.
    - Rule 5 waits `min(coinbase_maturity, 100)` blocks after a block. Its tolerance is the smallest of
      the distribution minimum first seen, the one served, and `[rules] max_unpaid_sats` (default
      10,000,000; a minimum above it is noted, and an underpaid failure names both). The fee and
      default donation rate are those first seen, kept in `[rules] state_file` (state format 2,
      `{version, scan, audit}`); a fee raised since fails rule 5, one lowered is noted and priced at
      the first. A leaf's committed rate must be the miner's own, or for a miner without one no more
      than the default first seen; upstream dues use the miner's rate, and a day whose closing snapshot
      holds no such leaf is priced at the terms' rate, no more than that default, and noted. A paying
      snapshot whose leaf names another miner is not priced and fails rule 5.
    - Rule 1: each header's `scale_gen` must equal the newest published rescale's `scale_gen_new`
      with `at_snapshot_seq <= seq` (0 with none), and a receipt that cannot be lifted to it fails;
      before, it was passed over, and the leaf could be anything.
    - Rule 2: the first receipt served is checked only for under-credit, since the hub's retention
      deletes receipts (an honest hub failed rule 2 after 30 days).
    - Rule 4: the leaf's `miner_npub` must be the miner's.
    - Rule 8: the terms chain must extend the last read the state file keeps, and a version absent
      from that read whose `created_at` is more than 600 s before the hub's signed time of it fails
      (backdating). Rotations and terms must name the miner's chain in their `chain` tag. A day on or
      before the first upstream receipt still served is not judged (retention again).
    - The upstream path: whether a hub has one is whether `/receipts?path=upstream` answers, not
      `/hub`'s `paths`. A block `/window` calls upstream is upstream only if the upstream header the
      hub signs for that seq hashes to the coinbase's root; otherwise rule 3 holds it to the
      federation snapshot. `hub_share_days` from 1 to 29 is read as 30.
    - Esplora: headers are rebuilt from `/blocks/:h` and hashed to their id, linked by `prev_hash`,
      within the chain's proof-of-work limit and met (`target::pow_target`); on mainnet and signet
      bits follow the retarget rules, and no block is more than 4x easier per period after an anchor
      (`[sources.esplora] anchor_height` and `anchor_hash`, or the last run's block, which a run must
      still find). Duplicate txids are refused (CVE-2012-2459). The coinbase is proven by
      `/tx/:txid/merkle-proof`, and the median time past computed from verified headers.
      `btc::parse_outputs` reads segwit transactions, which every real coinbase is.
    - The auditor exits 2, posting `{hub_npub, miner_npub, path, checked_ms, hub_fault}` to its
      webhook, when the hub stops the audit: an unsigned or missigned answer, a refusal, paging that
      does not advance, an answer over 64 MiB, or more than 600 s of rate limiting.
    - Receipts are checked against the key that signed their snapshot (`key_at`) wherever they are
      read, and rescales against the key of the snapshot before `at_snapshot_seq`; rule 7 judges in
      integers; `[rules] network_file` also pins the share chain's genesis.
    - A second review of these changes found that the hub could still choose some of what the auditor
      checks, and that some honest hubs now failed:
      - The upstream path cannot be answered away: a hub this auditor has seen serve one
        (`upstream_seen_ms` in the state file), that lists one in `/hub`'s `paths`, or that publishes
        upstream terms, and that answers 404 to `/receipts?path=upstream`, fails rules 5 and 10 on the
        federation path and rule 8 on the upstream path. A declared split above 0 on a hub with no
        upstream path fails rule 10, and a 404 to `/upstream/terms` after a read that held versions
        fails rule 8.
      - Rule 5's upstream dues: the distribution interval and a version's `settle_days` count for no
        more than `[rules] max_interval_days` and `max_settle_days` (7 and 7: the spec's "within 7
        days", and the most a hub takes). Each `(day, version)` is owed the most of the recomputed
        due, the one an earlier run kept from at least as many receipts (`upstream_dues` in the state
        file), and the hub's own figure, and counts only if its day settles at or after the first
        height whose payments the audit counts.
      - Every sum or product of a hub's numbers saturates or widens, and a report names a day past
        9999 by its number. A receipt dated more than a day past the earlier of the hub's answer and
        the auditor's clock (`AuditConfig.clock`), or with a `D` of 0, fails rule 2 and is left out;
        rule 8's terms chain ends before a version dated or taking effect past 9999. A panic in a run
        is reported as the hub stopping the audit (exit 2), and `watch` goes on with fresh sources.
      - Exit 2 is only for answers no hub meaning to be audited gives: a bad signature, paging that
        does not advance, a body over 64 MiB or not JSON, 600 s of rate limiting. A 401 or 403 is the
        auditor's settings (the message names `nsec_file`, the clock and `api_base`'s origin), and a
        5xx or no connection a hub not reached: exit 1. `upstream_root` gives every error but a 404
        back, for a later run to ask again.
      - A run holds a lock on the state file (`flock` on `{file}.lock`) from its read to its write,
        writes through a temporary file of its own, and stops on a file that does not read or is of a
        newer format. `auditor forget` clears the audit part, `--scan` the scan. Rule 8 findings fail
        on the federation path too. An explorer whose tip is below the state file's block is waited
        for.
      - Off mainnet an Esplora source is trusted, and the report says so: signet's BIP325 signatures
        are not checked, and its proof of work is far below difficulty 1. `hb-miner init` prints
        `p2pool_api` for a federated hub (the auditor refuses the placeholder), `grace_blocks` from the
        hub's interval, `from_height` from `/health`, and `publish = false`.

40. **Payout bindings, bounded** (Reference schemas, kind 38380). Anyone may send one, so the hub
    refuses a binding over 4,096 bytes as JSON, with more than 16 tags, with a non-empty `content`,
    dated more than 600 s past the hub's clock, or whose `script` is not P2PKH, P2SH, P2WPKH, P2WSH or
    P2TR (`btc::is_standard_payout_script`: what the node takes in a payee list; `script` and `addr`
    must still agree). One key has at most six bindings applied an hour. A key with no credited work
    (no score on either path, no ledger account, no committed payout script) is one of at most 5,000
    holding a binding, kept 30 days from its last binding and then dropped with its aliases and miner
    row; while there are 5,000, a new one takes the place of the one the hub bound longest ago by its
    own clock (a binding's `created_at` is the sender's), which is dropped the same way and may bind
    again. A change of payout script is refused while the hub has read no tip: counted from block 0, it
    would take effect at once.
    - The store keeps only the bindings `binding_state` names: a replaced one is deleted, and rows an
      older build kept are deleted at load. Nothing read them: a paid snapshot commits the script it
      paid, and the events stay on the relays. No schema change.
    - An alias a miner moves off stays theirs for 30 days, and a binding with no `alias` tag keeps the
      miner's alias.
    - Bindings from relays have a cursor per relay (`hub_meta` `relay_bindings_since:<url>`), never
      later than the hub's clock; the hub asks from a day before it. One binding dated years ahead
      moved the old single cursor past every honest binding.

41. **The API's public edges** (Reference schemas "API schemas" and "Config schema").
    - `[api] trusted_proxies` (addresses, CIDR blocks, or host names looked up every 30 s): for a
      request from one, the rate limit counts the rightmost `X-Forwarded-For` address that is not
      one. An IPv6 client counts by its /64. A 429 carries `Retry-After: 1`.
    - `public_base_url` must be an http(s) URL, and `/hub` announces it. A NIP-98 token for a private
      page must say which hub it is for: if its query names one of the hub's keys (`hub=<hex or
      npub>`, current or rotated), any origin in `u` is taken; if it names another key, it is refused;
      without `hub=`, `u` must name `public_base_url`'s origin or a loopback one. The auditor (rule 9's
      read) and the web UI send `hub=`. A hub's announced origin proves nothing about whose it is,
      since a hub could announce another's and collect tokens valid there; its key does. A refusal
      names the origin the hub expects, and the hub warns at start when `public_base_url` is loopback
      and the API listens beyond it.
    - Window queries (`from`, `to`) are held to a day past the hub's clock, and day arithmetic
      saturates. A panic with the engine's lock held ends `hb-hub` (exit 70, `hub_api::poisoned`) for
      compose's `restart: unless-stopped`; before, a poisoned lock left a process with open ports that
      refused everything.
    - `/upstream/days/:miner` takes the same NIP-98 token as `/miner/:miner`; the auditor signs its
      rule 9 read with the miner's key.
    - `/hubshares` returns `next` (the last hub-share's hash when `truncated`) and takes
      `after=<hash>`; an `after` the hub no longer has is 410, and `offset` still works.
    - `/snapshots`, `/hubshares`, `/hubshare/:share` and `/hubshares/proofs` read on a second,
      query-only SQLite connection and sign outside the engine's lock. `/health`'s `bitcoind` is the
      tip `tick` last read (`read_ms_ago`), and bindings use it too: no public request waits on
      bitcoind under the lock.
    - Request bodies are 64 KB at most, `/binding`'s 16 KB (413). `/ui/` is served with a content
      security policy (`default-src 'self'`, `frame-ancestors 'none'`), `X-Frame-Options: DENY`,
      `nosniff` and `no-referrer`.

42. **The Stratum share path** (amending 12 and 14 and the Reference schemas' `[[stratum]]` keys).
    - **One difficulty per header space.** A session credited a share at the first of its current and
      previous difficulties the share met, so after a vardiff rise a share mined at the old difficulty
      could be credited at the new one: about 1.75 times its work at the fourfold step, and a miner
      juggling sessions could keep it up. A session now credits every share in one header space
      (`engine::header_space`: prevhash, the coinbase halves around the extranonces, merkle branch,
      bits, version outside the rolling mask) at one difficulty, whichever of the space's job ids it
      names, and the share must meet it (still no more than the job's ceiling, amendment 14). A space
      goes out at the session's difficulty the first time, and its difficulty never rises after: a
      vardiff rise waits for the next job of another space, announced with it as Stratum V1 has it. A
      fall goes out at once: `mining.set_difficulty`, then the current job again under a new id (the
      engine's id with four hex digits appended, unique within the session), and every id of the space
      credits the lower difficulty. Vardiff measures work credited, not shares. Two engine jobs with
      one space (upstream custom jobs with `commit_root = false` on an unchanged template) are one.
      Two thresholds on one space let a miner credit each share at the higher it meets (1 + 0.75k for
      k fourfold steps), and a threshold raised in place credits shares held back while it was lower.
      An honest miner, after a fall, has its in-flight shares that met the higher difficulty credited
      at the lower; after a rise, it sends shares at the old difficulty until the next job. A share
      must name one of the last 64 job ids its own session was sent, so a single-path port no longer
      takes the other path's jobs. Receipts and audits are unchanged: `local_target` is what was
      credited.
    - **No job twice.** A miner sent a job again starts it over, and sends again every share it found
      on it. On a split port the router sent a session back to a path's newest job when balancing
      moved it there, also when that was the job it had mined before (lab, 2026-11-06: the S21 had 5
      to 7% of its shares refused as duplicates, all repeats of a submission about one switch's time
      old, the job sent twice under its id). The router keeps the job it last sent on each path and
      never sends it again: a move back to a path whose newest job the session mined waits for that
      path's next job, a job published again is not sent, and an outage's move to such a job waits
      too. A newer job with the same header space still goes out: the engine keeps only its newest
      jobs, and a session left on an older one mines past the snapshots its hub-shares commit (rule 7
      failed in the two-hub test when the router held those back too). A fall in difficulty still sends the job again under a new id. A duplicate is logged
      with the check that knew it (`DuplicateOf`: the same submission on its job, the same header on
      another live job, or the store), the original's job and age, and every id its session sent the
      job under, how often and when; a share on a job not found with what its session knows of the
      id; twenty a minute, the rest counted. After the change the S21 sent 41,719 shares with no
      duplicate, and its audits passed with rule 10.
    - **An address is bound by its first share** (amending 12). A session resolves `<address>[.worker]`
      at `mining.authorize` and binds the address with its first accepted share, so a name that never
      mines writes no binding or miner row; the binding's `effective_block` is the tip the driver last
      read. A rejected share counts against a worker only once it has a row, and new worker rows are
      written in the share's or the flush's transaction.
    - **ntime follows the acceptor.** A share's ntime is at least its job's `mintime` and at most now +
      7200. On the hub's own template `mintime` is Bitcoin's (median time past + 1); on node work it is
      the work's own ntime, where it was 3,600 s before it (the share chain checks the time the node
      commits when it builds the work, not the share's ntime, so it bounds nothing tighter). On an
      upstream custom job the floor is the job set's `min_ntime` and the cap `min_ntime + 7200`, as
      SRI's pool checks; a custom job is stale once a later job set from the same session on the same
      tip has moved `min_ntime`. The hub had owed FPPS on shares the pool refused.
    - **Duplicates.** A share whose hash the store already holds, in `shares` or `receipts`, is a
      duplicate, found before any state changes; before, a replay onto an identical later job reached
      the unique index and stopped the hub.
    - **Limits.** New `[[stratum]]` keys: `max_sessions` (50,000, held under the open-file limit, which
      the hub raises to its hard limit at start, keeping 256 back), `max_sessions_per_ip` (0, off; when
      set, more are refused; an IPv6 /64 is one address), `max_workers_per_session` (4,096; past each
      connection's first, from a listener pool of four per `max_sessions`, about 0.3 KB each),
      `authorize_timeout_secs` (60) and `idle_timeout_secs` (600, from the last accepted share, never
      under 5 × `vardiff_target_secs`, restarted when vardiff lowers a quiet session's difficulty). A
      full port takes a new connection in place of the one that has gone longest without an accepted
      share (one with none first, oldest first), which it closes. A line is at most 16 KiB and a write
      the client does not take in 30 s closes the connection; a failed accept is logged and the port
      keeps listening, where it closed for good. Jobs are shared (`Arc<Job>`), not copied with their templates at every share.
43. **Backup upstream pools, the vetted list, and every port to the federation** (TDR 06b; amending
    TDR 06 §5.2, §5.6 and §5.10, the Reference schemas' `[upstream]` keys and audit rule 10).
    - **Pools.** `[upstream]` is the primary; `[[upstream.backup]]` tables (at most 8: `name`, `pool`,
      `jds`, `authority_pubkey`, `user_identity`, `scheme`, `pool_fee_bps`) are tried in order. New
      `[upstream]` keys: `name` (default the host of `pool`, what the terms carried before),
      `failover_secs` (60) and `failback_secs` (300; 0 never goes back). Names and endpoints are unique;
      only FPPS is built. The terms list every pool, primary first; any change to the list is a terms
      version, in force 24 h later; moving between listed pools publishes nothing; what miners are
      owed reads the primary's fee whatever pool the hub is on. The hub mines with a pool it has just
      listed at once.
    - **Failover.** When the active pool has had no custom job `failover_secs` after its trouble began
      (a lost link, or a job set refused or timed out), the hub moves to the next pool, wrapping to the
      primary after the last backup. One outage runs from the first trouble until any pool takes a job;
      `outage_solo_secs` counts from its start.
    - **Failback.** On a backup the hub probes the primary every 60 s with a whole connection (both
      handshakes, the channel and a first token), closed at once. After `failback_secs` of passing
      probes it goes back at the next tip, break before make, the gap an outage row `failing back to
      <name>`. Each failback ending in a failover within an hour doubles the next wait, up to 6 h; a day
      of jobs on the primary resets it.
    - **Every port to the federation.** Past `outage_solo_secs`, upstream-only ports route all work to
      the federation too, as split ports did; their passwords are unchanged.
    - **Records.** Schema 11: `pool_shares.pool`, and `upstream_pool_periods` (`pool`, `start_ms`,
      `end_ms`, `end_reason`), closed at start like outages. `GET /upstream/pools` (signed): the pools,
      each labelled, the active one, the periods. `/upstream/statements` counts pool shares per pool and
      lists the periods per day; `/hub`'s `upstream` gains `active_pool` and `pools`. Metrics
      `hb_upstream_active_pool{pool,index}`, `hb_upstream_failovers_total`,
      `hb_upstream_failbacks_total`; alert `UpstreamOnBackup`.
    - **The vetted list.** `pools/<chain>.toml`, compiled into `hb-hub` and the auditor
      (`hub_api::pools`); all ship empty. A pool is vetted when its two endpoints and key equal an
      entry's, else custom; the label informs (logs, `config-check`, `/upstream/pools`, the dashboard,
      the auditor's report) and never gates. `pools/README.md` says what vetting means.
    - **Rule 10's cap.** Rule 10 leaves out at most `[rules] max_outage_secs_per_day` (21,600 s) of each
      UTC day's listed outage time, the earliest, solo and routed alike (`hubledger::outage`): only the
      hub says when an outage happened, and once upstream-only ports move during one, an invented
      outage would stop what the hub owes them. Receipts in outage time past the cap count. The hub's
      routing balance leaves outage work out to the same 6 h. A failure names the outage time listed.
      The cheat `fake_outage` is caught by it (`tests/sv2.rs`).
    - **The installer.** `scripts/hub-up.sh` offers the chain's vetted pools, custom ones, and backups
      (`--pool NAME=ACCOUNT`, `--split-default`); with a pool, port 3333 becomes a split port, `[split]
      default` auto on a federated hub and 100 on a standalone one. `scripts/test-hub-up.sh` checks it.

44. **Rule 10 judges a day once it is over** (amending TDR 06 §5.8 and amendment 20). A UTC day is
    judged once the auditor's clock has passed its end. The clock alone decides, not a receipt's
    date, which rule 2 lets run a day past it. The day in progress is reported with its receipts and
    target, with no verdict and the note "not over yet, not judged", and it stays out of the 30-day
    check. Before, the current day was judged up to the receipt reads, and an honest hub could fail
    it for a while after an outage, until its routing made the day up. The miner lab saw this on
    2026-11-07: the day read 86.55% upstream at 05:11 UTC against a 90% split, after the morning's
    outages, and 89.19% when read again later. Tested by `auditor::mock`'s
    `rule_10_judges_a_day_once_it_is_over`. `tests/sv2.rs` (`fake_outage`) and
    `tests/split_auto.rs` (`skew_split`) now audit with a clock a day on.

45. **A distribution its wallet's coins cannot pay in one transaction** (no audit format change, no
    schema version; the miner lab found it). On 2026-11-07 the lab hub's Core wallet held 199,451 BTC
    in 16,369 coins, mostly its own fee coinbases, and owed 62,051 BTC in one FPPS distribution: about
    2,000 coins, where one standard transaction (400,000 weight units) spends about 1,465 P2WPKH coins.
    Core refused it (-4, "The inputs size exceeds the maximum weight"), the hub asked again at every
    block, and the miner went unpaid; rule 5 failed.
    - **Merging.** Through `bitcoind`'s wallet that refusal is told apart (`TooManyInputs`; Core before
      26 says "Transaction too large"), and the hub merges coins (`ChainBackend::sign_consolidation`):
      of `listunspent`'s confirmed, unlocked, mature coins, the largest until they cover the
      distribution, at most 500 to a transaction (well under the weight for any single-key input),
      each spent whole by `fundrawtransaction` (`add_inputs` false, the fee from its one output) to a
      new `getrawchangeaddress`. Never to the payout address, where the hub reads any payment that is
      not a coinbase as one from the upstream pool (`engine/fpps.rs`): a change address equal to it is
      refused. When one coin already covers it, the weight is the outputs', merging would not help,
      and the hub says so.
    - **Recorded, sent, followed.** The merges are written to `wallet_txs` (kind `consolidation`) in one
      database transaction before any is sent; if the write fails their coins are unlocked. The
      distribution waits until a block has them all, rather than spend them unconfirmed and chain past
      what a node's mempool takes. At each block the hub follows them as it does distributions
      (amendment 32): sent again until a block has them; one in no block an hour on is alerted once; one
      that cannot be sent for an hour, its coins most likely spent elsewhere, is alerted and waited for
      no longer. Then the distribution is signed as before, one transaction and one record, so rule 5
      and amendment 32 are unchanged. The merges' fees come from the hub's wallet, as a distribution's
      do, and cost about what one transaction spending the same coins would: each coin is spent once
      either way, plus an input and an output for each merge.
    - **Raw transactions, not PSBTs** (amending 32). `bitcoind`'s wallet now funds and signs with
      `createrawtransaction`, `fundrawtransaction` (with `lockUnspents`) and
      `signrawtransactionwithwallet`, where it used `walletcreatefundedpsbt`, `walletprocesspsbt` and
      `finalizepsbt`. A PSBT carries each input's whole previous transaction. In the regtest below,
      each merge of 500 coins paid by one 2,000-output transaction made a 41 MB PSBT, past the 32 MiB
      a node takes in a request, and the hub's `walletprocesspsbt` call failed. A distribution of many
      coins paid by a pool's batched payouts would too. The raw calls carry only the transaction.
      What is signed, locked, recorded and sent is unchanged.
    - **The BDK wallet** failed the same way: it spends its oldest coins first and refused the result as
      too heavy. It now tries its largest coins next and, if those are too many as well, merges them as
      above (`HubWallet::build_consolidations`, to its change keychain), written to `wallet_txs` before
      they are sent, which its cycle already follows, and waits for a block to have them.
    - **Seen.** A distribution due and not signed, for whatever reason, is `/health`'s `distribution`
      (`failing_since_ms`, `reason`) and the metric `hb_distribution_failing`; merges sent count in
      `hb_consolidations_total`. The hub alerts when the reason changes, not at each try (interleaved
      with other alerts, the old message repeated at every block). Index `wallet_txs_unconfirmed`,
      without a schema bump.
    - **Tests.** `SimChain::limit_inputs` holds a wallet's coins one by one, a few to a transaction:
      `tests/wallet.rs` pays a distribution needing five coins at three to a transaction, across a
      restart, and the BDK wallet's two cases on 2,000 coins of 2,000 sats. `FRAGMENTED=1
      scripts/regtest-smoke.sh` runs it on Bitcoin Core 28.1: the hub's coinbases pay a wallet of their
      own, its Core wallet holds 2,000 small coins of which the distribution needs about 1,990, and the
      run passes once the hub has merged them, paid, and passed the audit.

46. **SQLite `synchronous = full` group-commit batching, schema 12 balances, and ancient retention pruning** (no audit format change; schema version 12).
    - **Group-commit batching.** `[storage] synchronous` now defaults to `"full"` (durability on power loss so issued receipts cannot disappear and trip rule 2) and gains `[storage] group_commit_ms` (default `2`, range `0..=50`; `0` disables coalescing). Stratum `mining.submit` requests queue through a bounded channel (`ShareBatcher`) and commit together in one `BEGIN IMMEDIATE ... COMMIT` SQLite transaction (`Store::record_shares_batch`, `Engine::submit_batch`, up to 256 shares per batch) on a `spawn_blocking` thread, off Tokio workers. Per-share ordering invariants (`bitcoind` submit, `HubShareFound`, SV2 pool queue before accounting), intra-batch duplicate detection, first-share address bindings, and fail-stop durability (no Stratum ack until `COMMIT` succeeds) are preserved. Shares whose header PoW meets the job's Bitcoin block target (`nbits`) or sharechain/SV2 ceiling (`max_difficulty`) are flagged urgent off the engine lock and flush immediately with 0 ms coalescing sleep. Metric: `hb_share_commit_batches_total`.
    - **Schema 12 & bounded RAM.** Schema version 12 adds `account_balances (npub, path, balance_sats)` (populated in place on upgrade from v1..v11 via `SUM(sats)` over `ledger_entries`, preserving zero-balance keys, and updated inside `Store::write_entries`) and `pool_share_day_counts (day, verdict, code, target, pool, count)`. On startup `Store::load` reads `O(miners)` rows from `account_balances` and loads only the newest `MAX_IN_MEMORY_LEDGER_ENTRIES` (`4,096`) entries into `HubState.ledger_entries` (`VecDeque`), bounding RAM without pruning SQLite `ledger_entries` (which stays permanent on disk for block reattribution, rule 9, and `/miner/:npub` `by_block`).
    - **Ancient retention pruning.** Once past `max(hub_share_days, receipts_days_after_maturity + 35)` days (and past any unsettled FPPS days), daily retention prunes in bounded batches of 50 rows (5 snapshots): finalized `pool_shares` (atomically rolled into `pool_share_day_counts` in the same transaction; `Store::pool_share_counts` includes a whole-day rollup only when `[day*DAY, (day+1)*DAY)` lies wholly within `[from_ms, to_ms)`), closed `upstream_outages` and `upstream_pool_periods`, and expired non-block referenced / upstream day-closing `snapshots` (using index `snapshots_path_seq` and a per-path persistent cursor `snapshots_ancient_cursor:<path>` in `hub_meta` so permanently kept block/fallback snapshots are never rescanned, while keeping block `hub_shares`, `fallback_snapshots`, and upstream block snapshots permanently). `ledger_entries`, `account_balances`, `pool_share_day_counts`, `distributions`, `window_payouts`, `rescales`, and block snapshots are never deleted.
    - **Tests.** `store::tests::{version_11_migrates_to_12_and_preserves_balances, ancient_upstream_and_referenced_snapshot_pruning}`, `stratum::tests::urgent_shares_bypass_group_commit_coalescing`, `tests/stratum.rs` (`group_commit_coalesces_detects_intra_batch_dupes_and_fail_stops_on_commit_error`), and `tests/storage.rs` (`pruning_ancient_history_preserves_balances_and_passes_auditor`).

47. **Fee bumps, several transactions, an encrypted descriptor file and an external signer** (no audit
    format change; database schema 13). Before mainnet the hub's money path had three gaps: a payment
    signed once at a fixed fee rate stalled under a fee spike past `grace_blocks` and failed an honest
    hub on rule 5 (and a fee bump from outside read as amendment 32's `replaced`); a distribution of
    more than about 3,200 outputs exceeds one standard transaction's 400,000 weight units, whatever
    its coins; and `wallet.desc` held the hot `xprv` in plain text, with no way to sign elsewhere.
    - **BIP-125 fee bumps.** Every distribution, coin merge and sweep signals replaceability
      (`nSequence = 0xfffffffd`: `replaceable` in `createrawtransaction`/`fundrawtransaction`, and
      the BDK builder's `ENABLE_RBF_NO_LOCKTIME`). Each transaction signed for a payment is a row of
      `tx_candidates` (`origin`, the first one's txid; `seq`; `raw`; `feerate_sat_vb`; `fee_sats`;
      `created_height`), written with `synchronous = FULL` before it is sent. At each block, one whose
      newest transaction no block has `[wallet] rbf_after_blocks` (6) after it was signed is
      replaced at `rbf_step_bps` (2,500) more, at least 1 sat/vB over the old rate rounded up, at most
      `max_feerate_sat_vb` (500), in milli-sat/vB integers (`chain::rbf_next_feerate`). The replacement
      spends the same inputs and pays every payout again to the satoshi, the higher fee from the
      hub's change or more of its confirmed coins, never from what miners are owed, and its change
      never to the payout address: `bitcoind` funds it with `fundrawtransaction` (`fee_rate`,
      `add_inputs`, the original's inputs preset) and the hub checks what it signed by address; BDK
      with `build_fee_bump` (a merge drains to its own output), checked against the distribution's
      outputs. It is recorded (`Store::put_bump`, which also makes it what the payment is sent again
      from) before it is sent. A transaction whose change a later recorded payment spends is not
      replaced, which would evict that payment (`getmempoolentry`'s `descendantcount` for Core): the
      later one is bumped, which pulls both in. `hb_rbf_bumps_total` counts bumps.
    - **Whichever confirms is the payment.** Following a payment, the hub asks for each of its
      transactions (`ChainBackend::payment_status`, which sends nothing; the BDK wallet's own view)
      before sending the newest again, so that the first transaction confirming after a bump was sent
      (a miner that had not seen it) is the payment, and the hub's own bump is never read as a
      replacement from outside: `replaced` and its alert are left for a spend the hub did not sign.
      The payment is confirmed as the transaction the block has (`Store::confirm_payment`): its
      `distributions` row, `distribution_outputs` (re-indexed in that transaction), payout
      `ledger_entries` and `wallet_txs` row take that txid, so `/miner` shows what explorers show.
      Rule 5 reads payments to the miner's script from the chain, whatever their txid: unchanged.
    - **Several transactions.** `[wallet] max_outputs_per_tx` (2,000; 1 to 2,500): a plan with more
      payouts is split in its order (`DistributionPlan::chunks`), each part a distribution of its own,
      signed, recorded and sent before the next is signed, so that `bitcoind`'s coin locks or the BDK
      wallet's view keep them from spending each other's coins. One that cannot be signed stops the
      round: those before it are paid, its miners and those after them stay owed, `/health` names it
      (`transaction 2 of 3`), and one whose coins are too many is merged first (amendment 45) and paid
      at a later block. A distribution `bitcoind` signed and could not send stays `built` and holds up
      the rest, as before.
    - **`HBENC1`.** `descriptor_file` may be sealed (`hub_api::walletcrypt`): `"HBENC1\n"`, a key
      derivation byte, PBKDF2 rounds, a 16-byte salt and a 12-byte nonce, all associated data of a
      ChaCha20-Poly1305 seal (`chacha20poly1305` 0.10.1, already in the tree through `noise_sv2`; PBKDF2-
      HMAC-SHA256 on `bitcoin_hashes`). Its key is a key file (`descriptor_key_file`: 32 bytes raw or
      64 hex digits, refused if others can read it; one round) or a passphrase from the environment
      (`descriptor_passphrase_env`; 600,000 rounds written, fewer than 200,000 refused). `hb-hub
      encrypt-wallet --in --out --key-file|--passphrase-env` seals a file, checking it opens first, and
      `hb-hub new-wallet --key-file` writes one sealed. A file without the magic loads as before. The
      decrypted text is held in `Zeroizing` buffers and dropped once the wallet is open.
    - **An external signer.** With `[wallet] psbt_dir` the BDK wallet is watch-only: `descriptor_file`
      may hold public descriptors (`hb-hub new-wallet --watch-only-out`, which keeps each key's origin
      so a signer finds it); without `psbt_dir` public descriptors are refused. A distribution, merge,
      sweep or fee bump is built unsigned, recorded first (a distribution with its ledger entries, as
      `distributions.status = 'psbt'`, and each in `wallet_psbts`), its inputs held in the wallet's
      view, and only then written atomically as `<psbt_dir>/<kind>-<txid>.psbt`. Nothing else is
      built while one waits. The signer answers with `<kind>-<txid>.signed.psbt` (`hb-hub sign-psbt
      --wallet --in --out` signs with the private descriptors and does not finalize) or the finished
      transaction as `<kind>-<txid>.raw`. The hub takes only signatures from an answered PSBT, whose
      unsigned transaction must equal the recorded one byte for byte, finalizes with its own, and
      checks the result's txid, inputs and outputs against the record; an answer that differs is
      refused, alerted and renamed `.rejected`, and the PSBT still waits. Accepted, it is recorded as
      signed (`Store::finish_psbt`: `wallet_txs`, its first `tx_candidates` row, the distribution
      `broadcast`) with `synchronous = FULL`, then sent.
    - **Schema 13.** `tx_candidates` and `wallet_psbts`, and `distributions.status` gains `psbt`:
      SQLite cannot alter a CHECK, so a version 1 to 12 database has the table rebuilt in place, its
      rows in their order, in the upgrade's one transaction. The version is raised so that an older
      build, which would never send a `psbt` distribution nor follow a bump, refuses the file. A
      payment recorded before schema 13 has no candidates and is followed as before, and not bumped.
    - **Tests.** `chain::tests::fee_bumps_step_up_and_stop_at_the_cap`, `walletcrypt::tests` (RFC 7914's
      PBKDF2 vectors, a tampered header or tag, a weak passphrase), and
      `store::tests::version_12_migrates_to_13_and_a_bump_confirms_as_itself`. `SimChain::set_fee_rates`
      holds payments signed under what blocks take in a mempool of its own until a bump pays enough,
      or `SimChain::mine_stalled` lets a miner take one anyway. `tests/wallet.rs`: through `bitcoind`,
      a stuck distribution bumped and confirmed as the bump, the race where the first confirms after
      its bump was sent, bumps stopping at the cap, 25 miners paid in three transactions at 10 each,
      a second transaction short of coins or of inputs (merged, then paid); through BDK, a bump
      confirmed as either transaction, 25 miners in three transactions from distinct coins, an
      encrypted file loaded and refused with the wrong key or none, and a watch-only hub paying
      through `sign-psbt` after refusing an answer that pays a miner's output elsewhere, each with
      the miner's chain receipts checked as rule 5 reads them; and `bumped_and_batched_distributions_pass_rule_5`,
      a devnet whose chain takes nothing under 1.5 sat/vB while its hubs sign at 1, paying one miner
      to a transaction, whose every miner passes the auditor. Not run on Bitcoin Core: the
      `fundrawtransaction` fee bump (preset inputs already spent in the mempool, `fee_rate`) is
      written to Core's documented behaviour, and `scripts/regtest-smoke.sh` does not yet stall a
      payment to exercise it (see the review fixes below: `scripts/core-rbf-check.sh` now runs it on
      Core 28.1).
    - **Review fixes** (second-model review of `b7625eb`). (B1) A payment confirmed drops what of it
      waits for the external signer (`wallet_psbts` rows of its first txid or the one confirmed, and
      their files), and a replaced one too; a signed bump whose payment no longer waits is dropped,
      not recorded (`Store::finish_psbt` returns whether it recorded), so a bump PSBT outrun by its
      first transaction cannot hold up every later payment. (B2) A recorded PSBT whose file, and
      any answer, is missing from `psbt_dir` is written out again each cycle (written aside, synced,
      renamed). (B3) Confirmed as another of its transactions, each `distribution_outputs` row is
      matched on its own to the output paying its script and amount in that transaction
      (`chain::match_vouts`), in the database and in memory: `bitcoind`'s wallet orders a fee bump's
      outputs its own way, and the rows had been zipped by position. (B4) The BDK wallet gives each
      transaction it applies a "seen" time later than the last, so that a fee bump applied in the
      same second as what it replaces always wins its conflict in the wallet's view. (B5) A bump is
      not made without the fee of what it replaces (a merge's fee had been taken as 0, which would
      pay the new fee twice); it must pay that fee plus 1 sat/vB of its own size (BIP-125 rule 4,
      `chain::pays_for_replacement`), its rate raised to that when a smaller transaction would not
      (in `BitcoindRpc::bump_payment`, the engine and the BDK wallet alike); and one not sent gives
      back only the coins it added (`ChainBackend::release_bump`), never those the transaction it
      was to replace still spends, as `fundrawtransaction`'s own failure path does too. The review
      asked whether Core refuses `fundrawtransaction` with preset inputs already spent in the
      mempool: it does not. `scripts/core-rbf-check.sh` runs the hub's exact RPC sequence (a
      distribution and a coin merge, each bumped from 1 to 3 sat/vB) on Bitcoin Core 28.1 regtest:
      both replacements are accepted, and once mined Core reports the originals at -1
      confirmations, which the hub reads as conflicted. (B6) A newest transaction the node calls
      conflicted marks the payment replaced only if every transaction signed for it is: each is
      asked again, one confirmed is the payment, one still live is sent. Confirmed as its first
      transaction after a bump was recorded, the payment takes back the first's `raw` and fee.
      (B7) A payment confirmed is watched (`payment_watch`, schema 13) until it is
      `PAYMENT_FINALITY` (6) blocks deep. A reorganisation that confirms another of its
      transactions re-keys it to that one; one that confirms none puts it back under its first
      txid, unconfirmed, sent again and bumped, and alerts. The engine follows at each new tip, not
      each new height, so a reorganisation to a block at the same height is seen. (M2) A signer's
      answer larger than 32 MiB is refused unread; each input's signature is verified against the
      coin it spends (P2WPKH, SIGHASH_ALL) before anything is recorded; `hb-hub sign-psbt` and every
      private file the hub writes (`walletcrypt::write_private`) go to `<path>.tmp`, synced, then
      renamed. (M3) `rbf_next_feerate` saturates every step; `fallback_fee_sat_vb` and
      `max_fee_sat_vb` must be finite. (M4) At most `MAX_TXS_PER_ROUND` (24) distribution
      transactions are signed a round, under Core's 25-transaction unconfirmed chain; the rest wait
      until a block has the round. A transaction a later recorded payment spends the change of is still
      not replaced (that would evict the later one); the later one, a leaf, is bumped, which raises
      the package's fee rate that miners select by; once that leaf reaches `max_feerate_sat_vb` the
      pair waits. (Live soak, 3-hub signet, Core wallet with `max_outputs_per_tx = 2` and
      `rbf_after_blocks = 1`: rule 5 failed on 4 of 5 miners.) One round is in flight at a time:
      no distribution (`Engine::distribute`) or BDK payment round (`wallet::pay`) is signed while
      one signed before it is in no block. Signed then, it could be funded from a bump's unconfirmed
      change, which a block taking the bumped payment's first transaction conflicts, and the ledger
      counted it paid. A fee bump through `bitcoind` adds only confirmed coins
      (`fundrawtransaction` `"minconf": 1`; its own inputs, preset, are kept whatever their
      depth), as BDK's fee-bump coin selection already does, and the BDK wallet sweeps nothing while
      a bumped transaction waits. A distribution held so is asked again at the next block, not at
      every tick. Once a payment whose fee bump lost is `PAYMENT_FINALITY` deep, the coins that bump
      added are unlocked in `bitcoind`'s wallet (`Engine::release_losing_bump`), never sooner, as a
      reorganisation could still confirm the bump. Tests: `tests/wallet.rs`
      `with_bitcoind_no_round_is_signed_while_a_bumped_round_is_in_flight`,
      `a_bumped_round_whose_first_transactions_confirm_holds_the_next_and_passes_rule_5`,
      `with_a_bdk_wallet_no_round_is_built_while_a_bumped_one_is_in_flight`,
      `with_a_bdk_wallet_nothing_is_swept_while_a_bumped_transaction_waits`;
      `scripts/core-rbf-check.sh` on Core 28.1. (M5) The key file's hex, the PBKDF2 rounds' intermediate values and a new wallet's
      seed and descriptors are held in `Zeroizing` buffers. Tests: `tests/wallet.rs`
      `a_bump_waiting_for_its_signer_when_the_first_confirms_holds_nothing_up`,
      `a_psbt_whose_file_is_lost_is_written_again_and_a_bad_signature_is_refused`,
      `with_bitcoind_a_bump_ordering_its_outputs_differently_keeps_each_miners_vout` (five miners,
      `SimChain::shuffle_outputs`, across a restart), `with_bitcoind_a_reorganisation_after_one_confirmation_is_followed`
      (the first confirmed instead, or neither), `with_a_bdk_wallet_a_reorganisation_confirming_the_first_is_followed`,
      `with_bitcoind_at_most_twenty_four_distribution_transactions_a_block`, the race test checking
      the first's `raw` and fee, and `store`'s migration test re-keying, watching and reverting a
      payment. `SimChain` now signs transactions in Bitcoin's serialization (its txid their hash),
      so the hub reads their outputs as it reads Core's, and `SimChain::reorg_payments` returns a
      reorganised block's payments, with the rest of their group, to its mempool.

48. **Make-before-break primary failback, job-declaring primary probe, and `split=auto` midnight
    carry** (amending amendments 20 and 43; no audit format change, no schema version).
    - **Full job-declaring primary probe (`sv2_upstream`).** While mining on a backup, `probe_loop`
      no longer stops at `sv2_link::connect`: after both Noise handshakes, channel open, and the
      first token succeed, it reads a fresh `Template` off the engine lock (`Engine::chain_backend`),
      builds a non-committing `JobSet` (`root = None`), sends `DeclareMiningJob`, and waits (bounded
      by `declare_timeout + custom_job_timeout`) for `Event::JobActive` (redeclaring once on a
      channel change, and failing on `JobFailed`, `Disconnected`, or timeout) before closing the
      probe session. A primary whose JDS or `bitcoind` is wedged (`stale-chain-tip`,
      `invalid-mining-job-token`) is rejected before any failback starts.
    - **Make-before-break primary failback (`sv2_upstream`, `engine`).** Once primary probes pass
      for `failback_secs` (plus any flap backoff) and a new tip arrives (`upstream_failback_due`),
      the backup session keeps mining uninterrupted while `run_standby` opens a standby primary
      session, freezes an upstream snapshot (`upstream_standby_prepare`), declares, and activates the
      primary's first real committed custom job. Only after `Event::JobActive` succeeds (with
      unchanged channel extranonce/outputs and an unmoved `cached_tip`) does
      `Engine::upstream_failback_cutover` atomically switch `Engine` to the primary session, close
      the backup `upstream_pool_periods` row and open the primary one at the same timestamp with
      zero `upstream_outages` gap, publish the new primary `JobNotify`, drain remaining backup
      outbox shares/solutions (`upstream_finish_backup_out`), and close the old backup `Sv2Handle`.
      Post-cutover regular shares on old backup jobs are refused as `Stale` (`sv2_superseded`),
      while late block-level shares still submit to `bitcoind` first and attribute `pool_shares.pool`
      from `Sv2Job::pool`. Standby failures before activation leave the backup uninterrupted and
      double `Probe::wait_ms` (`FAILBACK_FLAP_MS`..`FAILBACK_MAX_WAIT_MS`, with generation gating
      against stale in-flight probes); fail-stopped hubs (`storage_error`) skip probing/failback.
    - **`split=auto` midnight carry (`engine/split_auto`).** `Engine::auto_today` carries the prior
      day's computed federation fraction `f_{t-1}` clamped to `[floor_bps, 10000]` while day `t`
      is `Pending` past 00:00 UTC (hydrated from `store.split_auto_latest()` on restart), falling
      back to `floor_bps` only when no prior computed day exists, and switching to `1 - f_t` once
      day `t` finalizes. Tests: `sv2_upstream::tests::probe_primary_rejects_failed_declarations_and_handles_redeclare`,
      `engine::tests::failed_standby_failback_keeps_backup_and_backs_off`,
      `split_auto::tests::midnight_carry_persists_across_restart_and_clamps_to_floor`,
      `tests/sv2.rs` (`the_hub_fails_back_to_its_primary`,
      `make_before_break_failback_passes_fpps_and_audit_rules`), and
      `tests/split_auto.rs::midnight_carry_carries_prior_fraction_while_pending_and_passes_rule_10`.

49. **Public Testnet4 bootstrap (`dns_seeds`), `scripts/join.sh`, and isolated `/ui/federation.html`
    status/comparison view** (Phase Plan 3.1; no audit format change, no schema version).
    - **Optional `dns_seeds` in `NetworkParams` (`fed_sidecar::network`, `tools/pyledger/pyledger.py`,
      `networks/*.toml`).** `NetworkParams` adds `#[serde(default, skip_serializing_if = "Vec::is_empty")]
      pub dns_seeds: Vec<String>` with strict ASCII LDH `host:port` (1..=253 chars, 1..=63 char labels)
      and `[ipv6]:port` (`Ipv6Addr`, port `1..=65535`) validation. Both `"seeds"` and `"dns_seeds"`
      are stripped when computing `federation_id()` in Rust and Python (`pyledger.py`), so rotating or
      adding DNS seeds never changes `federation_id`. Shipped `networks/*.toml` files keep
      `# dns_seeds = []` commented when empty for rolling-upgrade compatibility with pre-A4
      `#[serde(deny_unknown_fields)]` parsers, and `networks/testnet4.toml` is cut at
      `genesis_time = 1796198400` (`genesis_share_hash = "90e2b7d6bc805f33247c18b2ae5ad3d0e33ca3f0eab647c2c3d895f2c3dd2e26"`).
    - **One-command federation join (`scripts/join.sh`, `scripts/hub-up.sh`, `scripts/new-network.sh`).**
      `scripts/join.sh` (defaulting `--chain testnet4`) refuses `--first-node` / `--standalone`,
      validates local or HTTPS `--params` files (rejecting `@` userinfo and forcing `--proto` +
      `--max-redirs 3`), requires at least one seed (`seeds`, `dns_seeds`, `--peer`, or `--dns-seed`),
      optionally verifies a live seed node's `GET /chain_info` `genesis_blockhash` via `--seed-api`,
      and forwards to `scripts/hub-up.sh`, which propagates both `dial_peers` and `dns_seeds` into
      `config/node.toml`. `scripts/new-network.sh` uses `awk` (`ENVIRON[...]`) instead of `sed` to
      prevent pattern injection.
    - **Public CORS & isolated `/ui/federation.html` (`hub_api::api`, `web/`).** Read-only public
      endpoints (`/hub`, `/network`, `/split/auto`, `/health`) emit `Access-Control-Allow-Origin: *`,
      while private/authenticated routes do not. `index.html` retains strict `UI_CSP`
      (`connect-src 'self'`) to protect in-memory miner `nsec` sessions and renders local hub status
      at `#/federation` with a link to `/ui/federation.html`. The login-free `/ui/federation.html` +
      `web/federation.js` page (served with `FEDERATION_CSP` allowing `connect-src 'self' https: http:`
      and zero `nsec` input) performs cross-hub comparisons across `?peers=...`, verifying BIP-340
      envelopes on `/hub` and `/split/auto` while labeling plain `/health` honestly as unauthenticated
      runtime health.

50. **Stratum V1 + `btcagent` (`0x7F` `ExMessage`) upstream pools: client library, `PoolTerms.protocol`
    pinning (Slice 1), and hub/auditor/installer integration (Slice 2)** (amending amendments 19, 43
    and 48; additive kind-1383 field and config keys, no schema version).
    - **`PoolTerms.protocol` (`hubledger::fpps`, `fixtures/v1/upstream-fpps.json`, `tools/pyledger`,
      `web/hb.js`).** `PoolTerms` adds an optional trailing field
      `#[serde(default, skip_serializing_if = "Option::is_none")] pub protocol: Option<String>`
      (`"sv1"` for a Stratum V1 pool-template upstream; omitted or `"sv2"` for an SV2 Job Declaration
      upstream). Existing SV2 hubs omit `protocol` so their kind-1383 events retain byte-identical
      canonical JSON, event ids, and signatures; because `PoolTerms` uses `#[serde(deny_unknown_fields)]`,
      kind-1383 events that publish `"protocol": "sv1"` require `>= 0.2.0` verifiers. `PoolTerms::problem`
      (mirrored strictly in `pyledger.py` including duplicate-key, `NaN`/`Infinity`, unknown-field, and
      type checks) requires valid printable-ASCII pool names (`1..=255` bytes in `0x21..=0x7E` excluding
      quotes and backslashes, so host-derived IPv6 literals such as `[2001:db8::1]` and long FQDNs pass),
      requires `jds_url` + `authority_pubkey` for `"sv2"` and forbids both for `"sv1"`, requires non-empty
      `mining_url` and `user_identity`, caps `pool_fee_bps` at `10_000`, and checks `scheme == "fpps"` on
      backup pools without double-reporting `"names no FPPS pool"` on the primary pool.
      `fixtures/v1/upstream-fpps.json` adds `terms.sv1` (a 2-event valid SV1 chain and 9 invalid cases)
      without altering any existing SV2 vector. `web/hb.js` adds `poolProtocol(p)` and surfaces `, SV1`
      in `upstreamPool(u)` when active.
    - **`crates/sv1-link` & `fuzz/fuzz_targets/sv1_wire.rs`.** Standalone async Stratum V1 +
      `btcpool`/`btcagent` (`0x7F` binary `ExMessage`) client library (`exmsg`, `coinbase`, `wire`,
      `client`, and feature-gated `sim` mock pool, kept out of production `hb-hub` builds). In
      `AgentMode::Auto`, `connect` sends optional `mining.configure`, `mining.subscribe`
      (`"btccom-agent/hb-0.2.0"`), and `mining.authorize` first, and probes `agent.get_capabilities`
      (`["verrol", "subres"]`) only after `mining.authorize` succeeds (matching `btcpool`'s
      `StratumMessageNullDispatcher` -> `StratumMessageAgentDispatcher` transition). Whenever a
      `"btccom-agent/"` probe does not negotiate `BtcAgent` for any reason (`en2_size != 8`, error
      reply, missing `"subres"`, silent timeout, or TCP drop), `AgentMode::Auto` drops the probe
      socket and reconnects once with `STANDARD_USER_AGENT` (`"hashbridge-hub/0.2.0"`) so `btcpool`
      servers never silently drop JSON `mining.submit`. All wire buffers, handshake buffers, command
      queues (`4096`), pending share maps (`32_768`, never overwriting occupied `u16` `ExMessage`
      slots), ignored RPC id queues (`128`), and socket writes (`30 s`) are strictly bounded.
      `fuzz/fuzz_targets/sv1_wire.rs` fuzzes `exmsg`, interleaved `wire` chunking, and `coinbase`
      invariants.
    - **Config (Slice 2, `hub_api::config`).** `[upstream]` and each `[[upstream.backup]]` take
      `protocol = "sv2"` (default) or `"sv1"`, `agent = "auto" | "btcagent" | "off"` (SV1 only,
      operational, not a term) and `password` (SV1 only, default `"x"`, at most 255 bytes, no control
      characters): an operational secret, `skip_serializing`, redacted by `UpstreamCfg`'s and
      `PoolCfg`'s `Debug`, never in `/hub`, `/upstream/pools`, `/upstream/terms`, `/health`, the
      terms, an error or a log. An SV1 pool takes no `jds` or `authority_pubkey` (refused if set); an
      SV2 pool refuses `agent` other than `auto` and a password other than `"x"`, and keeps its
      `sri/...` check. `[upstream] mode` is optional: `full_template` for an SV2 primary,
      `pool_template` for an SV1 one; each is refused on the other protocol, `coinbase_only` as before.
      The primary's name is checked like a backup's: an IPv6-literal or long `pool` host needs
      `upstream.name`. `Engine::config_terms` publishes `protocol: "sv1"` only for SV1 pools, so an
      SV2 hub's terms publish no new version on upgrade.
    - **Vetted lists (`hub_api::pools`, `auditor::upstream::pools_seen`).** `PoolEntry` takes
      `protocol` (default `sv2`); an `sv1` entry has no `jds_url` or `authority_pubkey`.
      `PoolList::label_with_protocol`: an SV1 pool is vetted by an SV1 entry's `mining_url` alone, and an
      SV2 entry at its endpoint is a near miss; SV2 matching is unchanged but only against SV2 entries.
    - **Downstream sessions (`hub_api::stratum`).** Extranonce1 is a recycled process-wide 16-bit slot,
      `[0, 0, hi, lo]` for `0x0001..=0xFFFE` (round robin, freed when the session ends; a counter from
      `0x0001_0000` only when all 65,534 are open), so `btcagent` session ids and standard SV1's 8-byte
      extranonce2 both take a hub's sessions without `mining.set_extranonce`. `JobNotify` carries
      `version_mask` (an SV1 pool's) and `session_ceilings` (`btcagent` `0x05` per-session
      difficulties); a session announces `mining.set_version_mask` when a job's effective mask
      (negotiated ∩ job's) differs from the last it announced, checks each share's version bits against
      the mask sent with its job, and takes its own session ceiling where the pool set one. A session's
      first authorized worker registers it (`Engine::downstream_session_opened`, `0x01` as
      `w-<id>` only: never an address, npub or worker name), and its end unregisters it (`0x04`)
      before its slot is freed.
    - **Engine (`engine/sv1.rs`).** `Job.sv1: Option<Sv1Job>` (session, pool, pool job id and number,
      short id, padding, job ntime/version/mask, pool target, per-session targets). Each SV1
      `mining.notify` freezes an upstream snapshot before its job is issued; a job behind the hub's
      own tip (BIP-34 height at or below it) is not issued. A share is credited at most at its pool
      (or `btcagent` session) difficulty, goes to the pool before local accounting when it meets that
      target (`pool_shares`: `pool_job_id` = short id or a SHA-256 prefix, `channel_id` = session id),
      and a block-level one is the pool's to submit (never `submitblock`: the pool holds the
      transactions). A share is stale when its session ended or a newer clean job of the session
      superseded it, except a block-level one. A raised pool difficulty (global or per session) binds
      the session's live jobs at once; plain-SV1 shares above the pool's difficulty ask for a higher one
      (`mining.suggest_difficulty`).
    - **Supervisor (`sv2_upstream::run`, `sv1_upstream`).** Each pool session runs by its protocol;
      failover, outages, solo then federation routing, pool periods and probes are shared. An SV1
      session ends (an outage, then `failover_secs` to the next pool) when it issues no job within
      `declare_timeout_secs + custom_job_timeout_secs` (20 s by default) of coming up, or its pool's
      jobs stay behind the hub's tip that long (a wedged pool). The primary is probed in its own
      protocol (an SV1 probe waits for a job not behind the hub's tip), and make-before-break failback
      cuts over to an SV1 or SV2 primary from a backup of either protocol, draining the backup's
      queued shares on the backup's own link, with no outage gap.
    - **API.** `/hub` `upstream` adds `protocol` and `agent` (`"btcagent"` | `"sv1"` while an SV1
      session is up, else `null`), `jobs` adds `"sv1"`, `link` is up for either protocol,
      `commit_root` is false on an SV1 primary, and each pool (also in `/upstream/pools`) names its
      `protocol`; `/health` `upstream` adds `protocol`.
    - **Installer and tests.** `scripts/hub-up.sh` reads `protocol = "sv1"` entries (`--pool`, the
      wizard's list, and `v` for a custom SV1 pool) and writes `protocol = "sv1"` with no `jds` or
      `authority_pubkey`; SV2 tables are written as before (`scripts/test-hub-up.sh` case m).
      `crates/harness/tests/sv1.rs` (`harness::sv1_sim`, the mock pool following the chain): a
      `btcagent` pool found by `auto` with registration privacy, a version- and ntime-rolled `0x13`
      share, a reconnect, a `0x05` difficulty, a block-level share, the password never served, and
      rules 1 to 10 over a UTC midnight; `auto` falling back to plain SV1 on an error, a silent
      pool and a dropped connection (`extranonce2_size` 8 and 12) and a narrower pool mask;
      a wedged SV1 primary failing over and back with no gap, both pools down routing every port to
      the federation, and SV2 → SV1 backup → SV2; `fpps_short`, `late_terms` and `skew_split`
      caught by rules 9, 8 and 10.
    - **Review fixes.** A pool's mid-session `mining.set_version_mask` binds later work only (BIP 310):
      `Sv1Share.job_version_mask` carries the mask its job was issued with, which `sv1-link` checks and
      submits by, the engine refuses a share outside its SV1 job's mask, and the newest job goes out
      again (new snapshot, not clean) under the narrower mask, which sessions announce; a session's
      sent id also keys on the mask. A `btcagent` `0x05` binds live jobs both ways at once (a lower
      one caps credit and re-issues the newest job with its ceilings); a session id's difficulty is
      forgotten when the id closes or is reused (`btcpool` starts a new worker at its default), and
      the ceilings go out again. A block-level share goes to an SV1 pool whatever its pool target. A
      failback's backup shares refused by a full queue are dropped (`queue-full`), and `sv1-link`
      writes what a closing handle queued before it closes. A session's registration is an RAII
      guard dropped before its extranonce1 slot; `HubConfig::redacted` clears SV1 passwords.

51. **Make-before-break and pre-warmed forward failover across SV2 and SV1 upstreams** (amending
    amendments 43, 48, and 50; no audit format change, no schema version).
    - **Generalized standby handover (`sv2_upstream`, `sv1_upstream`, `engine`, `engine/sv1`).**
      `StandbyPlan` / `StandbyKind` (`Failback` -> index `0`, `Failover { from, target }` ->
      `(active + 1) % n`) and `StandbyState` generalize Amendment 48's make-before-break handover
      across both SV2 and SV1 protocols in every direction (`SV2 <-> SV2`, `SV2 <-> SV1`,
      `SV1 <-> SV1`). `SessionEnd::Handover` carries `pool_index`, so `sv2_upstream::run` hands
      over directly into the target pool's live session with `backoff = 1` and zero teardown or
      reconnect gap.
    - **Pre-warmed in-session forward failover.** While an active SV2 or SV1 session stays
      connected in trouble (`trouble_ms = Some(since)`, from a failed SV2 declaration/custom job or
      a tripped SV1 watchdog when backups are configured), the hub respects `failover_secs` and
      starts pre-warming the standby connection + first job for `next = (active + 1) % n` within
      `failover_prewarm_ms` (bounded by `min(declare_timeout + custom_job_timeout, failover_secs / 2, 15 s)`
      before `failover_due`). If the active pool recovers before cutover, the standby task or parked
      connection is aborted/closed cleanly and `standby_in_flight` cleared. While parked before
      `failover_due`, the session drains standby events (updating fresh SV1 jobs and detecting
      disconnects) and refreshes an SV2/SV1 standby in place on its open connection if the tip or
      channel changed before `failover_due`. At `failover_due`, `upstream_standby_cutover` /
      `upstream_sv1_standby_cutover` atomically advances `active -> next`, increments
      `hb_upstream_failovers_total`, runs primary flap backoff detection and `backup_alerted`,
      closes the old pool period and any open outage, opens `next`'s period at `now`, drains queued
      shares on the old link (`failover` / `queue-full` / `link-down`), and closes the old handle.
      If the standby to `next` fails once `failover_due` elapses, `upstream_failover_failed`
      advances `active` to `next` (`upstream_move(next, false)`) with a fresh `trouble_ms = Some(now)`
      and ends the old session so the hub immediately dials `next` and cascades to `(next + 1) % n`
      if `next` is also down or refusing jobs.
    - **Disconnected-link exact-deadline wakeup (`sv2_upstream::run`).** When a session ends with
      `SessionEnd::Down` or connect error, `run()` caps its reconnect sleep to the exact
      `upstream_failover_remaining_ms()` until `failover_due` (instead of `backoff.min(failover_secs)`),
      and skips sleeping entirely (`backoff = 1`) whenever `active` already advanced or
      `remaining_ms == Some(0)`, dialing the next pool immediately.
    - **Tests.** `engine::tests::forward_failover_standby_prewarms_cancels_cuts_over_and_cascades`,
      `engine::tests::failover_remaining_ms_tracks_exact_deadline`,
      `tests/sv2.rs::make_before_break_forward_failover_cascades_and_passes_audit_rules`, and
      `tests/sv1.rs::sv1_make_before_break_forward_failover_and_cascade`.

52. **Native downstream Stratum V2 Noise ingress (`[[stratum]] protocol = "sv2"`, B#7)**
    (amending amendments 12, 14, 17, 42, and 50; no audit format change, no schema version).
    - **Config, authority key, and CLI (`hub_api::config`, `hb-hub sv2-key`).**
      `[[stratum]]` gains `protocol = "sv1"` (default) | `"sv2"` (one protocol per port).
      `version_rolling` becomes `Option<bool>` (default `true` on SV1; explicitly refused on
      `protocol = "sv2"` where version rolling is negotiated in `SetupConnection`). `[identity]`
      gains `sv2_authority_key_file`, required whenever any `[[stratum]]` uses `protocol = "sv2"`,
      loaded once at startup into `Sv2AuthorityKey` (secret zeroized on drop, Unix permission check
      refusing `mode & 0o077 != 0`). `hb-hub sv2-key --out <FILE>` generates a fresh SRI
      base58check authority secret key (`0600`) and prints its base58check version-1
      `authority_pubkey`.
    - **Discovery (`GET /hub`, Nostr kind `38382`).** `GET /hub` adds `stratum.sv2: [{ listen,
      path, authority_pubkey }]` and keeps `stratum.{federation,upstream,split}` strictly for SV1
      listeners (`split` metadata stays populated for SV2-only split hubs). Kind `38382` emits
      `["sv2_listen", path, listen, authority_pubkey]` per SV2 listener and a strictly 2-element
      `["sv2", authority_pubkey]` tag, never advertising SV2 ports under `["stratum", ...]`.
    - **Noise responder & wire bounds (`sv2_link::noise`, `sv2_link::msg`, `hub_api::sv2_ingress`).**
      Each connection mints an ephemeral Noise NX static key certified by the hub's authority key
      for 3,600 s (`HANDSHAKE_TIMEOUT = 10 s`). `NoiseReader::read_frame_bounded` checks the
      decrypted 6-byte SV2 header against `MAX_DOWNSTREAM_PAYLOAD = 2,048 B` before allocating
      payload buffers; `msg::parse_downstream_mining_frame` rejects non-zero extensions and any
      message type outside the 7 client-to-server Common/Mining messages before deserialization.
      Inbound frames travel through a 16-entry bounded channel (`<= 32 KiB` buffered per conn).
    - **Pure state machine (`sv2_ingress::Conn`) & engine integration.**
      Supports `SetupConnection` (Mining v2, `REQUIRES_STANDARD_JOBS | REQUIRES_VERSION_ROLLING`,
      refusing `REQUIRES_WORK_SELECTION` and narrow-mask `REQUIRES_VERSION_ROLLING`), Standard
      (`extranonce_prefix` = 4 B slot + 4 zero bytes, `NewMiningJob`) and Extended
      (`extranonce_prefix` = 4 B slot, `extranonce_size = 4`, refusing `min_extranonce_size > 4`,
      `NewExtendedMiningJob`), `SetNewPrevHash` on tip changes and active same-tip jobs,
      `SubmitSharesStandard`/`Extended` through the shared `ShareBatcher` (batched
      `SubmitSharesSuccess` up to 16 shares / 50 ms; immediate `SubmitSharesError`),
      `UpdateChannel` (holds difficulty raises until the next header space so shares never
      over-credit; immediate `SetTarget` + fresh job on lowers), and `CloseChannel`.
      `user_identity = <address|npub|alias>[.<worker>][?<options>]` (≤ 255 B, options ≤ 128 B)
      delegates directly to `Engine::resolve_username` and `split::parse_password`.
    - **Multi-channel proxy safety, admission, `En1Slot` headroom, and idle vardiff.**
      - Valid `CloseChannel` is never rate-limited. `Open*MiningChannel` uses a per-connection
        token bucket (burst 64, refill 16/s); rate-limited or invalid/capacity-refused opens return
        `OpenMiningChannelError` without incrementing `unhandled` (which is reserved strictly for
        protocol violations: pre-setup messages, unknown channel IDs on `CloseChannel`/
        `UpdateChannel`, and unhandled message types, disconnecting at `MAX_UNHANDLED = 16`).
        `UpdateChannel` enforces a 5 s per-channel cooldown.
      - Each SV2 connection caps channels at `min(max_workers_per_session, 256)` and exempts its
        first open channel from the shared extra-channel budget; channels `2..=N` draw from the
        listener budget (`max_sessions`) and a per-IP / IPv6 `/64` extra-channel cap (`1,024` when
        `max_sessions_per_ip == 0`, else `max_sessions_per_ip * max_workers_per_session.min(256)`).
      - `En1Slot::take_for(needs_u16)` reserves 4,096 16-bit slots (`0x0001..=0xFFFE`) exclusively
        for `upstream`/`split` ports so federation-only listeners switch to overflow IDs
        (`>= 0x0001_0000`) before starving `btcagent` session IDs; upstream/split ports refuse
        overflow slots rather than dropping shares.
      - Idle vardiff halving refreshes `Conn::heard` for slow miners descending from initial
        difficulty, unless `UpdateChannel` raised the channel's difficulty (`client_raised`, cleared
        on the channel's next accepted share).
    - **Tests & fuzzing.** `hub_api::sv2_ingress::tests`, `hub_api::stratum::tests::slot_pool_reserves_u16_headroom_for_upstream_ports`,
      `crates/hub-api/tests/sv2_key_cli.rs`, `crates/harness/tests/sv2_ingress.rs` (Standard +
      Extended over federation/upstream/split alongside SV1 passing Rules 1–10, `btcagent`
      registration/deregistration, hostile frames/flags/channels, admission budgets, and
      `UpdateChannel` raise), and `fuzz/fuzz_targets/sv2_ingress.rs` (`fuzz/smoke.sh sv2_ingress`).

53. **Arrangement 2: miner-owned upstream pool accounts (`allow_miner_accounts`, TDR 06 step 7, B#6)**
    (amending TDR 06 §5.5 and amendments 17, 19, 20, 43, 50, and 52; SQLite schema v14).
    - **Cryptographic core (`hubledger::account`, `fixtures/v1/account-receipt.json`, `tools/pyledger`, `web/hb.js`).**
      New canonical signed `AccountReceipt` (209 bytes, BIP-340 Schnorr over
      `TaggedHash("hubledger/account-receipt", hub_npub || miner_npub || share_hash || local_target_le32 || account_id || pool_target_le32 || sent_u8 || unix_ms_le64)`)
      and deterministic `account_id = TaggedHash("hashbridge/pool-account", pool_name || 0x00 || pool_user)`,
      so version-1 `Receipt` bytes and `Path` stay untouched. `valid_pool_user` enforces 1..=64 ASCII
      `[A-Za-z0-9._-]`, leading alphanumeric, exact case preserved, and rejects Bitcoin addresses
      (including `<address>.<worker>`). `Terms.arrangements` becomes `[1, 2]` when
      `allow_miner_accounts = true` (`Terms::allows_miner_accounts()`), subject to the existing
      24 h terms notice on an already-running hub.
    - **Password & routing grammar (`hub_api::{split,stratum,sv2_ingress}`).**
      `split::parse_password` returns `Route { split, account: Option<String> }` supporting
      `upstream=<pool_user>` (exact ASCII case preserved; conflict table rejects duplicate differing
      `upstream=`, `split=0`/`path=federation` + `upstream=`, and any `upstream=` on a `federation`
      port). On SV1, multiple workers on one TCP connection must agree on both `split` and `account`;
      on SV2 ingress (`?upstream=<pool_user>`), each channel may use its own account independently.
      Accepted at authorize/open-channel only when `allow_miner_accounts = true`, in-force `Terms`
      allow arrangement 2, and `allowed_miner_accounts` passes.
    - **Config & DoS bounds (`hub_api::config`).** `[upstream]` lifts the `allow_miner_accounts = true`
      restriction and adds `max_miner_accounts` (default `16`, `1..=64`), `allowed_miner_accounts`
      (default `[]`, up to 256 exact users or prefixes before first `'.'`; logs a startup/`config-check`
      warning when empty), `miner_account_idle_secs` (default `600`, `60..=86400`), and
      `miner_account_open_secs` (default `10`, `1..=30`). Refused names are cached 10 min (max 64 FIFO);
      pending links are capped at 2 per IP (IPv6 `/64`); capacity evicts the longest-idle 0-session link.
    - **Isolated per-account upstream links (`hub_api::accounts`, amending TDR 06 §5.5).**
      Rather than multiplexing channels onto the hub's connection, each active `pool_user` owns an
      isolated session to the **primary** pool only (never backups, never writing `Engine.sv2`):
      SV2 primary via `sv2_link::connect` declaring the hub's shared single-flight cached template
      with no `HBR1` root (`root = None`); SV1 primary via `sv1_link::connect` with `AgentMode::Off`
      and password `"x"`. Shares meeting `pool_target` queue to the account's outbox before local
      accounting, then emit a signed `AccountReceipt` with zero ledger credit, no snapshot, no FPPS
      obligation, and no hub fee. Account outages route sessions immediately to the federation (no
      solo window) and record `account_outages`. Raw `pool_user` never appears in public endpoints,
      metric labels (`hb_account_links_active`, `hb_account_receipts_total`, `hb_account_outages_total`),
      or info-level logs.
    - **SQLite schema v14 (`hub_api::store`) & private API (`hub_api::api`).**
      Upgrades v13 in place adding `miner_accounts`, `account_receipts`, `account_pool_shares`
      (separate from `pool_shares` so FPPS queries never see account shares; inserts batched into
      the share group-commit transaction; leftover `pending`/`submitted` rows marked `unconfirmed`
      / `hub-restart` at `Store::open`), and `account_outages`. Batched retention pruning cleans
      all four account tables on a UTC day boundary aligned with `receipts_days_after_maturity`.
      Adds NIP-98 protected `GET /upstream/accounts/:miner?from=&to=` (lightweight per-day
      aggregates + outages), `GET /upstream/accounts/:miner/pool_shares?after=&limit=&from=&to=`,
      and `GET /upstream/accounts/:miner/receipts?after=&limit=` (signing `at` backed off by
      `group_commit_ms` under the engine lock before the WAL reader snapshot), all read off the
      engine lock via `Store::open_reader`.
    - **Auditor Rules 2, 10 & new Rule 11 (`auditor::account`, `auditor::split`).**
      `[miner] account` (`--account`), `[miner.account] pool_days_file` (`--pool-days-file`, UTC
      dates accepting `{ "work": <u128>, "shares": <u64> }` or bare `<u128>`), and optional
      `[miner] account_since_ms` (`--account-since`):
      Rule 2 deduplicates `AccountReceipt`s by `share_hash` (internally and against federation and
      Arrangement 1 receipts), verifies sig/key-rotation/PoW/clock, and enforces two-sided
      accepted-share parity; Rule 10 sums `AccountReceipt`s into `W_up`, uses ONLY `account_outages`
      under the 6 h daily cap for Arrangement 2 miners (ignoring hub Arrangement 1 `upstream_outages`),
      and runs arrangement mismatch checks on both federation and standalone upstream audits (accepting
      historical primary pool names from `/upstream/terms`);
      Rule 11 fails on `404`/`401`/`403` when `--account` is set, checks (a) bidirectional parity
      between `AccountReceipt`s and paged `/pool_shares`, per-receipt sanity ceiling (`<= 4,096x`)
      plus non-outage work-weighted daily `pool_target` ratio cap (`var_sum <= 64 * Σ w_local^2`),
      verdict rate bound (`<= 5% + 5σ` both aggregate and per finished UTC day), and two-sided
      `W_sent` vs `W_acct` consistency, and (b) two-sided integer `U256` pool-statement bounds
      against both `hub_accepted_work` and receipted `W_acct(day)` (comparing the non-outage
      work-weighted mean signed pool weight `var_sum / W_acct` within `[w_pool_actual/4, 4*w_pool_actual]`
      and anchoring variance directly to `(work, shares)` when `"shares"` is provided, and rejecting
      bare-work days where hub-signed `pool_target > 4x` inflates `5σ >= W_acct / 2`).
    - **Hardened lifecycle & non-blocking ingress (`hub_api::accounts`, `sv2_ingress`, `stratum`).**
      Per-entry generation `epoch: u64`, monotonic `session_seq`, sticky `watch<bool>` cancellation,
      race-free `TemplateCache::get` (`watch` + timeout + cancel), narrow SV2 identity refusal
      caching (transient `ChannelRefused` codes fall back to `Down`), immediate downstream
      disconnect/`CloseChannel` + open refusal outage until guards drop on reconnect refusal,
      per-IP active cap (`4`) when `allowed_miner_accounts` is empty, asynchronous non-blocking
      SV2 ingress account channel opens (capped at 4 in flight per connection), per-account SV2
      `nominal_hashrate` (observed account hashrate or single-worker Stratum initial target instead
      of hub-wide `[upstream] nominal_hashrate`), and account job difficulty floor `pool_ceiling / 32`.
    - **Tests.** `CheatFlags::skim_account` (diverting 1-in-4 pool shares to hub's primary outbox;
      Rule 11 alone) and `CheatFlags::skew_split` on an `upstream=` miner (Rule 10 alone) plus
      2-channel non-blocking SV2 proxy open in `crates/harness/tests/accounts.rs`; unit & mock
      tests in `store.rs`, `accounts.rs`, and `auditor::mock` covering withheld-as-rejected,
      unreachable `pool_target`, duplicate/recycled `share_hash`, single-source outages, standalone
      upstream arrangement checks, pool renames, epoch isolation, `TemplateCache` concurrency, and
      account retention pruning.

54. **Mode B eHash, experimental: the hub's mint, schema v15, rule 12 (B#8 slice 2b)**
    (amending spec §7's mode B row, phase plan 3.4, amendments 15, 39 and 53, and the API's
    `/ehash` stubs; SQLite schema v15; no change to receipt, leaf or snapshot bytes).
    - **Gates and config (`hub_api::config::EhashCfg`, `deny_unknown_fields`).** `[ehash]`
      takes `enabled`, `seed_file` (32 raw bytes or 64 hex digits, refused if group or world
      can read it or if it is the hub's signing key; `hb-hub ehash-init --out FILE [--force]`
      writes one, `0600`, through a temporary file renamed into place, and refuses to overwrite
      without `--force`; `hb-hub rotate-key` refuses a new key equal to the seed), `hold_days` (0 to 14, default 7,
      computed with as whole milliseconds), `redeem_min_sats` (default and floor
      `[wallet] distribution_min_sats`), `max_outstanding_sats` (1 to 2.1e15, default
      10,000,000; `redeem_min_sats` may not be below `[wallet] dust_sats`), `max_outputs` (1 to
      256) and `max_inputs` (1 to 256, so a full request stays inside the 128 KiB body). `hb-hub run`
      refuses `enabled = true` without `HB_EXPERIMENTAL_EHASH=1`, and on mainnet without
      `HB_ALLOW_MAINNET_EHASH=1` as well, and logs a WARN banner when it mints;
      `config-check` prints `# ehash: experimental mode B enabled (...)` and only warns.
      Disabled, `/hub` publishes `payout_modes: ["A"]` and every `/ehash/*` route answers
      `501 mode_disabled` as before. Enabled, `/hub` publishes `payout_modes: ["A", "B"]` and
      `ehash: { experimental, mint_url, unit: "sat", active_keyset, hold_days, redeem_min_sats,
      max_outstanding_sats }`, and the web UI shows a warning on every page.
    - **Bindings and the hold.** A kind-38380 binding's `["mode", "B"]` tag is stored
      (`bindings.payout_mode`, `'A'` for address miners). A change from mode A to mode B waits
      `payout_change_delay_blocks` as a pending binding, mode A in effect meanwhile, as a script
      change does, so a thief holding the miner's key cannot turn a mode A balance into bearer
      tokens at once; a first binding, and a change back to mode A, take effect at once. The mode
      in effect decides: while a mode A binding with a new script is pending over an active mode
      B one, mode A is in effect, and a change back to mode B is refused until that binding is
      active, rather than put the old mode B binding back in effect at once. `account_positive_since` records when each balance went from
      zero or less to more than zero, and is cleared at zero. `plan_distribution` skips a mode B
      miner for `hold_ms` from that time while the mint is enabled, so the balance is the
      miner's to mint; past the hold it is paid on chain by mode A.
    - **The mint (`hubledger::ehash`, `hub_api::ehash`, `hub_api::engine::ehash`).** One
      keyset per UTC day, derived from the seed, chain and day, its id NUT-02 v2
      (`keyset_id_v2`, unit `sat`, amounts `2^0` to `2^31`). Blind signatures carry NUT-12 DLEQ
      proofs. NUT-10/11/14 secrets are refused. Endpoints: `GET /ehash/v1/{info,keys,keys/:id,
      keysets}`, `POST /ehash/v1/{swap,checkstate,restore}` (NUT-03, 07, 09), `POST /ehash/blind`
      (a mint against the ledger: NIP-98 with a `payload` tag over the exact body and a `u` of
      exactly `/ehash/blind?hub=<this hub's pubkey>`, one `hub=` only, so an event made for one
      hub cannot be replayed at another; the issuance id `issuance_id(npub, keyset, outputs)`;
      a retried request answers its stored signatures in the retried outputs' order), `POST /ehash/redeem-onchain` and
      `GET /ehash/redeem/:id` (a redemption is a payment from the next distribution to
      `redemption_account(redeem_id)`, its receipt signed), `GET /ehash/:npub` (NIP-98: mode,
      the miner's signed `binding`, mintable sats, `positive_since_ms`, and the issuances with
      their `seq`, outputs, signatures, ledger parts by path and the miner's own auth event and
      body, paged by `after` and `limit` 1 to 500 with `truncated` and `next_after`),
      `GET /ehash/liabilities` (each keyset's counters, `keys_hash` and the highest `seq` of its
      issued and spent lists, `max_issued_seq` and `max_spent_seq`, read in one transaction), and
      `GET /ehash/keysets/:id/{issued,spent}` (public, paged by `after` and `limit` 1 to 500).
      Bodies are bounded at 128 KiB; signing runs outside the engine lock, two requests at a
      time. Refusals are NUT errors `{ detail, code }`: 10002 outputs already signed, 10003 a
      proof that does not verify, 11001 already spent, 11002 unbalanced, 11005 a limit (the cap
      included), 11006 an amount, 12001 an unknown keyset. A swap's id is
      `swap_origin(Ys, outputs)`, the tagged hash `hashbridge/ehash-swap` over CompactSize(n) and
      the inputs' `Y`s sorted, then CompactSize(m) and each output as `amount` (u64 LE) and `B_`,
      sorted by `B_` and amount; a retried swap answers before the active-keyset and midnight
      checks. A swap or redemption that would burn more of a keyset than it issued, or redeem
      more than is outstanding, is refused with 503 and an alert, and changes nothing; the store
      checks both again in the transaction that writes it (the eHash account's balance against
      the redemption's sats), and a refusal there alerts too. A redemption
      shows `status` `queued`, `pending` (its distribution recorded but not sent), or `paid`
      with the `txid` in display order. `swap_origin`, `ehash_account` and each keyset's
      `keys_hash` are pinned in `fixtures/v1/ehash.json`, Python and `web/hb.js`.
    - **Schema v15 and accounting.** New tables `account_positive_since`, `ehash_issuances`
      (`id` unique: a repeated mint answers with its record), `ehash_blinded` (`B_` unique),
      `ehash_spent` (`Y` unique), `ehash_redemptions` (its payment read from the redemption
      account's distribution output, so no `dist_id` or `txid` column) and `ehash_keysets`
      (issued and burned counters). A paid, confirmed redemption account with nothing left owed
      is dropped from `pay_scripts`. `ledger_entries.kind` gains `ehash_mint` and `ehash_redeem` (the table is
      rebuilt by id when migrating from v14, and v14 balances above zero start their hold at the
      migration). A mint moves the miner's balance (federation part first, then upstream) to the
      `EHASH_ACCOUNT`; a swap burns and issues within it; a redemption moves its sats from it to
      the redemption account. Each is one durable transaction; a conflict changes nothing; a
      database error stops the hub. At startup the hub refuses to start (it fails closed) unless
      each stored keyset's id is the one its seed derives for its day, each keyset's issued and
      spent lists sum to its counters, and the eHash account's balance equals the keysets'
      issued less burned.
    - **Rule 12 (`auditor::ehash`).** The miner is in mode B by its own signed binding, which
      `GET /ehash/:npub` serves, or by an issuance that passes (a) and (b); the auditor pages the
      issuances (at most 200 pages). (a) Every issuance of the miner's carries its own NIP-98
      event, by its key, `POST` to exactly `/ehash/blind` naming this hub alone in `hub=`, whose
      `payload` is the body listed, which asks for at least one output, each `B_` once, each
      amount a power of two within the keyset, each `id` the issuance's keyset, and names
      exactly the issuance's keyset and outputs (its id recomputed), and the ledger debited
      their sum; no issuance id, auth event or `B_` appears twice in the listing, and one that
      does counts once. (b) Each output's amount and keyset id agree in the issuance, the
      restore request and its signature, the restored `C_` and DLEQ are the listed ones, and
      the DLEQ proof holds against the key for that amount that `/ehash/v1/keys/:id` publishes,
      the id recomputed from them (amounts `2^0` to `2^31`, each once, no input fee). (c) Runs
      with or without the miner's key, and when `/hub` no longer names a mint while the last
      run kept an outstanding balance. Every output of the miner's is in its keyset's public
      issued list with its amount and `C_`; each list's `seq` rises and stops at the
      liabilities' `max_issued_seq` or `max_spent_seq`, its points are valid, its amounts
      powers of two, no `B_` or `Y` twice, and it sums (checked, never overflowing) to the
      signed counters; no keyset is listed twice nor burned more than it issued; the eHash
      account holds issued less burned, `outstanding_sats` is that figure and within the cap;
      and no counter ran backwards nor keyset changed its keys since the last run (`[rules] state_file` format
      2 gains `ehash`, with the lowest hold seen). (d) Each redemption in `[miner]
      ehash_wallet_file` (`--ehash-wallet`) has a receipt the hub signed for its inputs and
      script, dated no more than 2 h before the miner asked (`created_ms`, which the wallet records
      and itself checks) nor after the auditor's clock, and once due (the hub's interval and
      `grace_blocks` after it was queued, read against the chain's median time past with a 2 h
      margin) confirmed outputs to its script paying at least its sats. Redemptions to one script
      take their sats from the outputs paying it, the latest due first, each sat counted once,
      so one output may pay several redemptions merged into it; what is left of an output counts
      for rule 5. A signed answer in `pending_redeems` with another `redeem_id`, script or
      date, or promising less, also fails. Its payments come from
      `Sources::payments_since` from the first block whose median time past reaches the
      receipt's date less 2 h, found by a binary search that starts at `payments_from_height`
      when that block is old enough and at 0 otherwise (`payments_from_height` is a hint, not
      a floor). The node and Esplora sources read a script other than the payout script from
      the blocks since then; the payout script's they take from their scan from
      `payments_from_height` up and read the blocks below it, so a redemption to the miner's
      own address paid before the scan's first block still counts. Either reads at most 4,032
      blocks (`MAX_SCRIPT_SCAN_BLOCKS`). Each script's payments are read once, from the oldest
      due redemption to it that can be read: one too old leaves a note, not a failure, and the
      newer ones to that script are still judged. A refused receipt in `pending_redeems` is
      checked even once `/hub` no longer names a mint. Rule 5 counts a mode B miner's issuances
      that passed (a) and (b) as received (both paths' parts on a federation audit of a hub with
      `[upstream]`, which counts both paths' dues), leaves out the outputs (d) counted, and waits the
      hub's hold (at most `[rules] max_ehash_hold_days`, 0 to 30, default 14) before it counts a
      block's due.
    - **Cheats.** `ehash_refuse` (mints refused and mode B balances never paid: rule 5),
      `ehash_bad_sig` (signed with keys the hub does not publish: 12(b)),
      `ehash_hide_issuance` (outputs left out of the public list, one-output mints included: 12(c),
      for any miner's audit),
      `ehash_short_redeem` (a redemption paid 90%: 12(d)).
    - **Deployment.** `docker-compose.yml` passes `HB_EXPERIMENTAL_EHASH` and
      `HB_ALLOW_MAINNET_EHASH` to the hub, and a `mint` profile runs
      `cashubtc/mintd:0.18.4` (pinned by digest), whose first start imports `config/mintd.toml`
      (`config init --new-mint`) and later ones apply it (`config apply`, without
      `--allow-new-bdk-wallet`, so a mint whose wallet database is lost stops rather than starts
      a new wallet), on
      `127.0.0.1:${HB_MINTD_PORT:-8085}`. `scripts/hub-up.sh --mint` writes
      `HB_EXPERIMENTAL_EHASH='1'` to `.env`, `config/ehash.seed`, the `[ehash]` section,
      `config/mintd.env` (two distinct 12-word BIP-39 mnemonics from
      `scripts/bip39-english.txt` and the RPC password, `0600`) and `config/mintd.toml`, checks
      `HB_MINTD_PORT` as it checks every port (1 to 65535), and is refused on mainnet unless
      `HB_ALLOW_MAINNET_EHASH` is `1`, as the hub reads it.
    - **Tests.** `tests/ehash.rs` (two mode B miners mint, send, receive, redeem, restore a lost
      answer and a txid, refusals 11001, 10002 and NUT-10, rules 1 to 5 and 12 pass; a balance
      left unminted is paid after the hold, and the cap refuses with 11005; each cheat caught
      alone; the redemption's txid in display order), `auditor::mock` (12(a) to 12(d), and a
      hostile hub's duplicate issuances, a denomination signed short, an issuance authorized for
      another hub or path, bad spent lists, merged and dated redemptions, upstream eHash on a
      federation audit), store migration and engine unit tests,
      `scripts/test-hub-up.sh` case (n), and `MINT=1 scripts/regtest-smoke.sh`.

55. **Lockstep finder's-cut prohibition and Rule 7 tightening** (no change to receipt, leaf,
    snapshot, or Nostr formats).
    - **Share-header cut prohibition and node pin (`fed_sidecar::p2pool`, `auditor::node`,
      `scripts/hub-up.sh`).** `hashbridge-node` commit `291ca61ef8ab6844be18fdfb6d26ca4f0c3f7428`
      (pinned as `DEFAULT_NODE_COMMIT` in `scripts/hub-up.sh`) rejects all non-zero
      `donation*`/`fee*` share-header cuts in consensus validation and config. In lockstep,
      `fed_sidecar::p2pool::attribute` sums the coinbase with checked arithmetic
      (`AttributionError::CoinbaseOverflow`), sums `remaining` over all `weights.total.keys()`
      (including zero-pre-fold-weight fallbacks whose payee list summed to `2^32`, which can
      still receive folded dust or `> max_outputs` weight), requires `remaining == coinbase_total`
      (`AttributionError::UnaccountedSats { coinbase, window }`), and runs the payee fold (now `fed_sidecar::fold::Weighed::pay`) plus
      exact output (`Mismatch`) and total (`expected_total == coinbase_total`) verification
      before checking `items.is_empty()` — rejecting non-zero outputs outside the window (finder
      cuts), wrong distributions, and duplicate outputs to a window payee while allowing
      zero-value `OP_RETURN` commitments (witness commitment, `HBR1`). `AttributionError::NotInWindow`
      is thus reached only for a fully window-valid coinbase paying `hub_script` via another
      peer's payee list when the hub has no share in the window. For blocks whose paying share is
      not on the sharechain, `attribute_by_tip` rejects cut-bearing coinbases and
      `attribute_no_share` falls back to own/latest-share attribution without failing Rule 6
      (relying on node consensus to forbid cuts on-chain). In `NodeSources::attribute_fed`, the
      auditor first extends the share index down to `paying.height.saturating_sub(span)`
      (matching `fedwatch`) and classifies `AttributionError` explicitly: `Missing` leaves
      `b.parts = None` so a later run retries; `Unreadable`, `Payout`, and `NotInWindow` mark
      the block `unexplained` without failing Rule 6 (keeping `(b.hash, 0)` on proven own blocks
      so Rule 3 still verifies the root commitment); only coinbase-content violations
      (`UnaccountedSats`, `Mismatch`, `CoinbaseOverflow`) can fail Rule 6, and only when the
      hub's signed proof admits mining the block (`fed.proven[&b.hash].0 != UNLISTED_SEQ`, never
      relying on the public `paying.payee` script alone): a proven hub-mined malformed block is
      recorded on the scan (`Sources::malformed_blocks`), fails Rule 6 with its block hash,
      height, and `AttributionError` message, and carries `paid_to(&b.coinbase, &script)` into
      Rule 5 instead of zero, while an unproven malformed block is marked `unexplained` without
      framing an honest hub.
    - **Rule 7 tightening (`auditor::work_conserved`, `credited_bounds`, `judge_work`).**
      `credited_bounds` now computes `lo` pairwise across `headers.windows(2)` at each later
      snapshot's `D`, mirroring `hi` at the earlier snapshot's `D`, eliminating the multi-window
      `(1 - e^-K) / K` decay asymmetry so phantom dilution across multiple decay windows cannot
      escape. `work_conserved` judges spans directly in weight space (`U512`, exact integer
      arithmetic) with compound-Poisson variance (`var_lo = sum d_lo_k * w_pair_max_k`,
      `var_hi = sum d_hi_k * w_pair_max_k`), tightened bounds of `2% + 5.5 sigma` (`49/50`,
      `51/50`, `275/50` squared `75_625`, `+ 2 * w_span_max` carry; minimum judged `lambda = 32`),
      and per-bracket off-chain target and minimum-weight checks (`max(easiest_target)` and
      `min(min_weight)` uniformly across `q_lo <= seq < q_hi`), preventing both ASERT
      difficulty-ramp / falling-difficulty false failures and off-chain PoW amplification.

59. **rc5 review & validation fixes (R1–R5, B1, B2, B4, B5, B8, B11–B12 partial, B14, E1–E4, P2; B3 reverted pending ADR-0007).**
    - **Rule 1 post-dated receipt check (R4):** `auditor::check_snapshot_freshness` now
      checks both (a) committed receipts (`r.snapshot_seq < s.snapshot_seq`) anchored against
      the committing hub-share's Bitcoin header timestamp (`s.received_ms + 300_000 ms`), and
      (b) live-audit uncommitted receipts against the auditor's local clock (`now_ms + 300_000 ms`),
      marking Rule 1 `Status::NotJudged` if the auditor's own clock trails the newest
      hub-share by more than 5 minutes.
    - **Rule 7 fallback-span judgment (R2):** `auditor::work_conserved` counts every span
      with `>= 2` snapshots reached (`examined_spans`) regardless of the 32-share `NotJudged`
      sample threshold; Rule 7 fails on fallback exclusion only when
      `total_intervals >= 4 && excluded_work_lo > 0 && examined_spans == 0`, returning
      `Status::NotJudged` (exit `3`) otherwise (partial-decoy policy left for user decision).
    - **Iterative payee fold & post-fold coinbase output cap (B1 / TDR 05 §3 / ADR-0007):**
      `fed_sidecar::fold` (`payee::fold_exactly` written out), `hashbridge-node`
      `payout_distribution::append_window_distribution`, and
      `tools/pyledger/pyledger.py::payout_lists` now iteratively fold payee-only scripts
      (`amount < dust_sats` or `remaining > max_outputs`) until no foldable payee remains
      (maintained incrementally in `O(log N)` per fold because folding conserves total
      weight, followed by one exact proportional split), and then cap any remaining post-fold
      fallback outputs to `limits.max_outputs` by dropping the smallest `(amount, script)`
      outputs and redistributing proportionally. Pinned by 3 new vectors in
      `fixtures/v1/payout-lists.json` (63 payee-list windows total, including the 501-output
      adversarial fold chain). Supersedes `docs/03 - Reference Schemas.md:22` ("fallbacks
      never fold"; awaiting spec fold-in per repository convention). Final weight-loss policy
      and B3/B5/W6 designs were left open in ADR-0007 (decided since: amendment 61).
    - **Node public-read vs admin API split (R3 / E1):** `p2poolv2_api` serves read-only
      audit routes (`/health`, `/chain_info`, `/shares`, `/candidates`, `/share`, `/dag`,
      `/share_headers`) without admin Basic auth while keeping `/metrics`, `/peers`, and
      `/blocked_ips` behind Basic auth. `scripts/hub-up.sh` pins the updated node commit,
      provisions a dedicated wallet-less `hbnode` bitcoind RPC user with
      `rpcwhitelistdefault=0` on federated installs only (E2), redacts secrets from upgrade
      hints (R5, partial), guards `--chain mainnet --first-node` against stale genesis
      timestamps (B8), and sets `min_difficulty = 1.0` on mainnet without lowering
      `start_difficulty` (B12, partial).
    - **Hub & ops hardening:** `hb-hub` handles Unix `SIGTERM` cleanly (E3, partial), guards
      upstream share/JDS summation against `u64` overflow and bounds pool rejection
      keys/lengths (B11, partial), emits `hb_owed_sats` unconditionally (B11, partial),
      refuses `web/app.js` `nsec` login outside secure contexts (B14), fixes Docker backup
      permissions (E4), and gates `.github/workflows/release.yml` builds on a `bash`
      `test-gate` job (`rustup component add rustfmt clippy` + `fmt`/`clippy`/`test`, P2).
      Node reliability items B2, B4, B5 (pre-store future-time & invalid-parent guards), B6
      (partial: buffer divisor 14 + ALERT), and B7 (node submitblock retries + `"duplicate"`
      handling; hub submit path open) are tracked in `hashbridge-node`.
57. **Off-lock `ChainBackend` (B13), persistent hub block retry (B7), and replacement-safe
    wallet recovery (Q1–Q8, ADR-0010).** All runtime `ChainBackend` RPCs (tip, templates,
    block submission, Core wallet signing/broadcast/follow/bump/watch, and SV2 declarations)
    run off `Arc<Mutex<Engine>>` via `stratum::run_driver`, `stratum::run_upstream_driver`,
    `stratum::run_block_submitter`, `core_wallet::run`, and `sv2_upstream`. `pending_blocks`
    is capped at 32, deduplicated per `prev_hash`, and limited to 4 concurrent blocking retry
    tasks (in-memory only; see ADR-0010 for the open Invariant 3 trade-off on block-level
    shares). Both Core (`bitcoind.rs`, `core_wallet.rs`, `engine.rs`) and BDK (`wallet.rs`)
    inspect confirmed conflicting transactions before re-crediting: external paying
    replacements (e.g. `bitcoin-cli bumpfee`) are recorded as the payment without double-pay,
    and non-paying conflicts wait `PAYMENT_FINALITY` (6 confirmations) before atomic re-credit.
    `scripts/regtest-faults.sh` verifies five real Bitcoin Core 28.1 fault scenarios (reorg
    with `-walletbroadcast=0`, non-paying conflict + re-credit, mempool eviction, SQLite
    backup restore, and external `bumpfee`).
60. **Bitcoin Core 31.2 everywhere (E6).** `docker/bitcoind.Dockerfile`, `docker-compose.yml`, the
    lab, CI and the real-node scripts move from 28.1 to 31.2, the release
    `docker/bitcoin-node.Dockerfile` already used, with the same `SHA256SUMS` pin beside the builder
    signatures. The hub needed no change. Checked on regtest against 28.1:
    - The same: the binaries' layout; `fundrawtransaction`'s "maximum weight" refusal, which starts a
      coin merge (amendment 45), and its "Insufficient funds"; the fee-bump RPC sequence
      (`scripts/core-rbf-check.sh`, amendment 47); `rpcwhitelist` with `rpcwhitelistdefault=0` (403
      for what `hbnode` is not given); `getblocktemplate`'s fields; and `blockmaxweight=3900000`, under
      which a full mempool gave both a 3.87M WU block, 130k WU short of the limit.
    - `minrelaytxfee` and `incrementalrelayfee` default to 0.1 sat/vB, from 1. The hub's bumps still
      pay 1 sat/vB of their own size more, above what 31.2 asks and what older peers do.
    - Mempool limits are by cluster (64 transactions, 101 kvB).
    - The wallet takes about twice as long to write to disk: 66 ms a new address against 31 ms on the
      disk measured, and no different on tmpfs. After a transaction paying 2,000 of the wallet's own
      addresses its next call waited 34 s against 16 s, inside the hub's 120 s RPC timeout.
      `scripts/regtest-faults.sh` and `FRAGMENTED=1 scripts/regtest-smoke.sh` waited fixed times that
      this outran, and now wait for the hub to have settled.
    - A 28.1 data directory and wallet open in 31.2 as they are.
61. **The share chain's rules, frozen (Phase 1: W6, B1, B6 and the `max_uncles` parameter; ADR-0007
    accepted).** The node's half is in `hashbridge-node`.
    - **Rulesets.** `networks/<chain>.toml` gains `ruleset_version` and `max_uncles`, and
      `federation_id` commits both. Ruleset 2 is 16 payees and up to 3 uncles. A file with neither key is
      ruleset 1 (256 payees, 3 uncles) and keeps the `federation_id` it had; a file with one of them, or
      that spells out ruleset 1, is refused, so that no chain has two ids. The genesis hash commits
      neither, so a ruleset-2 chain needs a new genesis. Live public Testnet4 now runs ruleset 2
      (`networks/testnet4.toml`), which `hub-up.sh --chain testnet4` and `join.sh` take by default;
      the retired ruleset-1 chain is preserved in `networks/legacy/testnet4-v1.toml` for historical
      verification and audits, and `hub-up.sh` still refuses any ruleset-2 file carrying that retired
      genesis hash, as it does a `--params` or `.env` that disagrees with the install's
      `config/network.toml`. `new-network.sh --max-uncles` and `hub-up.sh` hand the ruleset to the
      node's build.
    - **What the node was built with.** The node's `GET /health` may name its `ruleset_version`,
      `max_payees` and `max_uncles`. The hub holds each one present to its parameter file
      (`network::BuiltRules`), and leaves a node that differs as it leaves one on a lost fork:
      `node_rules` in `/health`, `hb_node_other_rules`. A node that names none is mined on, with a
      warning in the log on a ruleset-2 chain.
    - **The auditor's rules.** `[rules] network_file` must be for the chain audited and hold rules this
      build has. Without one, a hub whose published `/network` keeps another ruleset than the build's is
      not audited (an error that asks for the file), rather than judged by the wrong limits.
    - **W6.** `max_payees = 16` in `fed_sidecar::payee::Limits`, the lists the hub derives, the shares it
      reads from its node (one with more payees or uncles than its chain allows is unreadable, as a list
      the node refuses is) and rule 6's cutoff; hub and auditor take the limits from their parameter
      file. A window's scripts are interned (`intern.rs`: `ScriptId(u32)`, with a 128-bit key that sorts
      as the address does), and the fold runs on dense arrays (`fold.rs`), over four threads when the
      window is large. The rule written out plainly stays as `payee::fold_exactly`, and random and
      saturated windows are held to it.
      A full hostile window of 7.74 million entries is attributed in
      0.90 s at p99 and 0.94 s at worst, on 4 CPUs and 8 GiB, against a gate of 1.5 s and 2 s; ADR-0007 §5
      has the cases, and the one series that a busy machine put over the gate.
    - **B1.** The payout rule is unchanged: the 63 windows of `payout-lists.json` are as they were. When
      the cap drops a hub's own output, `through_hub` is now 0. Before, `attribute` alone gave such a hub
      a part of any other hub's surviving output that its own list named. No debt was ever booked by it,
      because hub and auditor read only blocks whose coinbase pays the hub. New vectors: 21 windows, 20
      derived lists and 4 list checks under ruleset 2, and `attributions`, eight cases of what a window
      gives one hub: six of a window of 501 hubs, and two of a hub whose share leaves its own script no
      weight. Such a hub has no output because it kept nothing, not because the cap dropped it, and the
      whole block still came through it; `pyledger` took the two for the same thing and gave 0. `/metrics` has `hb_window_{scripts,weight}`, `hb_window_folded_*` and
      `hb_window_dropped_*` for the last window that paid the hub.
    - **B6.** A node that says `unresolvable_heavier_fork`, in `GET /health` or an IPC `Error`, is mined on
      no longer: standalone jobs, a declared fallback, an alert first in `/health` for as long as it lasts
      (neither the 24 h expiry nor the ten-alert limit applies), `node_fork` there,
      `hb_node_unresolvable_fork`, and federated blocks held rather than decided from that share chain.
      A decision made outside the engine's lock carries the view of the share chain it was made in
      (`Engine::node_view`), which ends when the hub leaves the node: a payout or a second decision from
      an ended view is not entered (`StaleView`), and the block is decided again. With `[sidecar]
      api_url` only `/health` ends the fork. Without it, only work does that is valid and commits a
      root the hub sent on a link made since the node last named the fork.
      The runbook in `operator.md` resyncs a second node beside the first (`HB_NODEDATA`).
    - **Fallbacks are on disk first.** If the row that opens or closes a declared fallback cannot be
      written, the hub stops before it issues the job, as for any other failed write.
    - **The share index is bounded.** The hub's and the auditor's (`ShareIndex::trim`) let go of shares,
      and the scripts only they named, once no window to come and no block still waiting needs them, and
      read them again if a block does. The hub gives up a block it still cannot attribute when its window
      is twice that deep, with an alert, until it restarts.
    - **Not covered.** `attribute_by_tip`, for a block that is no share, tries every tip around the block's
      time, each at the cost of an attribution, so its worst case is many times the figures above.
62. **Money paths and found blocks (Phase 2A: B9, Invariant 3, B11), schema 16.**
    - **The payment anchor (B9).** Each distribution spends the output of `ANCHOR_SATS` (1,000) at the
      wallet's `Internal, 0` address and makes it again at output 0, whichever wallet pays (Bitcoin
      Core's, BDK's, a watch-only one's PSBTs). Two databases that both think they owe a miner build
      payments that spend one coin, and one of them can confirm. So one distribution is in flight at a time;
      `max_outputs_per_tx` a block, where up to 24 chained transactions a round were. The first anchor
      (`anchor_init`) pays nobody outside the wallet and is final (6 blocks) before anything is
      distributed; a wallet whose anchor address was used before, under a database that holds no anchor,
      freezes instead. An output is the anchor only by its lineage: the first one's, or one made by a recorded
      or adopted distribution that spent the anchor before it. A deposit of 1,000 sats to the address is not one,
      however new, and two chains of anchors in one wallet are left for the operator: `reconcile` looks for a
      second live end each time, also when it knows the first. One named in `--ignore-operator-spend` is
      journaled as `ignored_spend`, apart from what was adopted (`operator_spend`), and begins no chain in any
      later run either. Bumps keep it, merges and sweeps leave it alone, and it is no miner's payout: neither
      rule 5 nor `distribution_outputs` counts it.
    - **The spends are read first.** At start, and once a block (by hash, so after a reorganisation to a block as
      high too), the wallet's spends since the last height reconciled are held to the database, every coin asked
      about, before that height moves, and in a wallet with nothing in it yet too. Until the wallet has been read the hub gives out no job, for as long as that takes, whether or not it
      has snapshots or money; for its relays it waits 30 s. One it does not know, or an anchor spent by one, freezes payments,
      and snapshots and jobs too, so that a restored hub does not sign a number twice; so does a node or relay
      that holds a later snapshot of the hub's than its database. A distribution that a transaction the
      database never recorded has replaced is **no longer** credited back after 6 blocks (amendments 45 and 47,
      B10/Q2), nor is an operator's `bumpfee` taken as the payment by itself: both freeze. A fee bump the hub
      wrote out as a PSBT, signed and sent by its signer without an answer, is the hub's own and settles the
      payment. Frozen, the hub sends, bumps, merges, sweeps and exports nothing, on either wallet; the state is read
      again before each. With the ledger frozen no job goes out by any way: a job set the pool takes after the
      freeze, a standby pool's first, and a miner account's, SV2 or SV1, are dropped, and the set declared again
      once it opens.
      A coin merge no longer in the wallet or the mempool is waited for, and its coins kept, until its inputs
      are seen spent for good: closed when what spent them is known not to be a payment, frozen when it is an
      unknown spend of the anchor's, and left open with one alert when the node cannot say.
    - **`spend_journal`** has a hash-chained row for each transaction before it leaves (kind, first and
      current txid, the anchor in and out, the SHA-256 of what was signed) and `spend_allocations` whom it
      settles. `[wallet] witness_file` appends the same to a file elsewhere. `hb-hub reconcile` (`--dry-run`,
      `--adopt`, `--void-conflicted`, `--ignore-operator-spend`, `--snapshot-seq`) accounts for the rest. It
      adopts what is 6 blocks deep, voids a payment only when no transaction made for it can confirm (each
      judged by its own inputs, a PSBT still out included), and takes a witness line only if each miner's amount
      is what its script was paid, the line is as the hub wrote it (its journal digest), and no script in it is one
      the database knows as another miner's. Miners who share an output each have their own row of it, under the
      output's real index: `distribution_outputs.vout` keeps a share number above bit 17, which nothing outside
      the store sees. A transaction the
      wallet keeps though one 6 blocks deep spent its coins, as a rival fee bump, needs no accounting for. A dry run opens the
      database read-only and a copy of the wallet's state.
    - **Rule 5: an obligation settled twice.** `GET /miner/:miner`'s payouts each list `obligations`
      (`{path, id, sats}`). An id is `tagged_hash("hashbridge/obligation/1", npub || path || settled_before)`,
      what the account had been paid before it, so a hub that pays from an older total names the same one. Two
      transactions the chain has with one id fail rule 5, with evidence (cheat `double_settle`). A payment
      adopted in place of one it displaced takes that one's id, and the displaced one no longer counts in what
      the account had been paid, for the payments after it too. The rule rests on what the hub lists of
      itself, so a miner paid over what is due is told so in a note in any case: over is no failure, a day
      in its grace being paid early.
    - **Blocks found are durable (Invariant 3).** ADR-0010 §3: accounting keeps its order, the block's
      `pending_blocks` row is in the receipt's transaction, nothing is evicted, downstream waits at most
      500 ms, restarts go on from the table, a stale share's block is still submitted, and a failed write sends
      the block anyway. A block whose bytes the database does not give is kept, alerted and read again: nothing goes
      downstream for it before its `submitblock`. `[storage] min_free_mib` (256) stops new jobs on a nearly full disk.
    - **Arrangement 1 is off on mainnet (B11)** unless `[upstream] allow_operator_fpps = true` with
      `max_unsettled_sats`; `[upstream]` with neither that nor `allow_miner_accounts` is refused there. The terms
      format has no way to say only `[2]`, so the terms go on naming both; `/hub`'s
      `upstream.exposure.operator_fpps` says which is offered.
    - **Limits on what the hub may owe.** With `max_unsettled_sats` set, unsettled receipted work is valued at 5/4
      of the last 7 settled days' highest rate, or `reserve_rate_cap_sats_per_eh`. Before a day is settled it is
      the higher of the newest upstream job's and the hub's own template's, at the block's subsidy where a job names
      no reward (SV1), and an SV1 job does not replace the price of the hub's own template; work with nothing to
      value it by is refused, never taken for free. The hub signs no
      upstream receipt past the limit, past what its wallet can spend beside what it owes and `fee_reserve_sats`, while its pools are short by more than
      `max_realized_shortfall_sats`, or while they accept under 95% of 24 h's work. The stop is an outage in
      `/upstream/outages`, so rules 9 and 10 treat it as one, and routes to the federation at once. It ends under
      80% of the limits. A share waiting for a pool's answer counts neither as sent nor as accepted until it is
      answered or times out, and shares accepted before the count began, or before `upstream-reset`, are left out.
      Only what the wallet can spend now backs receipts: a reward credited and not spendable yet does not,
      nor does one that has matured and is not split between its miners yet. A cold sweep leaves those, the open
      FPPS reserve and `fee_reserve_sats` behind, as well as what is owed, and `cold_keep_sats`, all whole: its fee
      comes out of what is swept, and its bump is not made if what is owed would pay for it. The sweep is recorded
      and taken from what backs receipts under one hold of the lock, and so is a fee bump, with the check of what is
      owed. What was recorded and the wallet does not show, as a bump its external signer has yet to sign, is taken
      off at each reading of the wallet, after a restart too, until one of the payment's transactions confirms. A miner whose
      shares meet the pool's target too seldom for their work is refused the path; `hb-hub upstream-reset` undoes it.
      Without `max_unsettled_sats` none of this stops anything, off mainnet.
    - **Metrics.** `hb_wallet_total_sats` and `hb_wallet_spendable_sats` for Bitcoin Core's wallet as for BDK's,
      the second without the anchor on both;
      `hb_payments_frozen`, `hb_ledger_frozen`, `hb_fpps_open_reserve_sats`, `hb_fpps_realized_shortfall_sats`,
      `hb_upstream_exposure_stopped` and others.
    - **On real Bitcoin Core 31.2** `scripts/regtest-faults.sh` restores databases from before a payment sent, one
      evicted, one signed elsewhere and one bumped, and reorganises one away, on all three wallets: the miner has
      exactly what the auditor says is due, or payments are frozen.
    - **Refusals at open.** A database of a newer schema is refused before any statement that could change it.
      Bitcoin Core's amounts are read from their decimal text, not through a float.
    - **Not covered.** A hub restored from a backup whose wallet shows nothing since, with no relay or node to ask,
      signs snapshot numbers again.

63. **Phase 2B (B12, ADR-0008, ADR-0009, Rule 7, V6 and P2), schema 18.**
    - Fresh ledgers advance the Q64.64 decay by work. Each path carries the remainder
      modulo `ledger.q_work` (default 67,108,864) and counts whole quanta.
      The default v2 `alpha_fp` is 2^64 − 2^38 for a window of about 2^68 hashes.
      Signed terms pin both values. The pair must support the weight at the
      maximum Stratum difficulty after compact rounding. Rule 7 fails on disjoint
      work and score bounds within and across generations. It also checks decay
      across quanta and signed rescales. Ascending set bits select repeated
      squares of alpha, with a new calculation across a rescale. Existing ledgers
      without clock state continue with legacy scoring. FPPS uses raw receipt weights.
      The donation-aware header already uses version 2. Its extended encoding appends
      scoring version 2 and four little-endian u128 values (see SnapshotHeader).
      Legacy encodings and hb-auto-1 remain in the cross-language vectors.
    - Both ingress protocols enforce chain floors, share and connection budgets and
      one-hour learned reconnect difficulty. Disk and daily receipt budgets pause work.
      A zero daily cap derives the budget from free disk. For active signed Nostr bindings,
      the first accepted share pins the daily miner and account split. Schema 18
      preserves version 17 routing totals and separates address-only workers by
      declared split. V2 share retention uses elapsed time (24 h by default).
      Legacy retention caps its additional window depth at 131,072 rows per path.
      Only a job sent on a path reserves
      its work. Daily totals and receipt counts commit with shares. Reservations expire
      at refresh or disconnect. Automatic splits use day t−2 if final at midnight.
      Rule 10 treats one quantum beyond the daily 200 bps or monthly 50 bps limit
      as inconclusive. Larger deviations fail.
    - Rule 2 supports live lower bounds, timestamped ranges and drained exact counts.
      Rule 7 replaces amendment 55's four-interval heuristic with conservative bounds
      on fallback, undersampled and judged work. With judged work, up to 2% unverified
      can pass with a note. Inconclusive coverage is graded by severity.
    - Federated TLS installations expose five read-only node endpoints by default.
      Signed releases gate builds on verification of the exact tag and its tests.

64. **The node link: blocks that outlive it, and refusals that do not end it (P-H1, N-H5, N-H6), schema 19.**
    The node IPC stays version 3 and `fixtures/node-ipc-v3.txt` is unchanged: what is new is optional fields and
    reserved starts of texts there were already, which an older peer passes over or treats as it always did.
    - **A hub-share is kept until the node decides it.** It is written to `node_submits` with its `hub_shares` row
      (`accepted` NULL) before the miner is answered, a block's durably. A lost link used to reject every
      unanswered share, blocks too; they are now sent again on the next link and after a restart, blocks
      first and at most 100 at a time with up to 16 blocks more, for 10 minutes, and given up as `node lost` after 15: rejected if none was
      ever sent to a node, undecided if one may have it. The node binds each
      job to the extranonce it was sent with, so it knows them on another link. A block wakes the link at
      once. How often each was sent is kept in its row (`node_submits.sends`), counted once the link has
      written its whole frame: one that was never sent goes out however late the link is back, also when a
      link took it and was lost before it was written, and is given up only after a day. The node may
      have one that a link took, counted or not, so `duplicate share` or no answer leaves that one undecided. No more than 256 are in flight, the last 16 for blocks, and a node that leaves one unanswered
      for 90 s is linked again, whatever work it goes on sending. ADR-0010 §3 point 6 has what this does not cover.
    - **What schema 18 left unanswered** is taken up at the upgrade: a hub-share it closed as `no answer from the node
      before a restart`, or as `node lost: …` when the link dropped, is undecided, for the share chain to decide, and a `pool_shares` row still pending or
      submitted whose block is not in `sv1_submits` is `unconfirmed` (`hub-restart`).
    - **A block on an SV2 custom job** goes to `bitcoind`, then as `PushSolution` to the JDS and as a share to the pool,
      also when the hub's database has failed, on the operator's link and on a miner's own account (amendment
      53): from memory, credited to nobody and with no row for the pool's verdict. The session's queue keeps 64
      places that ordinary shares cannot take. With those full too, a block's messages are held and go first
      as soon as there is room, its share also when its `PushSolution` went before it, and no job set is
      declared meanwhile. A job set there is no room for is built again a second later: the session does not end,
      it is no outage, and shares on the job before are not stale for a tip the pool was never told of. What is
      queued, the declaration and the new tip are handed over and in force in one hold of the engine's lock.
    - **A block for an SV1 pool** is in `sv1_submits` beside its `pool_shares` row, and a full queue on the hub's
      side no longer drops it. So is one on a miner's own pool account (amendment 53), by `account_id`, `epoch`
      and session, also one credited to nobody; it goes to that account's session and never to the
      operator's, from memory if the database fails. It is sent again until the pool answers, the session ends or
      a job of that session cleans its own: each session counts those, whatever jobs the hub still holds,
      whatever another lane's pool sends, and also when the hub issues no job for it (its database failed, or
      the job is behind its tip). One waiting to be sent again by then is dropped as `job-cleaned`; one not
      sent yet still goes once, and one the pool has waits for its verdict. A verdict on a share of a miner's
      own account only updates the `account_pool_shares` row that came with its receipt: a share whose batch was
      not committed has neither.
    - **`SubmitResult` without a verdict.** A `reason` that starts with `pending:`, or `duplicate share` for a share
      sent before, or `job not found` (a node that restarted, and may have the share from before), or
      `job share limit reached` (an older node, which says so of shares it may have too), leaves
      the hub-share undecided and not sent again. The block watcher decides it from the
      share chain, by the Bitcoin header hash: accepted once the chain has the share, itself or as an uncle, and
      rejected once the chain is a window's depth past it and every Bitcoin block up to then is read and decided. An undecided share counts for where the watcher starts to
      read blocks, since one may pay it already. Retention (`hub_share_days`) leaves it, its proof and its
      snapshot until it is decided, with an alert a day while one is past its time; those an older build left
      without an answer are undecided too. It reads those with a verdict only (the partial index
      `hub_shares_prune_idx`), 50 at a time, however many are kept. Without `[sidecar] api_url` it stays undecided.
    - **`Welcome` names the network** as the node's Bitcoin library does: `main`, `bitcoin` and `mainnet` are one, and
      `test` is `testnet` (testnet3, never testnet4).
    - **`Welcome` names the node's rules** (`ruleset_version`, `max_payees`, both optional). Other than the parameter
      file's, the link is refused before any root is sent: `node_rules` in `/health`, as when the node's own
      `/health` says so (amendment 61), one alert however often the hub tries, standalone jobs meanwhile.
    - **`Error` that starts with `root_refused:`** refuses one `SetRoot`; the link and the node's last root stay. The hub
      names the same root again at each refresh and freezes another only every 10 minutes or on a new link, so
      that refusals neither burn snapshot numbers nor push the root in use out of the 32 it knows. Each reason
      is alerted once. A refusal counts once, for the request it answers. The snapshots of those 32 roots, and of
      the one refused, are kept from retention, and a root named again goes with the list it was frozen with,
      made again from the database: with no list, no root is sent, and no work is served on a snapshot that is
      gone. The third refusal in a row is a declared fallback (`node_root_refused` in `/health`,
      `hb_node_root_refused`), which the first work on a root named since ends. Federated blocks are still paid
      meanwhile: the node's share chain is the federation's.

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
