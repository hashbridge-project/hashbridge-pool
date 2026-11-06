# Changelog

Versions follow [RELEASING.md](RELEASING.md). Nothing has been released yet: there are
no published binaries or images, and no version here has been reviewed for real funds.

## Unreleased

### Added

- **Launch parameters.** `networks/<chain>.toml`, `[network] params_file`, `GET /network`, a federation
  id, and `scripts/new-network.sh` to start a chain at a time of its own. A hub refuses a node on
  another share chain, and an auditor a hub on another federation.
- **A BDK wallet.** `[wallet] descriptor_file` and `hb-hub new-wallet`: the hub's funds in a wallet of
  its own, paid out one transaction at a time, recorded before it is sent, with a sweep of what is not
  owed to a cold address.
- **Cheaper audits.** `POST /hubshares/proofs`, and `[rules] state_file` so that a run reads only new
  blocks and proofs.
- **Nostr relays.** A hub publishes its announcement, snapshot headers, rescales, terms and
  key rotations to `[identity] relays`, and takes payout bindings from them. The auditor compares
  headers against `[sources] relays` (rule 3) and publishes evidence there. `hb-miner init`
  publishes bindings to the hub's relays and `--relay`.
- **Hub key rotation (kind 1382).** `hb-hub rotate-key`, `GET /key/rotations`, audits that follow
  the chain from any key they know, and a stop when relays hold a rotation the hub hides. Database
  schema 8.
- **Esplora for auditors.** `[sources.esplora]`, for a miner who runs no node, with each block
  checked against its hash, proof of work and merkle root.
- **Running a hub.** `scripts/hub-up.sh`, Compose profiles `hub`, `federation`, `relay` and `tls`,
  Prometheus rules and a Grafana board. Operator and miner guides, a NIP draft and an OpenAPI
  reference.
- `hb_share_rejections_total{reason}`: rejected shares by why, where only a total was counted before,
  and an invalid share is logged with what was wrong.
- `scripts/hub-up.sh` asks for each choice when run with no arguments on a terminal (or `--wizard`),
  and prints the command that makes the same hub. New options: `--share-interval`, `--receipt-days`,
  `--private-farm` (60 s shares and 3 days of receipts, for a hub whose miners are all its
  operator's) and `--prune`. A share interval of 0 is refused by the hub's config check.
- `GET /federation/fallbacks`: each stretch a federated hub mined standalone, and the snapshots its
  standalone jobs paid. Database schema 10.
- `lab/two-hubs`: two hubs on two Bitcoin nodes and two HashBridge nodes, for testing the federation
  itself. The node takes `HASHBRIDGE_SHARE_FLOOR_BITS` at build time for such test networks.

### Changed

- Hub-shares live in the database, not in memory, and are pruned after `[storage] hub_share_days`.
  An auditor starts there.
- A window payout writes one ledger entry per account per block, not one per snapshot, and a hub splits
  a block a little at a time without holding the engine's lock. In the two-hub lab a hub's memory went
  from 800 MB to under 60 MB and its database from 868 MB to 80 MB over a comparable run.

### Fixed

- A hub restarted on a pruned node stopped paying federated blocks: its block watcher read every
  block from the first hub-share, which the node no longer held. It now resumes where it had
  settled every block, and skips what the node has pruned with an alert. The upstream payment scan
  does the same, and the BDK wallet says when the node has pruned blocks it still needs.
- The disk the docs gave for a hub, 60 GB, covers a pruned node and a hub of a few hundred workers;
  the database grows with the share rate, about 1.4 TB for 25,000 workers at the defaults. The
  operator guide's Sizing now works that case through.
- An honest hub whose node was gone long enough failed rule 7: the work it credited while mining
  standalone had no share chain to show hub-shares on. Rule 7 now leaves out the snapshots the hub says
  its standalone jobs paid, and fails a hub whose hub-shares on the share chain commit one of them.
- An upstream audit that read while the hub's retention ran failed rule 3 on snapshots the hub had
  listed and then deleted, as its retention may. Those are now left out and counted.
- A block decided at maturity on a share chain branch that later lost kept what it was paid by that
  branch, so an auditor reading the chain that won could find a miner short (rule 5). The hub now
  decides paid blocks again when the chain changes under them, and corrects what they credited.
- A distribution through Bitcoin Core's wallet that the node lost, killed before relaying it, stayed
  unpaid until Core resent it by itself 12 to 36 hours later, while the ledger counted it paid and rule 5
  failed. The hub now sends each one again at every block until a block has it, and alerts one still
  unconfirmed after an hour or replaced.
- A hub on Bitcoin Core's wallet that died after `sendmany` and before writing the distribution, or
  lost `sendmany`'s reply, would have paid those balances a second time. Core now signs a distribution
  without sending it, and the hub records it with its ledger entries before it sends it. Database
  schema 9.
- With the BDK wallet, a distribution's transaction and its ledger entries were two writes: a crash
  between them would have sent the transaction with the balances still owed, and paid them again. A
  distribution the hub could not write was sent anyway. They are now one write, and what is not
  written is not sent. A hub whose database has failed pays no distribution.
- A block that paid the hub with no share on the chain and no tip explaining it, one built on a
  branch that lost, was credited to nobody. It now goes to the hub's latest share before it, and
  rule 5 covers it.
- A block whose share later left the chain was paid from what the hub saw when it was found, which an
  auditor reading the chain later could not reproduce. The hub now decides at maturity.
- A standalone block that lost a race after its node accepted it was paid for at maturity all the same,
  out of what the hub owed others. It now pays nothing, and the hub says so.
- Retention no longer stalls a busy hub. The hourly job scanned all of `shares` under the engine's lock,
  which held every miner up for 22 s at 10 million rows, and a prune would have held it for seconds
  per batch. Under the load test's 110 shares/s, deleting 363,837 shares and 112 snapshots now leaves
  the worst submit at 136 ms.
- A hub joining a federation left its miners on a stale job, earning receipts for work that could
  never be a block, until its node finished syncing. It now mines standalone until the node has work.
- `GET /hub` said `"mode": "standalone"` for a hub mining through a HashBridge node.
- A hash meeting the Bitcoin target but not the share chain's was dropped on node jobs, losing the
  block on chains whose difficulty trails the share floor. It now goes to the node, which submits it.
- `lab/fed-up.sh` wrote a node config the current node refuses.
- A block that was no share, found by this hub or another, failed rule 3 on every hub it paid, and
  those hubs could not credit it. Hub and auditor now find the tip its coinbase paid, and a coinbase
  no window explains still fails.
- A hub whose TCP link to its node died silently kept sending shares into it, with its miners earning
  receipts, for up to half an hour. A node that says nothing for three refreshes is now treated as gone.
- A share chain reorganisation deeper than 10 shares left holes in a running hub's index, and it
  stopped crediting federated blocks until restarted. A sync now reaches down until the chain joins.
- A frame split across packets lost the hub its place in its node's stream, so the link dropped and
  reconnected under any real latency. Frames are now read on their own task.
- Rule 7 skipped refused hub-shares on snapshots with nothing on the chain, and read only the first
  page of `/hubshares`, and so failed an honest hub whose hashrate far outran the share chain.
- `hb_path_blocks_total{path="federation"}` was always 0, and `hb_blocks_found_total` missed blocks found
  through a node.
- A miner on its address could not open its page in the web UI, whose form took only an npub. It takes
  either now, with a `#/miner/<address>` link, and the Audit page's `auditor.toml` is a working one.

## 0.1, 2026-10 to 2026-11

The work before this changelog: the hub, auditor rules 1 to 10, the HashBridge node link, the
upstream path over Stratum V2 Job Declaration, `split=` and `split=auto`, FPPS, the miner web UI and
the lab. See `docs/implementation-status.md`.
