# Miner lab (private signet)

A HashBridge hub on a private signet that any Stratum V1 miner can point at:
Bitaxe, Antminer, Whatsminer, or `hb-miner` on a CPU. Everything runs in Docker:

- `bitcoind`: Bitcoin Core 28.1, official binaries verified against `SHA256SUMS`.
  Private signet with `signetchallenge=51`: anyone can mine, no signet signature,
  difficulty starts at signet's minimum and retargets every 2,016 blocks.
- `hub`: `hb-hub` in standalone mode. Stratum, signed receipts, a snapshot per job
  committed in the coinbase (`OP_RETURN "HBR1"...`), API, miner web UI, and mode A
  payouts from the node's `hub` wallet.

On its own, every block pays the hub, which splits it by the committed snapshot once
it is 100 blocks deep. With the HashBridge nodes below, the hub mines on a share chain
and coinbases pay miners directly. `two-hubs/` runs a federation of two hubs.

## Bring it up

```bash
lab/up.sh 192.168.1.50
```

The first run generates the RPC credentials (`lab/.env`), the hub key
(`lab/config/hub.nsec`), the `hub` wallet and `lab/config/hub.toml`. Later runs
reuse them. To reset the chain and the hub completely:

```bash
cd lab && docker compose down -v && rm -rf .env config testminer
```

## Ports

| Port | What |
| --- | --- |
| 3333 | Stratum for ASICs; vardiff starts at 1024 (min 16), aiming for one share per 15 s |
| 3334 | Stratum for CPU miners; starts at 1/4096 |
| 8080 | Hub API (`/hub`, `/health`, `/metrics`), miner web UI at `/ui/` |

## Point a miner at it

The username is the miner's payout address, and that is the whole setup
(ADR-006 §6): there is no app, key or binding step.

1. **Get a payout address.** It must be a signet/testnet bech32 address (`tb1...`).
   Get one from the lab node:
   ```bash
   cd lab && P=$(grep ^RPCPASS= .env | cut -d"'" -f2)
   ```
   ```bash
   docker compose exec -T bitcoind bitcoin-cli -conf=/etc/bitcoin/bitcoin.conf -rpcuser=hb -rpcpassword="$P" -named createwallet wallet_name=bitaxe load_on_startup=true
   ```
   ```bash
   docker compose exec -T bitcoind bitcoin-cli -conf=/etc/bitcoin/bitcoin.conf -rpcuser=hb -rpcpassword="$P" -rpcwallet=bitaxe getnewaddress bitaxe bech32
   ```
   A `bech32` address (`tb1q...`) is 42 characters. A taproot one (`tb1p...`)
   works too, but with a worker name it is as long as a full `npub1...`
   username, which some firmware truncates.
2. **Configure the miner** (AxeOS → Settings, or the ASIC's pool page):
   - URL `<lab-host>`, port `3333` (e.g. `192.168.1.50`; AxeOS takes host and port separately; elsewhere use `stratum+tcp://<lab-host>:3333`)
   - User `<tb1 address>.rig`. The address is both the miner's identity and where
     it is paid; `.rig` names the worker. The hub binds the address the first time
     the miner authorizes, at the hub's donation rate.
   - Password `x`. Port 3333 serves the federation path only, so
     `path=federation`, `split=0` and `split=auto` are accepted too (and `d=` is
     ignored); `path=upstream`, `split=<n>` above 0 and `upstream=` are refused.
     A hub port with `path = "split"` in `hub.toml` (TDR 06 step 2) serves both
     paths and takes `split=<0..100>` (the upstream percent), `split=auto`,
     `path=federation`, `path=upstream` or `x` (its `[split] default`); it moves
     each worker between the paths so that the day's accepted work follows its
     split, and its upstream jobs pay the hub (solo) until the SV2 link. Every
     worker on one connection needs the same split.
3. **Watch it work:**
   - `curl -s <lab-host>:8080/metrics`: shares accepted, receipts issued (should
     match), blocks found.
   - `curl -s <lab-host>:8080/miner/<tb1 address>`: workers, receipts, balance
     and payouts. An address miner's page is public, since its address is on the
     chain anyway.
   - `docker compose logs -f hub`

### Optional: an npub identity

For privacy, a short alias username, your own donation rate, or one identity
across payout address changes, bind the address to a Nostr key instead and
mine as the alias:

```bash
mkdir -p bitaxe && chmod 777 bitaxe && docker run --rm --network host -v "$PWD/bitaxe:/m" hashbridge:0.1 hb-miner init --hub-api http://127.0.0.1:8080 --payout-address <tb1 address> --alias bitaxe-1 --key-file /m/miner.nsec --worker rig
```

Keep `bitaxe/miner.nsec`: it is the miner's identity and signs its audits. Then
use User `bitaxe-1.rig` (the alias form: a full `npub1...` username is 63+
characters, which some firmware truncates). The web UI at
`http://<lab-host>:8080/ui/` logs in with the nsec (kept in the browser's
memory only) to show workers, receipts, balance and audit checks; an npub
miner's page needs that login. An npub miner without a binding is still
credited and receipted, but nothing is paid until it binds.

## What to expect

- **Every ASIC share is a block at first.** Signet starts at difficulty ~0.001, far
  below the ASIC port's share difficulty, so each accepted share also gets submitted
  as a block. That gives roughly four blocks a minute per miner. Difficulty retargets every 2,016 blocks.
- **Stale blocks are normal.** Two shares on the same parent: the second gets
  `inconclusive` from Core. It is counted as stale; the share is still credited.
- **Payouts** begin after 100 confirmations. The hub pays each bound miner's balance
  once it exceeds 100,000 sats, net of the 1% hub fee.

## Audit a miner

The auditor checks the hub using only the chain and the hub's signed responses.
It finds the hub's blocks by their coinbases, checks each committed root against
the snapshot header the hub serves, verifies the miner's receipts and Merkle
proofs, and compares what the chain paid the miner with what the committed
snapshots say was due (rules 1–7).

```bash
lab/audit.sh <tb1 address>
lab/audit.sh <npub or hex pubkey> <tb1 address or script hex> [donation_bps] [miner.nsec]
```

The first form is for a miner whose username is its address: the auditor derives
the miner's id from the address (`-` in place of the npub does the same). Pass
`donation_bps` if an npub binding set one; otherwise the hub's published rate is
used. With the nsec, failures also produce signed evidence events (`auditor
evidence`). `WATCH=60 lab/audit.sh ...` re-runs every minute. Exit code 2 means a
rule failed. "received" can exceed "due": due counts only blocks past maturity plus
6 blocks of grace, while the hub pays at maturity.

The lab has one node, so the auditor reads the same `bitcoind` the hub uses. A
real miner points `[sources.bitcoind]` at a node of their own.

## Federation (phase plan 0.2, ADR-006)

```bash
lab/fed-up.sh
```

This builds the HashBridge node, the P2Poolv2 v0.16.2 fork (ADR-006), from
`~/hashbridge-node` (`NODE_SRC` overrides it, `REBUILD=1` rebuilds the image)
and starts two nodes (profile `fed`) on the same signet node. Node B dials
node A by name, and each keeps its peer ID across restarts
(`fed/node-*.toml`, `node_key_file`). The fork runs its own sharechain in the
`node-a-6` and `node-b-6` volumes. Each share format change (4.1, then the
payee lists of TDR 05) started a new genesis; the older chains stay in
`node-a`/`node-b` and `node-a-2`/`node-b-2`, and `node-a-3`/`node-b-3` hold
the payee-list chain from before the hub capped session difficulty at the
share chain's (audit rule 7 flags that history). `node-a-4`/`node-b-4` hold
the chain the hub mined with its earlier database files, whose shares the
step 6 database cannot account for; the chain restarted from the same
genesis on 2026-11-01 with that database (`node-a-5`), and again with a
fresh hub database on 2026-11-02 (`node-a-6`). Stock P2Poolv2's chain from
lab 0.2 stays in the `p2pool-a` and `p2pool-b` volumes, unused.

| Node | JSON API |
| --- | --- |
| A | `http://<host>:46884` (`/chain_info`, `/shares`, `/share`, …) |
| B | `http://<host>:46885` |

The nodes have no stratum server (ADR-006 step 6): miners connect to the hub,
and the hub mines into node A over its IPC link.

To run the hub on the node's IPC link (ADR-006 steps 3 and 4), add to
`config/hub.toml` and restart the hub. Each hub-share then commits the
snapshot's payee list, so the federation's coinbases pay bound miners directly
(TDR 05), and `api_url` lets the hub credit what they did not pay:

```toml
[sidecar]
node_url = "p2pool-a:7070"
node_token = "<the contents of fed/hub-ipc-token>"
api_url = "p2pool-a:46884"
```

Node A listens for the hub on the compose network only (`[hub_ipc]` in
`fed/node-a.toml`). The hub serves its miners node A's work, commits its
ledger roots in node A's coinbases, and pays matured federated blocks from
node A's window. The older Stratum proxy (ADR-005, `stratum_url`) is gone
(ADR-006 step 6); a `hub.toml` that still sets it does not load.
The auditor rebuilds each paid block's window independently, payee lists,
dust fold and output cap included, and checks the coinbase against it
(rules 3, 5, 6 and 7). A miner audits the federated path with
`P2POOL_API=http://p2pool-a:46884 lab/audit.sh <npub|-> <address>` (add
`FROM_HEIGHT=<h>` to skip old blocks). In this lab start at `FROM_HEIGHT=13700`:
blocks below it pay hub-shares the node refused and later took as uncles,
whose snapshots the hub pruned before it learned to keep them (fixed on
2026-10-31), so rules 3 and 5 fail on that history.

Keep `FROM_HEIGHT` close to the tip. While the signet's difficulty is low enough
that most shares are blocks, every block pays the whole share chain (the window
is 120,960 shares), so the audit's memory grows with blocks times shares: from
11,000 blocks back it ran out of memory on the server's 16 GB, while 500 blocks
took 23 minutes. A hub moved to a new database file (the step 5 and step 6
deploys below) cannot account for the shares the old file sent, and the share
chain keeps paying them: every later block fails rule 3 ("pays the hub and
commits a root, but the hub does not account for it") and rule 5 ("paying
snapshot 4294967295 not served") until those shares leave the window. That is
the audit seeing what an operator who loses a database would cause; the other
rules still judge the new file's work.

## Two hubs on one federation

The lab above has two nodes but one hub. `two-hubs/` is the federation itself, on its own
private signet, separate from everything else here: two hubs, each with its own Bitcoin
Core and its own HashBridge node, the nodes peered over P2P and the Bitcoin nodes too, one
real NIP-01 relay (`nostr-rs-relay`), and five CPU miners on each hub, each mining as its own
address.

```bash
lab/two-hubs/up.sh
```

```bash
lab/two-hubs/audit.sh
```

```bash
lab/two-hubs/down.sh --wipe
```

`audit.sh` audits every miner against its own hub, Bitcoin node and HashBridge node, with
the relay, and prints a table. `ESPLORA=1` reads the chain through `esplora-shim.py`, which
serves this private chain over Esplora's API, in place of the Bitcoin node. `chaos.sh` runs
faults against the running federation: a node, a hub and a Bitcoin node killed, a partition
between the nodes, a hub's link to its node silently dropped, and latency with loss.

**CPU miners and the share floor.** A real share takes about 5e12 hashes, a month for these
ten threads, so `up.sh` builds the node with `HASHBRIDGE_SHARE_FLOOR_BITS=1e00f9ff` (difficulty
0.004, implementation-status amendment 25). That gives this network its own genesis hash, and
`up.sh` writes it a parameter file with a new start time (`scripts/new-network.sh`, amendment 26), so
ASERT runs as it would on a new real chain: at the floor until the chain catches up with its schedule,
which took about 15 minutes in the runs here, then holding about 10 s a share.

**Shares weigh little here.** On this signet the floor's integer difficulty is 3, so a share weighs
only 30 to 90 units and each list entry's rounding shows: miners get about 94% of a hub's shares
directly rather than 98%, each hub's output is about 5.8% of its shares rather than 1%, and the
project's 1% rounds to nothing, so the hubs pay it from their ledgers (amendment 31). Hub A sweeps
what it keeps to a cold address, so a large number lands there. No real miner would see this.

**What to expect.** Node preflight waits 300 s while a new signet's Bitcoin node says it is
syncing, so the hubs mine standalone for the first 5 minutes, then hub A moves to its node's
work. Node B holds work until the chain is current, the way a new operator joins, and hub B
follows. For the first hours Bitcoin's difficulty trails the share floor, so most blocks are no
shares, and hubs report them refused as "below the share chain target". They are still blocks,
paid by the window of the tip they were built on, whichever hub found them (amendment 24). Coinbase
maturity is 3 to 8 minutes on this chain, so a 5-minute partition can leave blocks that mature before
the share chain settles. The losing hub decides those again when its node takes the winning branch
(amendment 34) and alerts once with how many it corrected. While a hub's node is gone it mines
standalone and says which snapshots that was (`GET /federation/fallbacks`), which rule 7 leaves out.

**Verified on 2026-11-06**, on the build with amendments 32 to 34, from an empty chain with a start
time of its own. Every miner was audited after 30 minutes, then again after every fault in `chaos.sh`
and five minutes to settle:

| Audit | Miners | Rules | Due and received | Relay headers compared | Unexplained blocks |
| --- | --- | --- | --- | --- | --- |
| At 30 minutes | all ten | 1 to 7 pass, each | equal to the satoshi, each | 403 to 428 each, none differing | 0 |
| After the faults | all ten | 1 to 7 pass, each | equal to the satoshi, each | 1,532 to 1,691 each, none differing | 0 |

Both nodes agreed on the share chain's tip after each fault. Hub B, on the losing side of the
partition, decided 129 paid blocks again when node B took node A's branch, crediting 11,191,651,143
sats anew, and hub A, on the winning side, none. Hub B declared three fallbacks: its first minutes
before node B had work, the node kill, and the silent link. Hub A paid from a BDK wallet with a cold
sweep, and hub B through Bitcoin Core.

**What the runs of 2026-11-05 found.** On the build before, the same faults left b1 to b5 failing
rule 5. Two causes, measured block by block against the auditor's dues:

- A lost payout. Hub B sent a distribution two seconds before `chaos.sh` killed its Bitcoin node,
  which never relayed it and came back on a chain rewound to genesis with the transaction in its
  wallet and not its mempool. Core resends only every 12 to 36 hours, so b1 to b5 were each 0.95e9 to
  1.01e9 sats short while the ledger counted them paid (amendment 32: resend, and record before send).
- The partition. Blocks found during it matured before the share chain settled, and hub B and the
  auditor attributed them differently, in both directions: 118 blocks net +4.57e9 sats in one run,
  237 net −1.88e9 in another, which failed rule 5 by 0.04% for every b-miner. Three more 5-minute
  partitions left 12, none and 10; 100-second ones none (amendments 27 and 34).

A third run had `chaos.sh` fail to lift its block on hub B's link, its `apk add` having failed, so hub B
mined standalone for 48 minutes, and rule 7 failed an honest hub: 202 hub-shares for work worth 433
(amendment 33). `chaos.sh` now builds its tools into an image once and checks each fault is lifted.

A Bitcoin node killed less than an hour after it started rewinds its chain to genesis and syncs it
again from its peer, 3,562 blocks in 58 s here. Until it catches up the hub's payouts are refused
(`Loading wallet`, `Insufficient funds`, `non-final`), which it alerts or logs and retries each block.

After 80 minutes the hubs held 53 MB and 38 MB, and hub B's database was 70 MB with 10,442 ledger
entries for 3,112 payouts. Before amendment 30 a run this long ended at 800 MB, 868 MB and 4.5 million
entries. On an earlier run the same ten passed through Esplora (`ESPLORA=1`) with the same dues, and
with `[rules] state_file` a second audit of one miner took 443 s against 562 s: every block here pays
the hub, so each is still attributed, and a miner on a real chain saves more.

An earlier run, on 2026-11-03, also rotated hub A's key by the commands in `docs/operator.md` and
audited its miners anchored on the old key.

The two-hub lab found what one hub could not: a joining hub leaving miners on a stale job, blocks
wrongly failing rule 3 on hubs that did not find them, a node link that lost its place on split frames
and did not notice silence, a hub's index left with holes by a deep reorg, and a web page closed to
miners on their address. `CHANGELOG.md` has each.

Not shown here: three hubs or 72 hours (phase plan 2.6), or real hashrate on this path.

## CPU smoke test

```bash
lab/test-miner.sh 60 4
```

Onboards a CPU miner from a `testminer` wallet, mines for 60 s on port 3334, and
prints shares, receipts and blocks. Verified on 2026-10-29: 69 shares, 69 receipts,
51 blocks accepted by Bitcoin Core.

## Stratum V2 upstream pool (TDR 06)

```bash
lab/sv2-up.sh
```

This starts compose profile `sv2`, the upstream pool a hub will connect to
(TDR 06 §6), and leaves the other services running:

- `pool-bitcoind`: Bitcoin Core 31.2 (`docker/bitcoin-node.Dockerfile`: official
  binaries checked against `SHA256SUMS`, whose own hash is pinned) on the same
  private signet, run as `bitcoin -m node -ipcbind=unix:/ipc/node.sock`. It
  syncs from `bitcoind`, which dials it because `bitcoind` has `listen=0`. That
  `addnode` is lost when `bitcoind` restarts: re-run `lab/sv2-up.sh` after one.
- `sv2-pool`: SRI's `stratumv2/pool_sv2:v0.8.0`, pinned by digest, with its
  embedded Job Declaration Server. It takes templates from `pool-bitcoind`
  and validates declared jobs against it over IPC (`node.sock` is on the
  `sv2-ipc` volume). Every block it finds pays the `pool` wallet on
  `pool-bitcoind`. It keeps no payout accounting.

The first run generates the pool's Noise authority key (`sv2/authority.key`,
public key in `sv2/authority.pub`), the `pool` wallet, and `sv2/pool.toml`,
which holds the secret key. Later runs reuse them. To reset only the pool:

```bash
cd lab && docker compose --profile sv2 rm -sf fpps-sim pool-bitcoind sv2-pool && docker volume rm hashbridge-lab_pool-bitcoin hashbridge-lab_sv2-ipc && rm -rf sv2
```

| Endpoint (compose network only) | What |
| --- | --- |
| `sv2-pool:33333` | SV2 mining. Clients pin the key in `sv2/authority.pub` |
| `sv2-pool:33334` | Job Declaration Server |
| `http://sv2-pool:9090/api/v1/` | Monitoring: per channel `user_identity`, `shares_accepted`, `share_work_sum` under `/clients/{id}/channels`; Prometheus at `/metrics` |

Nothing is published on the host. Query the monitoring API from inside:
`docker compose --profile sv2 exec -T pool-bitcoind curl -s http://sv2-pool:9090/api/v1/clients`.

**A backup pool (TDR 06b).** `lab/sv2-backup-up.sh` starts `sv2-pool-b` (profile
`sv2-backup`), a second `pool_sv2` on the same `pool-bitcoind` with its own key
(`sv2/authority-b.pub`, `sv2/pool-b.toml`), and prints the `[[upstream.backup]]`
table for the hub's config. `docker compose stop sv2-pool` then fails the hub over to
it within about `failover_secs`; `start` again and the hub goes back once the primary
has passed its probes for `failback_secs`, at the next block.

```bash
lab/sv2-test-miner.sh 150 4 full-template
```

This runs SRI's translator as a throwaway container (and in the JD modes, SRI's
JD client on `pool-bitcoind`'s IPC socket), mines through it with `hb-miner`,
prints the pool's view and removes the containers. Verified on 2026-10-31:

- `pool` (translator straight to the pool): shares accepted on channel
  `hb-lab-pool.translator-proxy`. An aggregating translator appends
  `.translator-proxy` to its `user_identity`.
- `full-template`: the JDS allocated tokens and accepted `DeclareMiningJob`,
  the pool accepted `SetCustomMiningJob`, and then 33 shares on the custom job,
  none rejected.
- `coinbase-only`: refused. SRI's JDS (v0.8.0, and `main` on 2026-10-31)
  requires the `DECLARE_TX_DATA` flag, so the JDC gets `SetupConnection.Error`
  and falls back to solo mining.

Notes:

- The pool exits when it loses IPC, for example when `pool-bitcoind`
  restarts. The restart policy brings it back within seconds, and clients
  have to reconnect.
- Below difficulty 1 (CPU miners), the u64 work fields (`new_shares_sum`,
  `last_batch_work_sum`) read 0. Use `share_work_sum` (f64).
- Not exercised: `ProvideMissingTransactions`. Here the JDC and the JDS share
  one node and so one mempool.

### FPPS simulator

SRI's pool has no payout accounting, so `fpps-sim` (`lab/fpps-sim.py`, stdlib
Python, compose service `fpps-sim` in profile `sv2`) plays an FPPS pool. Every
period (a UTC day by default) it pays each account (the `user_identity` up to
its first `.`) the FPPS value of the work the pool accepted from it, method
`hb-fpps-1` of TDR 06 §5.7 at a 200 bps pool fee, from the `pool` wallet in
one transaction, and writes a statement per account and period to
`sv2/statements/<account>/<period start>.json`. The script's header documents
the formula, units and statement fields.

```bash
cd lab && echo '{"hub1": "<tb1 address>"}' > sv2/fpps-accounts.json && chmod 600 sv2/fpps-accounts.json
```

```bash
lab/fpps-up.sh                    # the loop, in the background
FPPS_PERIOD_SECS=300 FPPS_INCLUDE_UNSAFE=1 lab/fpps-up.sh --once --settle-delay-secs 30
lab/fpps-up.sh --self-test
```

`--once` settles one period (on a fresh state, the one open now) and exits;
the state in `sv2/fpps-state/` keeps a period from being paid twice and fixes
the period length (another length needs another `--state`). The pool wallet is
funded only by the pool's blocks: on a signet nobody is mining, fund it from
`bitcoind`'s `hub` wallet and set `FPPS_INCLUDE_UNSAFE=1` to spend the
unconfirmed funding. Below `--min-payout-sats` (10,000), without an address,
or without funds, amounts carry to the next period. Work a channel did after
the last poll (every 30 s; the pool's API lags up to 15 s) before it
disconnected, or before a pool restart, is lost.

## Security

This is a lab for a dedicated VM. `config/` is world-readable so the hub container
(uid 10001) can read the RPC password and hub key. The RPC port is not published
outside the Docker network. `sv2/` is 0700 with the keys and configs 0600 (the SRI
images run as root). Don't reuse these keys anywhere else.

## Audit the upstream path (TDR 06 step 5)

With `[upstream]` the hub owes its miners FPPS by work and publishes its terms
(`/upstream/terms`), each miner's settled days (`/upstream/days/<address>`) and
daily statements (`/upstream/statements`). Give the hub the simulator's terms
(`pool_fee_bps = 200`, and `settle_days = 0`: the simulator settles a day 120 s
after it closes). `lab/audit.sh` writes `audit/<id>.toml`; add
`terms_file = "/a/terms.json"` under its `[rules]` and audit the upstream path
(rules 1 to 5, 8 and 9) with
`docker run --rm --network hashbridge-lab_default -v "$PWD/audit:/a" hashbridge:0.1 auditor --config /a/<id>.toml --path upstream run`;
the federation run's rule 5 then counts the upstream dues too. Rule 9 reads
`getblockstats` for every block of each day. A hub database from before
step 5 holds upstream receipts older than terms version 1, which rule 8 fails:
start from a fresh database. Compare each simulator statement
(`sv2/statements/hub1/`) with the hub's day: `rate` (`reward_per_block_sats`,
`bits`, `source`) with `rate`, `fpps_sats` with `pool_value_sats`, the payment
with `payments`, and `carried_sats` over several days.

## `split=auto` on the signet (TDR 06 step 6)

A split port offers `split=auto` once the hub has `[upstream]` and the node's
read API (`[sidecar] api_url`). On this signet the federation is the whole
network, so `E`, the federation's expected blocks per 30 days, is about 30
times the blocks a day it finds (thousands), and at the default
`auto_target_blocks_per_month = 10` every auto worker mines only the
federation. To land `f` mid-range, set `[split] auto_share_interval_secs` to
the node's share spacing, read `E` for a day (`expected_milli / 1000` in
`GET /split/auto`, or estimate it as 30 times the federated blocks of a day),
and set `auto_target_blocks_per_month` to about twice it (`f` near 50%).
The split parameters are terms: on a fresh hub database version 1 takes
effect at once, otherwise a change takes effect 24 h after the hub restarts
with it, from the next UTC day, so set them before a 48 h run. Audit a
miner's split with `lab/audit.sh`'s `SPLIT=` (rule 10, in the federation
audit): `SPLIT=auto P2POOL_API=http://p2pool-a:46884 lab/audit.sh <address>`
for the auto CPU miner, `SPLIT=50` for the S21's `split=50`; for `auto`,
rule 10 recomputes each day's `f` from the node's share chain and the hub's
terms, so it needs `P2POOL_API`. Shares whose Bitcoin target is more than 4x
from their day's median are left out of `f` (`left_out` in `/split/auto`).
The signet retargets every 2,016 blocks, several times a day at the lab's
block rate, so a day whose difficulty moves more than 4x either way from its
median loses the shares at its extremes, the same for the hub and the
auditor; check `left_out` before reading `f` as the day's.

Verified on 2026-11-01. With `[split] default = 50` on the FPPS database, the
S21 (password `x`, so the hub default) mined 50.47% upstream over 131,429
receipts that day and passed rule 10. The hub then moved to a new database
file with `default = "auto"` and `auto_target_blocks_per_month = 220000000`.
From Oct 31's share chain it computed Nov 1's `f` at 29.99%: 2,627 shares kept,
78 left out, `E` 65,989,924.698 blocks per 30 days, the same as an independent
count. Mining at `auto` from 15:45 UTC, the S21 sent 70.08% of 3,264 receipts
upstream, and the auditor, recomputing the 70.01% target from the share chain
and the terms, passed rule 10. Both federation audits passed rules 1, 2 and 4
(and 6 and 7 on the FPPS database, where blocks had matured). Rules 3 and 5
failed only on the shares of the database before each one (above). The
upstream audit on the new file passed rules 1 to 4 and 8. On mainnet `E` stays
below the 4,320 blocks of 30 days, about 4,320 times the federation's share of
the network, which the default target of 10 is sized for. Here it is in the
millions only while the signet's difficulty trails the S21 by orders of
magnitude.

To confirm that the earlier database files alone failed rules 3 and 5, the
share chain then restarted from genesis (`node-a-5`) at Bitcoin height 29,637,
with the hub keeping its database. From that height the S21's federation
audit passed rules 1 to 7 over 12 matured blocks. Its rule 10 failed instead:
the restarted chain has no shares for Oct 31, so the auditor recomputed Nov
1's `f` at the floor (a 90% target) while the hub routed by the 29.99% it had
stored from the old chain, TDR 06 §8 item 13's stored-once limitation. The CPU
test miner (`cpu-test`, `split=50`), which first mined after the restart,
passed rules 1 to 7 and 10 in one audit (80 blocks, 657 receipts, 50.09%
upstream), and rules 1 to 4 and 8 on the upstream path. Pointed at a copy of
the old chain (`node-a-4`) instead, the S21's audit recomputed Nov 1's target
at 70.01% and passed rule 10 (70.02% of 27,898 receipts, the 30-day check
too), so the restart alone failed it. On Nov 2 the hub settled Nov 1
(`upstream day settled`) and computed Nov 2's `f` from the restarted chain at
the floor. The S21's upstream audit passed rules 1 to 5, 8 and 9, Nov 1's FPPS
due recomputed from its 11,700 or so blocks; reading them first ran the auditor's
container out of local ports, one connection per RPC, and the hub, the node
client and the auditor now share one keep-alive HTTP agent. `cpu-donor`, mining
from Nov 2 at `split=auto`, passed rules 1 to 7 and 10 (84 blocks, 7,399
receipts, 89.51% upstream against the 90.00% target), and 1 to 4 and 8
upstream. `cpu-test`'s upstream audit passed rule 9 for Nov 1 as well. Last,
the hub moved to a fresh database file (`hub-auto2.sqlite`) with the share
chain restarted at the same moment (`node-a-6`, Bitcoin height 30,051), so the
S21's own `split=auto` days are all computed from one chain: it passed rules 1
to 7 and 10 in one federation audit (5 blocks, 6,241 receipts, 89.96% upstream
against the 90.00% target), and rules 1 to 4 and 8 upstream. Mining again
from 23:50 UTC, the S21 carried the signet's median time past midnight: at
00:01 on Nov 3 the hub settled Nov 2 (one miner, 687,934,934,650 sats owed)
and computed Nov 3's `f` at the floor. The S21's upstream audit on the new
file then passed rules 1 to 4, 8 and 9, Nov 2's due recomputed, and its
federation audit passed rules 1 to 7 and 10 (8 blocks, 7,059 of Nov 2's
receipts at 90.00% upstream against the 90.00% target).

Verified again on Nov 3 on the final build, after a database upgrade to schema 8 and a new RPC
password. The S21's federation audit passed rules 1 to 7 and 10 over 60,412 receipts and 177 blocks,
Nov 3 at 90.11% upstream against the 90.00% target, and its upstream audit rules 1 to 5, 8 and 9. In
between, recreating the Bitcoin nodes cost the pool's node its peer (now an `-addnode` on the
command line), and the S21 mined all 20 minutes on the federation in a declared outage, nine in
ten hub-shares refused by the share chain's median time rule at some 30 a second. That is what found
rule 7's undercount (amendment 24). A production build of the node keeps genesis `e8c85565a9e9`.

Verified again on Nov 5 on the final build, upgraded in place from that database and share chain: stop
the hub, copy its database, retag `hashbridge:0.1` and `hashbridge-node:0.1`, then run
`docker compose --profile fed up -d --no-deps p2pool-a p2pool-b hub`. `--no-deps` leaves both Bitcoin
nodes running. Build the node without `HASHBRIDGE_SHARE_FLOOR_BITS`, and check it with
`p2poolv2_cli genesis --network signet`. First, its history alone: the S21's federation audit passed
rules 1 to 7 and 10 over 60,857 receipts and 177 blocks, due and received both 674,245,029,450 sats, and
its upstream audit rules 1 to 5, 8 and 9. The federation audit took 403 s, against about 28 minutes on
Nov 3, and 376 s from a state file (`STATE=1`), most of it blocks with no share
(implementation-status amendment 28).

Then the S21 mined here for 20 minutes on Low Power: 2,350 shares, as many receipts, 18 rejected, and 10
blocks, with no hub-share refused. That carried the signet's median time past Nov 3, so the hub settled
the day (173,164,500,041 sats net) and paid it at once. The federation audit passed rules 1 to 7 and 10
again (61,232 receipts, 187 blocks, Nov 5 at 90.01% upstream against the 90.00% target), and the upstream
audit rules 1 to 5, 8 and 9, Nov 2's and Nov 3's dues recomputed. Received is above due by exactly that
day's figure: a day counts as due only `grace_blocks` after it is payable, and the S21 stopped first.

A CPU miner (`lab/test-miner.sh 240 4`) then did the new work: 7,382 shares, as many receipts, none
rejected. It passed rules 1 to 3, 5 and 7 on the federation path, and 1 to 4 and 8 upstream. Set
`donation_bps = 0` when auditing that miner, or rule 5 rightly reports its 0% leaf against the hub's 1%.
During the run the pool closed the link (`channel 2 exhausted its accepted-share dedup budget`). A pool
keeps accepted share hashes until the tip changes, this tip had not moved since Nov 3, and the CPU miner
sent some 30 shares a second against the 6 a minute `sv2/pool.toml` sets. The hub was back in 1 s and
recorded a 1 s outage.

Upgraded in place again on Nov 6 to the build with amendments 32 to 35, the same way, from schema 8 to
10 (`hub-auto2.sqlite.pre-next` is the copy of its database). It
declared one fallback, the seconds before its node sent work. The S21 then mined 20 minutes on Low
Power: 1,799 shares accepted, 10 blocks, and 5 rejected, now with their reasons
(`hb_share_rejections_total`): 3 duplicates in its first minute, as it reconnected, and 2 stale on the
upstream path, none invalid. Waking it also opened an upstream outage (`stale-chain-tip`: the pool's
node had not seen the tip move while the S21 slept). The federation audit passed rules 1 to 7 and 10
over 61,517 receipts and 197 blocks, Nov 6 at 90.07% upstream against the 90.00% target. The first
upstream audit failed rule 3 on at least 20 snapshots the hub had listed and then pruned, as its retention may
(amendment 35); run again, it passed rules 1 to 5, 8 and 9.

On Nov 11 the S21 mined 15 minutes on the wallet-fix build, the first run after the server's unplanned
reboot on Nov 8 (every container came back on its own). Its blocks carried the signet's median time
past Nov 7, so the hub settled Nov 7 (978,882,019,409 sats owed) and paid it in one transaction, and
both audits passed. The node refused 84% of its hub-shares, all "Share timestamp is not greater than
median time past". That was not new: hour by hour the lab had run 36% to 91% since Nov 3, nine in ten
on Nov 3. The share chain's difficulty has sat at the floor since genesis, about 72,500 shares behind
ASERT's 10 s schedule because the chain idles for days, so the S21 finds federation shares several a
second. A job's share time is the second the node built it in, and the node builds the next job only
for a new template (every 10 s, or a block), a new confirmed tip or a hub root. Once six shares in a
row carried the current second, the next job was dead, and as no refused share moves the tip, the hub
mined it until the next template. The node now holds such work until the clock passes the median
(`hashbridge-node` CHANGELOG, Fixed). On that build (`hashbridge-node:0.1`, `0.1-before-mtp` the old
one) the S21 mined 15 minutes more: 2,975 hub-shares, none refused, the share chain 692 shares higher
against 136 before, and both audits passed again (rules 1 to 7 and 10, and 1 to 5, 8 and 9).
