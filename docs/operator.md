# Operator guide

How to run a hub: install, keys, relays, monitoring, joining the federation, and the
database underneath it. Miners need [the miner guide](miner-guide.md) instead.

## Before you start

**No mainnet yet.** No release has had the external review the phase plan requires
before real funds (3.7), and `scripts/hub-up.sh` refuses mainnet without
`HB_ALLOW_MAINNET=1`. Run on signet or Testnet4. A hub that takes other people's work
also holds their money between blocks, so read `01 - Build Spec.md` §10 first and
take advice on custody where you are (3.8).

You need Docker with Compose, disk for a validating Bitcoin Core node and the hub's
database, and the HashBridge node's source next to this repository, at `../hashbridge-node`
or wherever `NODE_SRC` says.

### Hardware & VPS sizing

Mainnet profiles below apply only after the pre-mainnet security and legal reviews are signed off.

| Profile | CPU | RAM | SSD / NVMe | Monthly Transfer | Bitcoin Core (`--prune`) |
| --- | --- | --- | --- | --- | --- |
| **Testnet4 / Signet** (test or seed hub) | 2 vCPU | 4 GB *(+ 2 GB swap)* | 60–90 GB | 2–5 TB | Optional (full Testnet4 is small) |
| **Mainnet — Small public hub** *(up to ~500 workers)* | 4 vCPU | 8 GB | 100 GB *(60 GB min)* | ≥ 2 TB | `--prune 10000` (~25 GB on disk) |
| **Mainnet — Medium public hub** *(~2,000 workers)* | 4–8 vCPU | 8–16 GB | 250–500 GB | ≥ 3 TB | `--prune 10000` (~25 GB on disk) |
| **Mainnet — Full archival hub** *(unpruned, up to ~2,000 workers)* | 4–8 vCPU | 8–16 GB | 2 TB | ≥ 5 TB | `0` (unpruned, > 750 GB & growing) |
| **Mainnet — Large hub** *(~10k–25k workers, untested > ~110 shares/s)* | 8+ vCPU | 16–32 GB | 2 TB+ *(~150–370 GB w/ `--private-farm` + snapshots)* | 5–10 TB | `--prune 10000` (~25 GB on disk) |

- **Pruned nodes still download the full chain once:** Mainnet IBD pulls > 700 GB over the
  network even with `--prune 10000`, then keeps only the UTXO set (~12 GB) plus the newest
  ~6 weeks of blocks (~25 GB total).
- **Use local SSD/NVMe, not slow network storage:** The hub writes SQLite in WAL mode with
  `synchronous = FULL`, so fsync latency sets the ceiling on share throughput. The
  `hashbridge-node` RocksDB sharechain store itself only needs a few GB; hub disk usage
  scales with worker count and share rate (see [Sizing](#sizing) for the per-table math).

## Install

```bash
scripts/hub-up.sh
```

With no arguments on a terminal it asks for each choice (`--wizard` does too), then prints
the command that makes the same hub without questions, and writes the configs, with or
without starting. Or give the options at once:

```bash
scripts/hub-up.sh --chain signet --host hub.example --peer /dns4/seed.example/tcp/6884
```

That writes `.env` and `config/` on the first run and keeps them after that, builds
the images, and starts Bitcoin Core, the hub, its node, Prometheus and Grafana. A later
run changes nothing already written: edit `config/` and restart instead. Options:

| Option | What it does |
| --- | --- |
| `--peer <multiaddr>` | Joins the federation through this node. Repeat for more |
| `--first-node` | Starts a new federation. See [Starting a new chain](#starting-a-new-chain) |
| `--params <file>` | The network's parameter file. By default the install's own `config/network.toml` if it has one, else `networks/<chain>.toml` (for Testnet4, the live ruleset-2 chain in `networks/testnet4.toml`; the retired ruleset-1 chain is preserved in `networks/legacy/testnet4-v1.toml`) |
| `--standalone` | No federation: the hub mines solo for its miners |
| `--signet-challenge <hex>` | A private signet |
| `--relay <url>` | Publishes to this relay. Repeat: the policy is at least two |
| `--own-relay` | Also runs a relay here |
| `--project-address <addr>` | Charges the project donation and pays it here. Without it none is charged |
| `--tls` | Caddy in front of the API on ports 80 and 443. The plain API stays on `127.0.0.1`, and the rate limit counts each client behind Caddy apart (see [The API](#the-api)) |
| `--bdk-wallet` | Pays from a wallet of the hub's own instead of Bitcoin Core's. See [The wallet](#the-wallet) |
| `--cold-address <addr>` | With `--bdk-wallet`: sweeps what is not owed to miners to this address |
| `--share-interval <s>` | Seconds between a worker's shares (`vardiff_target_secs`, 15 by default). The database and the hub's load grow with the share rate: see [Sizing](#sizing) |
| `--receipt-days <n>` | Days receipts are kept after the block paying them matures (`receipts_days_after_maturity`, 30 by default): how long your miners have to audit them. The hub publishes it |
| `--private-farm` | Every miner on this hub is yours: `--share-interval 60` and `--receipt-days 3` unless given. About a twentieth of the disk, for 25,000 workers some 60 GB rather than 1.4 TB |
| `--prune <MB>` | Prunes Bitcoin Core to that many MB of blocks (550 or more). The default keeps the whole chain, over 700 GB on mainnet. See [Sizing](#sizing) for what the hub and its auditors need |

**What happens next.** Bitcoin Core syncs first, and the node waits for it. The node
then syncs the share chain while the hub mines standalone, on real jobs and paying
from its own blocks, and `hb_standalone_fallback` stays `1`. When the chain is current
the node sends work, and the hub moves its miners over by itself. `GET /hub` then says
`"mode": "federated"`. The hub's port 3333 is open throughout.

**What to publish.** Miners need your stratum URL, and for auditing `GET /hub`'s
`npub` and your node's read API. The node's API (port 46884) is not published by
default: put it behind your proxy if miners are to audit federated blocks.

**Secrets.** The hub's container runs as you (`HB_UID` and `HB_GID` in `.env`), so
`config/hub.nsec`, `hub.toml` and `node.toml` (which hold the RPC password and the node's
token), `wallet.desc` and `hub-ipc-token` are readable by you alone. Run as root, they belong
to the image's user, 10001, which the hub then runs as. Under rootless Docker, which
`hub-up.sh` detects (`docker info` lists `rootless` in its security options), the hub runs
as root in its container (`HB_UID=0`): root there is your own user, and any other user
there is one of your subordinate ids, which could not read your files. Rootless Podman is
the same, and detected too (`podman info`'s `host.security.rootless`) when `docker` runs
Podman; with another engine that is rootless, run `HB_ROOTLESS=1 scripts/hub-up.sh`. An
install whose `.env` already names another `HB_UID` under a rootless engine is told to set
`HB_UID='0'` and `HB_GID='0'` there. `hub-up.sh` hands the hub's database volume to that
user before it starts the hub, through a one-off root container, so it needs no sudo. An
install from before this ran the hub as 10001 with those files readable by anyone on the
host: run `scripts/hub-up.sh` again, with the same options, and it tightens
them and keeps everything else. `bitcoin-cli` gets the RPC password on its input, not its
command line, and `hb-hub config-check` prints passwords and tokens blanked.

### The API

`[api] rate_limit_rps` (20) is how many requests a second one client may make: an IPv4
address, or an IPv6 /48 (`/health` is exempt so healthchecks never fail under load). Behind a reverse proxy every client has the proxy's address and
would share one limit, so name the proxy in `[api] trusted_proxies`: an address, a CIDR
block, or a host name such as compose's `caddy`, which `--tls` writes. The hub then counts
the address the proxy says it heard from (`X-Forwarded-For`), and nobody else's header.

On a federated installation with TLS, Caddy forwards the public read-only
`/node/` routes to `node-audit:46884` on a private Compose network
(`10.233.248.0/29`). It overwrites `X-Forwarded-For` with the peer address.
The node trusts only Caddy's address on that network. For an existing
`config/node.toml`, set `trusted_proxies = ["10.233.248.2/32"]` under `[api]`
when upgrading both services. If that subnet overlaps a local network, adjust
the subnet, Caddy address and trusted /32 together. Use `--no-node-api` to
disable the public read gateway.

`[api] public_base_url` is the address miners use, which `/hub` announces. A miner's private
pages (`/miner`, `/upstream/days`) take a NIP-98 token that says it is for this hub: its
query names the hub's key (`hub=`, as the auditor and the web UI send it, whatever address
they reached the hub at), or, without that, it names `public_base_url`, or a loopback
address for your own view through a local port or a tunnel. A token a miner signed for
another hub is refused here, and a refusal says which origin the hub expects. The hub warns
at start when `public_base_url` is a loopback address and the API listens beyond this
machine: set it to the address miners use. A window's times (`from`, `to`) past a day
after the hub's clock are read as that, and a panic with the engine's lock held ends the
process (exit code 70), for compose to restart it, rather than leave it up doing nothing.
The lists that read many rows (`/snapshots`, `/hubshares` and the hub-share proofs) are
read on a second connection to the database, so a slow one never holds up the stratum
server, and `/health` reports the chain tip the hub last read rather than asking
`bitcoind`.

### Starting a new chain

`networks/<chain>.toml` holds what every hub on a federation has to agree on, and the seeds to
find it by (`seeds` multiaddrs and `dns_seeds` `host:port` endpoints, neither of which is part
of `federation_id`). The hub refuses a node on any other share chain, and publishes the file's hash as
`federation_id`. Public Testnet4 is live under ruleset 2 (`networks/testnet4.toml`, which
names its seeds); the retired ruleset-1 chain is preserved in `networks/legacy/testnet4-v1.toml`
for historical verification and audits. The other shipped chain files are for chains that have not
started yet, and their `seeds` / `dns_seeds` stay empty until someone runs a seed. A share chain's difficulty runs from its genesis time, so a chain started long after that
time stays at its floor until its height catches up, one share for every 10 seconds of the gap.

Whoever starts a network picks that time, by building the node for it:

```bash
scripts/new-network.sh --chain testnet4 --out testnet4.toml
scripts/hub-up.sh --chain testnet4 --host hub.example --first-node --params testnet4.toml
```

`--max-uncles N` (0 to 3) starts a chain whose shares name fewer uncles than 3, or none. The file
names the genesis time, the floor and the ruleset (`networks/README.md`), which every other node must
build with, and the genesis hash that results: publish it, with your node as a seed, and others join with
`--params <file>`. A node built any other way starts another chain, and its hub says so and mines
standalone. A miner's copy of the file goes in the auditor's `[rules] network_file`: a hub on any
other federation is then refused. Changing a parameter of a running network has no process yet
(phase plan 2.5): for now it means a new chain.

### Joining a federation (`scripts/join.sh`)

To join an existing public Testnet4 or Signet federation, use `scripts/join.sh` (defaults to
`--chain testnet4`). It validates the parameter file (`schema = 1`, chain, `genesis_share_hash`,
and at least one `seeds` multiaddr, `dns_seeds` entry, `--peer`, or `--dns-seed`), optionally
checks a live seed node's `GET /chain_info` `genesis_blockhash` via `--seed-api`, writes
`dial_peers` and `dns_seeds` into `config/node.toml`, and starts the stack via `scripts/hub-up.sh`:

```bash
scripts/join.sh \
  --chain testnet4 \
  --host hub.example \
  --params https://seed.example/network.toml \
  --dns-seed seed.testnet4.example:6884 \
  --seed-api http://seed.example:46884
```

The live Testnet4 chain runs ruleset 2, and `--chain testnet4` with no `--params` joins it via
`networks/testnet4.toml` (`networks/README.md`). The retired ruleset-1 chain is preserved in
`networks/legacy/testnet4-v1.toml` for historical audits; `hub-up.sh` still refuses any ruleset-2
file carrying that retired genesis hash, and refuses to run on when `--params` or `.env` disagrees
with the parameter file the install already has.

Both `seeds` and `dns_seeds` in `networks/<chain>.toml` are excluded from `federation_id`, so DNS
seeds can be added or rotated without changing the federation. Once running, check `/health` and
the public federation status view at `http://<host>:8080/ui/#/federation` (no login required).

### Upstream pool

To mine a share of work for a Stratum V2 or V1 pool as well, add `[upstream]` and a `split`
port to `config/hub.toml`, as `examples/hub.toml` describes, and restart the hub. It
then publishes terms (kind 1383) and owes its miners FPPS on what the pool pays
(TDR 06). Changing terms takes effect 24 h after publishing, so plan ahead.
`scripts/hub-up.sh` asks for pools on a new install (`--pool NAME=ACCOUNT` for a vetted
one).

**You pick your pools, and carry the risk.** The hub owes FPPS on its miners' upstream work
whatever a pool pays. `pools/<chain>.toml` lists the pools the project has run a hub against
(`pools/README.md`; none yet): a pool whose endpoints and key match an entry is labelled
*vetted*, any other *custom*. The label shows in the log at start, `hb-hub config-check`,
`GET /upstream/pools` and the dashboard; a custom pool works exactly as a vetted one. A
warning at start names a pool that shares an endpoint with an entry but is not it: check
its endpoints and key.

**What you may come to owe (amendment 62).** On your own pool account (Arrangement 1) the hub owes its
miners each day whether or not the pool pays. `max_unsettled_sats` limits that. With it set, the hub values
the upstream work it has not settled yet at 5/4 of the last 7 settled days' highest rate (before the first
settled day, of what a block pays now), and signs no receipt for more of it once:

- what is owed and unsettled, and `fee_reserve_sats`, are more than the wallet can spend now, or the unsettled part alone is over `max_unsettled_sats`. A block reward counts once it can be spent, so a hub with no money of its own in the wallet may stop this work for a block or so after its miners are credited one;
- what it owed for settled days is over what the pools paid by more than `max_realized_shortfall_sats`
  (`max_unsettled_sats` if unset), however much of it you have paid from elsewhere; or
- in the last 24 h the pools accepted less than 95% of the work they answered for.

Upstream work then stops: its miners mine the federation, or solo, at once, the stop is listed in
`/upstream/outages` as an outage (so your miners' auditors leave it out of rule 10, up to their 6 h a
day), `/health` says why, and `hb_upstream_exposure_stopped` is 1. It starts again by itself once there is
room, under 80% of the limits. A miner whose shares meet the pool's target far less often than their work
says (withholding) is refused the path and alerted, by its account and address.
`hb-hub upstream-reset --miner <64 hex>` lifts that, and `hb-hub upstream-reset` starts the pools' 24 h
over once you have mended what refused their shares; stop the hub first.

**On mainnet Arrangement 1 is off** unless `allow_operator_fpps = true` and `max_unsettled_sats` are both
set (`scripts/hub-up.sh --max-unsettled-sats N`). Without them only miners' own accounts
(`allow_miner_accounts`, below) are served, and a worker who names none is told so. Off mainnet it is on, with
no limits unless you set them. The terms you publish list the arrangement either way; `GET /hub`'s
`upstream.exposure.operator_fpps` says whether it is offered.

**Backups.** Add `[[upstream.backup]]` tables, in the order to try them (at most 8). Each
pool pays the one `payout_address`: set it in every pool account. Adding, removing or
reordering a pool, or changing a key or fee, publishes a terms version in force 24 h later;
the hub mines with the new list at once. What miners are owed reads the primary's fee
whichever pool the hub is on: a dearer backup costs you the difference (and the hub logs a
warning at start and in `config-check`; set `[upstream] pool_fee_bps` to the highest fee among
your pools, or list the dearest pool first, to carry zero failover spread).

**Failover and failback.** When the active pool has taken no custom job (or fresh SV1 job) for
`failover_secs` (60) since its trouble began, the hub moves to the next pool. If the active
session is still connected while in trouble, the hub pre-warms the next pool's connection and
first job before `failover_secs` elapses and cuts over make-before-break (cancelling cleanly if
the active pool recovers first); if the link dropped, reconnect sleeps cap at the exact failover
deadline and dial the next pool immediately. From a backup it probes the primary each minute with
full job declarations (or fresh SV1 jobs), and once the primary has passed for `failback_secs`
(300) it cuts back make-before-break at the next block with no outage gap. A primary that takes
the hub's connection but not its jobs fails again soon after: each such failback doubles the wait
before the next, up to 6 h, and a day on the primary resets it. With `failback_secs = 0` the hub
does not go back on its own: it stays on a backup until that pool fails too (failover then goes on
to the next pool, round to the primary) or you restart it. `UpstreamOnBackup` fires while the hub
mines for a backup.

**Stratum V1 pools.** A pool that speaks Stratum V1 rather than SV2 (a `btcpool`-style FPPS pool,
or any SV1 pool) takes `protocol = "sv1"` in `[upstream]` or a `[[upstream.backup]]`, with `pool`
and `user_identity` (your account, often `account.worker`), no `jds` or `authority_pubkey`, and
`password` if the pool wants one other than `x`. The hub mines the pool's own jobs
(`mode = "pool_template"`), probing `btcpool`'s `btcagent` binary mode first (`agent = "auto"`;
`"btcagent"` requires it, `"off"` never tries it). Your miners need nothing different: each
connection is registered at a `btcagent` pool as `w-<session id>`, never by their address or name.
The password is kept out of logs, `config-check`, the API and the terms; the terms publish
`protocol = "sv1"`. SV1 and SV2 pools mix freely as primary and backups. An SV1 pool that sends no
job, or only jobs behind your node's tip, for `declare_timeout_secs + custom_job_timeout_secs` (20 s)
is in trouble like an SV2 pool that refuses jobs. `scripts/hub-up.sh` takes vetted SV1 entries by
`--pool`, and in the wizard `v` enters one by hand.

**When no pool takes jobs** for `outage_solo_secs` (600) from the outage's start, every port,
upstream-only ones too, mines the federation until a pool takes jobs again, so nothing more
is owed. Keep `failover_secs` × the number of pools under `outage_solo_secs`, or miners move
before every pool has been tried (the hub warns). Miners' auditors leave out at most 6 h of
outage a day (rule 10, `max_outage_secs_per_day`): a longer outage fails rule 10 for that day.
`GET /upstream/pools` lists the periods the hub mined for each pool, and the statements count
pool shares per pool.

**Miner-owned pool accounts (Arrangement 2, `allow_miner_accounts = true`).** Set
`allow_miner_accounts = true` under `[upstream]` to let miners route their upstream split directly
into their own account at the hub's **primary** pool (`upstream=<pool_user>` in their Stratum V1
password or SV2 `?options`). Turning it on publishes a new kind-1383 terms version with
`arrangements = [1, 2]` (effective immediately on version 1, or after 24 h on a running hub);
miners can authorize `upstream=` once that version is in force. Each active account runs its own
isolated session to the primary pool (never touching the hub's Arrangement 1 link or failing over
to backups), charges zero hub fee, and creates zero hub custody or FPPS obligation. On a public
hub, set `allowed_miner_accounts = ["alice", "bob.s19"]` (exact names or prefixes before the first
`.`, up to 256) to bound upstream connection fan-out; leaving it empty logs a startup and
`config-check` warning and caps each client IP / IPv6 `/64` at 4 live accounts (and 2 pending).
Tune `max_miner_accounts` (default `16`, `1..=64`), `miner_account_idle_secs` (default `600`), and
`miner_account_open_secs` (default `10`). Raw `pool_user` strings are never written to public
endpoints, Prometheus labels, or info logs. When auditing Arrangement 2 with Rule 11(b), pass
`--pool-days-file` (JSON or TOML) using **UTC** dates matching `created_ms / 86_400_000` (note
that some pools report in local or server time). Supplying `{ "work": <u128>, "shares": <u64> }`
per day is **recommended** over bare `<accepted_work_u128>` for the tightest variance bound (it
anchors Rule 11(b)'s `5σ` variance and work-weighted target check directly to the pool's own
share count instead of relying on hub-signed `pool_target` variance).

## The wallet

Without `[wallet] descriptor_file` the hub pays through `bitcoind.wallet`, and the hub's funds are in
Bitcoin Core's wallet. Core funds and signs each distribution as `sendmany` would, and the hub writes it
to the database with its ledger entries before sending it, so a crash can delay a payment and cannot
make a second one. Its coins are locked in Core's wallet when it is signed (`listlockunspent`), so
that nothing else spends them first; the locks are in memory, and a restart of `bitcoind` clears
them. One written and not sent, because the hub stopped or the send failed, is sent at the next
block, and the hub signs no other until then. At each new block the hub looks up every distribution
that no block has yet and sends it again: Core resends one by itself only every 12 to 36 hours, and a
node killed just after a distribution can lose it. A distribution still in no block an hour after it was
sent raises an alert. If a distribution's coins are spent by a conflicting transaction on chain, the hub
stops paying (see [the payment anchor](#the-payment-anchor-and-hb-hub-reconcile)): it does not guess whom
a transaction it never recorded paid. Leave the hub's wallet to the hub: no `sendtoaddress`, `bumpfee` or
sweep from it while the hub runs. After `bitcoind`
restarts, a few `Insufficient funds` or `Loading wallet` alerts while it catches up are expected; the
hub tries again each tick.

With it the hub has a BDK wallet of its own. `hb-hub new-wallet --chain <chain> --out wallet.desc`
writes two descriptors, which hold the hot key, and prints the first address: that is
`identity.payout_address`, and the hub will not start if the two disagree. `scripts/hub-up.sh
--bdk-wallet` does all of this. Back the file up with the database. To restore on a new machine, set
`birth_height` to a height before the wallet's first coinbase, or it starts at the tip and does not
see what it holds. `state_file` can then be left to rebuild from the chain. If `[upstream]
payout_address` is in this wallet the pool's payments fund distributions; otherwise the hub warns at
start, and they do not.

Every 30 seconds it reads new blocks, spends only mature coinbases, and pays what is due in one
transaction, whose fee comes from the hub's share. The fee rate is the node's estimate for
`fee_target_blocks`, or `fallback_fee_sat_vb` if it has none. A distribution waits while the estimate
is over `max_fee_sat_vb`, or the wallet cannot fund it, and the hub raises an alert. The transaction is
written to the database with its ledger entries, in one write, before it is sent, and sent again until
the chain has it, so a crash can delay a payment and cannot make a second one. One the hub cannot
write is not sent.

**Cold sweep.** With `cold_sweep_address`, whatever is left beyond what the ledger owes and
`cold_keep_sats` goes there once it reaches `cold_sweep_min_sats`, less the sweep's own fee. What is owed and
`cold_keep_sats` stay whole; a fee bump of the sweep is paid from `cold_keep_sats`, and is not made if that would
leave less than is owed.
What the upstream pool paid for days not settled yet is kept too: the ledger credits those days'
obligations only when they settle. A sweep the hub cannot write to its database is not sent.

**Fee bumps** (either wallet). Every payment signals BIP-125. One no block has `rbf_after_blocks`
(6) after it was signed is replaced by one paying the same miners the same amounts at a fee rate
`rbf_step_bps` (25%) higher, and at least 1 sat/vB higher, from the hub's own coins and never from what
miners are owed, up to `max_feerate_sat_vb` (500). Each bump is written to the database before it is
sent. Whichever of a payment's transactions a block takes, the first or a bump, is the payment: the
miner's page shows that txid, and the hub never reads its own bump as a replacement from outside.
Coin merges are bumped the same way. A payment stays watched until it is 6 blocks deep: if a
reorganisation takes its block, the hub follows whichever of its transactions the new chain has, or
sends it again and bumps it, and alerts. One distribution transaction
is out at a time, and the next is signed only once a block has it: a payment
funded from a bump's unconfirmed change would be lost with it if a block took the first transaction
instead. A bump keeps the payment anchor, spending it and making it again, and adds only confirmed coins to pay its higher fee. A transaction a later payment spends the change of is not
replaced, which would evict that payment: the later one is bumped instead, which pulls both in.
`hb_rbf_bumps_total` counts them. `rbf_after_blocks = 0` turns this off.

**Many miners.** More payouts due than `max_outputs_per_tx` (2,000; at most 2,500, under one
standard transaction's weight) are paid in several transactions, one a block, each a
distribution of its own, recorded before it is sent: 2,000 a block is some 288,000 a day. If one cannot be
paid (not enough coins, or too many: they are merged first), its miners, and those after them, stay owed
until it can.

**An encrypted descriptor file.** `hb-hub encrypt-wallet --in wallet.desc --out wallet.desc.enc
--key-file wallet.key` (the key file is made if missing: 32 random bytes, hex, mode 0600) or
`--passphrase-env HB_WALLET_PASSPHRASE` seals the file (`HBENC1`, ChaCha20-Poly1305; a passphrase is
stretched by 600,000 rounds of PBKDF2-HMAC-SHA256). Set `descriptor_file` to the new file and
`descriptor_key_file`, or `descriptor_passphrase_env` to the variable's name; the hub refuses to start
with the wrong secret or none. Keep the key file apart from the backups of the wallet file. `hb-hub
new-wallet --key-file wallet.key` writes an encrypted one from the start. A plain file still loads as
before.

**An external signer.** With `psbt_dir` the wallet is watch-only and `descriptor_file` may hold public
descriptors only (`hb-hub new-wallet --out signer.desc --watch-only-out wallet.desc` writes both; keep
`signer.desc` on the signing machine). A distribution, merge, sweep or fee bump is recorded (a
distribution with its ledger entries, as `psbt`) and then written out as `<kind>-<txid>.psbt`; nothing
else is built until it comes back. Sign it with `hb-hub sign-psbt --wallet signer.desc --in
<kind>-<txid>.psbt --out <kind>-<txid>.signed.psbt` (or any signer, or drop the finished transaction as
`<kind>-<txid>.raw`) in the same directory. The hub checks that the answer is the transaction it
recorded, every input and every output to the satoshi, before it records and sends it; one that is
not is refused, alerted, and renamed `.rejected`. Public descriptors without `psbt_dir` are refused.

### The payment anchor and `hb-hub reconcile`

A database restored from a backup does not know what was paid since, and would pay it again. The hub
guards against that with one coin (amendment 62): an output of 1,000 sats at the wallet's first internal
address. Every distribution spends it and makes it again, so of two payments built from two copies of the
database only one can ever confirm, a PSBT signed long ago and forgotten included.

- **At first start** the hub makes the anchor from the wallet's first coins, and pays nobody until that
  is 6 blocks deep. A new hub therefore needs a little in its wallet (11,000 sats) before its first
  distribution; a matured coinbase will do. `/health`'s `payments.waiting` says what it waits for.
- **Never spend it yourself**, nor use its address. Merges, sweeps and fee bumps leave it alone.
- **At start, and at each block,** the hub reads what the wallet spent. Until it has read it once, it gives
  out no work, however long that takes: `/health` says so after two minutes. Look at `bitcoind` and its
  wallet then. A spend its database has no record
  of freezes payments, and snapshots and jobs with them, so that a restored hub does not sign a second
  snapshot under a number it already used. `/health` keeps the reason in `payments.payments_frozen`, and
  `hb_payments_frozen` and `hb_ledger_frozen` are 1. Miners are not paid, and are not given work, until you
  reconcile.

A database from before this version that has paid already freezes once at its first start: check that
its payments are the wallet's, then `--adopt` them.

To reconcile, stop the hub and ask what it does not know. With Compose, `docker compose --profile hub
stop hub`, then `docker compose --profile hub run --rm hub hb-hub --config /etc/hashbridge/hub.toml reconcile …`.

```bash
hb-hub --config hub.toml reconcile --dry-run            # writes nothing, reads a copy of the wallet's state
hb-hub --config hub.toml reconcile --dry-run --adopt    # what --adopt would do
hb-hub --config hub.toml reconcile --adopt --snapshot-seq 41233
```

| Option | For |
| --- | --- |
| `--adopt` | A payment the chain has, 6 blocks deep, and the database lost: written back, and each miner debited what it paid them. Also a move of the wallet's coins between its own addresses |
| `--void-conflicted TXID` | A payment the database holds whose coins another transaction spent, 6 blocks deep: its miners are owed again. Refused while any fee bump of it, or a PSBT your signer may still hold, can confirm |
| `--ignore-operator-spend TXID` | A spend that was yours and paid no miner. Refused for one that pays a miner |
| `--snapshot-seq N` | After a restore: the highest snapshot number anyone holds from this hub (a relay, the node, a miner's auditor), so that the next is past it |

A transaction has to be 6 blocks deep first, since a shallower one can still be undone: run the command again
then. Payments open again only when nothing is left unaccounted for, and the command says what is. A dry run
needs a database this version has started on once, since it upgrades nothing.

An output of 1,000 sats that somebody sends to the anchor's address is not taken for the anchor: `reconcile`
follows the payments from the first anchor on. If it finds a second such chain with an anchor nothing has spent,
two hubs have paid from one wallet, and it opens nothing, though it knows one of the two. Stop the other hub for
good, spend its anchor to another of the wallet's addresses, wait 6 blocks and reconcile again with `--adopt`. If the second chain was never a
hub's, name its first transaction in `--ignore-operator-spend`: once is enough, later runs remember it.

**A witness file.** `[wallet] witness_file` appends each payment, and whom it pays, to a file before the
payment leaves. Keep it on a volume that is not restored with the database: `reconcile` then reads from it
what a lost payment settled, and need not work it out from the scripts paid, which fails where two miners
share one or a miner is not in the old database at all. A line whose amounts are not what the transaction
paid each miner's script is refused, and so is one that was altered since the hub wrote it, or that gives a
script to another miner than the database knows it as. While the file cannot be written nothing is paid.

## Mode B eHash (experimental)

Amendment 54. A hub can mint eHash, Cashu tokens in sats, for the miners whose binding
says mode B: each mints its settled balance at `/ehash/blind`, passes tokens on, and
redeems them on chain from your next distribution. It is an experiment and not for real
funds: eHash is your IOU, the legal questions of phase plan 3.8 are open, and mainnet is
refused unless you set `HB_ALLOW_MAINNET_EHASH=1` (exactly `1`) beside `HB_ALLOW_MAINNET=1`.

`scripts/hub-up.sh --mint` turns it on: it writes `HB_EXPERIMENTAL_EHASH='1'` to `.env`
(without it `hb-hub run` refuses `[ehash] enabled`), a fresh `config/ehash.seed`
(`0600`; `hb-hub ehash-init --out FILE` makes one by hand, and `--force` replaces one), the `[ehash]` section of
`config/hub.toml` (every key in `examples/hub.toml`), and starts the `mint` profile: a
`cdk-mintd` (pinned `cashubtc/mintd:0.18.4`) on `127.0.0.1:${HB_MINTD_PORT:-8085}`, set up
from `config/mintd.toml` with its two BIP-39 mnemonics and the RPC password in
`config/mintd.env` (`0600`). Only its first start may create its BDK wallet: if its wallet
database is lost later, it stops rather than start an empty wallet; restore the volume. The hub's own mint does not need it. Run on an existing
install, `--mint` adds the section and keeps every file already written. Back up
`config/ehash.seed` and `config/mintd.env` with the hub key: a lost seed cannot be made
again, and the tokens it signed could no longer be checked or redeemed.

What to watch:
- `/ehash/liabilities` lists, per daily keyset, what was issued and burned, and the eHash
  account's balance, which must equal their difference. The hub checks this at startup,
  with each keyset's id against its seed and its public lists against its counters, and
  refuses to start if any differ: it fails closed rather than mint on books that do not add
  up. Auditors check the same as rule 12(c). A swap or redemption that would burn more of a
  keyset than it issued is refused with 503 and logged as an alert.
- `max_outstanding_sats` (default 10,000,000) bounds what can be outstanding at once:
  past it, mints are refused (NUT error 11005). Keep it no larger than you could redeem.
- A redemption is paid by the next distribution, from the wallet that pays mode A: keep
  the wallet funded for `outstanding_sats` as well as the balances you owe.
- `hold_days` (default 7, at most 14) is how long a mode B balance waits to be minted;
  past it, mode A pays it on chain. Auditors wait the same before rule 5 counts it.

To wind down, set `max_outstanding_sats = 1` and restart: new mints are refused while
swaps and redemptions go on. Once `/ehash/liabilities` shows nothing outstanding, set
`enabled = false`: `/ehash/*` then answers `501`, and every mode B balance is paid by mode
A. Disabled earlier, the tokens still out cannot be redeemed until the mint is back.

## Keys

| Secret | Where | If it leaks |
| --- | --- | --- |
| Hub key | `config/hub.nsec` | Someone can sign receipts and snapshots as you. Rotate it (below) |
| Bitcoin wallet | `bitcoind`'s `hub` wallet | Your miners' balances are spendable by the thief. Keep only a window's worth in it |
| RPC password | `.env` and `config/` | Whoever reaches the port controls your node's wallet |
| Node link token | `config/hub-ipc-token` | Someone could mine through your node, from inside your network |
| Mint seed (mode B) | `config/ehash.seed` | Someone can sign eHash as your mint, and redeem it against your wallet. Stop minting; there is no rotation yet |
| mintd mnemonics (mode B) | `config/mintd.env` | The cdk-mintd beside the hub, and its BDK wallet, are the thief's |

The hub key signs; it holds no money. The payout address's key stays in Bitcoin Core,
and changing the payout address is delayed by `payout_change_delay_blocks`, published
in `GET /hub`, so a stolen hub key cannot redirect payouts at once.

### Rotating the hub key

Do this after a suspected leak, or on a schedule. Make the new key, stop the hub, wait
for `rotate-key` to agree it has stopped, then start on the new key:

```bash
(umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > config/hub-2.nsec)
```

(As root, also `chown 10001:10001 config/hub-2.nsec`: see **Secrets** under [Install](#install).)

```bash
docker compose --profile hub stop hub
```

```bash
docker compose --profile hub run --rm hub hb-hub --config /etc/hashbridge/hub.toml rotate-key --new-key-file /etc/hashbridge/hub-2.nsec
```

```bash
sed -i 's#^hub_nsec_file = .*#hub_nsec_file = "/etc/hashbridge/hub-2.nsec"#' config/hub.toml
```

```bash
docker compose --profile hub up -d hub
```

The old key signs a rotation event naming the new key, and the new key signs a
confirmation, both kind 1382. From each path's next snapshot on, only the new key counts.
Old receipts keep verifying under the old key. Relays get both events, auditors follow the
chain from whichever key they know, and the web UI tells miners the key changed, so
announce it where your miners will see it.

`rotate-key` refuses within 90 s of the database's last snapshot, since a running hub would
keep signing with the old key. The database then opens only for the new key: the old one is
refused with a message saying why.

If the old key was stolen, the thief can still sign what looks like your hub's history
up to the rotation: rotate fast. They cannot sign past it without being caught by any
auditor reading your relays, because the audit stops on a rotation the hub does not serve.

## Relays

List at least two relays in `[identity] relays`, ideally one of your own (`--own-relay`):
a relay you chose could otherwise censor the evidence against you. The hub publishes its
announcement (38382), snapshot headers (38381: every upstream snapshot, and every
federation snapshot a hub-share referenced), rescales (1380), upstream terms (1383) and
key rotations (1382), and applies payout bindings (38380) it finds there. Each relay has
its own cursor in the database, for what it publishes and for the bindings it takes, so
one that was down catches up. A relay being down costs the hub nothing else: it never
waits on one. Upstream headers run to about 2,900 events a day at the default refresh,
which public relays may rate-limit: the hub slows down when told to, and resumes.

Anyone can send a binding, over a relay or `POST /binding`, so the hub bounds them: at
most 4 KB with an empty content, dated no more than 10 minutes ahead of the hub's clock, a
standard payout script (P2PKH, P2SH, P2WPKH, P2WSH or P2TR), and six an hour for one key.
It keeps a miner's active and pending binding, not the ones they replaced (those stay on
the relays). Keys that have bound and not yet mined hold at most 5,000 bindings between
them, each kept 30 days from its last; with that many, a new one takes the place of the key
the hub bound longest ago, which binds again if it still means to mine (once a key has
mined, its binding stays). An alias a miner moves off stays theirs for 30 days. A change of
payout script is refused while the hub has read no tip from Bitcoin Core, since its delay
is counted from the tip.

## Monitoring

Grafana is on `127.0.0.1:3000` (user `admin`, password in `.env`), with the **HashBridge
hub** board, and Prometheus on `127.0.0.1:9090` with the rules in
`docker/monitoring/alerts.yml`. Neither is published beyond the host. Point Prometheus's
`alerting:` at your Alertmanager to be told. The ones to act on at once:

| Alert | Meaning |
| --- | --- |
| `ReceiptsBehindShares` | A share has no receipt: audit rule 2 fails on this |
| `SnapshotStale` | No fresh snapshot, so no fresh jobs |
| `NodeUnresolvableFork` | Your node cannot follow the federation's share chain, and will not by itself: [resync it](#resyncing-a-node-that-cannot-follow-the-share-chain). Your miners are on standalone work meanwhile |
| `StandaloneFallback` | Off the federation for more than 5 minutes. Expected while joining |
| `WindowPayoutUnattributed` | A block paid your address and no window on your node explains it. A few after a known partition are normal; those sats stay with the hub and no rule covers them |
| `PaymentsFrozen` | The wallet spent something the database does not know: nobody is paid, and no work given out, until you [reconcile](#the-payment-anchor-and-hb-hub-reconcile) |
| `UpstreamExposureStopped` | The hub owes, or may come to owe, more for upstream work than its limits or its wallet allow: fund the wallet, or see why the pool pays short. Miners are on the federation meanwhile |
| `UpstreamLinkDown` | The SV2 pool or its JDS is unreachable |
| `UpstreamOnBackup` | The hub mines for a backup pool: its primary stopped taking jobs |
| `RelayDisconnected` | Proofs are not reaching a relay you promised |

`hb_share_rejections_total` counts rejected shares by `reason`: `job_not_found` and `stale` (work on a
job the hub has moved on from), `duplicate`, `low_difficulty` (below the session's difficulty), and
`invalid`, which the hub also logs with what was wrong (`ntime` out of range, a bad extranonce, version
bits outside the mask), at `info` at most once a minute and at `debug` otherwise. A few stale and
low-difficulty shares after a new block or a difficulty change are normal: every share on one job (one
header space, whichever of its ids it names) is credited at one difficulty. A lower difficulty comes at
once, with the job again under a new id; a higher one comes with the next job. So does a burst of
`job_not_found` when the hub restarts under a miner, which sends the shares it held for its old
connection. Duplicates and shares on a job not found are logged with their detail, twenty a minute and a
count of the rest: what the duplicate repeats (the same submission, the same header on another live job,
or a share in the store), how long ago, and every id the miner was sent that job under, how often and
when; for a job not found, whether the miner was sent that id and whether the hub still has its job. A
miner sends a job's shares again when it is sent the job again; the hub sends none twice.

`hb_window_folded_scripts` and `hb_window_folded_weight` say how much of the last window that paid the
hub was paid through a hub's own output instead of the coinbase, being dust or past its 500 outputs, and
`hb_window_dropped_scripts` and `hb_window_dropped_weight` what the coinbase could not pay at all, more
than 500 hubs sharing it: `hb_window_scripts` and `hb_window_weight` are the whole. They count the
window, every hub's shares, not yours alone. A hub that was itself dropped was paid nothing by that
block and owes nothing for it.

While the hub mines standalone, its node gone, it records which snapshots its standalone jobs pay and
serves them at `GET /federation/fallbacks`; your miners' auditors leave that work out of rule 7 and
report how long it lasted. A share chain reorganisation that reaches blocks the hub has already paid,
as a partition does when it outlasts coinbase maturity, makes the hub decide those blocks again: the
alert "the share chain changed under N paid blocks" says how many were corrected, and
`hb_node_reattributed_blocks_total` counts them. A miner credited less than before has a lower, perhaps
negative, balance until later credits make it up. After a restart the hub checks the blocks it paid in
the last day the same way, since it cannot know what changed while it was down.

## The database

The hub keeps its state in one SQLite file (`[storage] db_path`), in WAL mode.
The schema is the hub DDL from `03 - Reference Schemas.md` ("Database schema"),
created on first start; `hub_meta.schema_version` is `19`. Version 2 lets a
binding have no event (a miner that mines as its address, ADR-006 §6).
Version 3 adds `snapshots.version`, the snapshot format (version 2 commits
each miner's donation rate in its leaf; `implementation-status.md` amendment
15). Version 4 keeps a ledger per path (amendment 16): `ledger_state`,
`scores`, `snapshots`, `rescales`, `receipts`, `shares`, `workers` and
`ledger_entries` hold rows for the upstream path too, `standalone_blocks`
gains `path`, and receipts are indexed by `(npub, path, seq)`. An older
database is upgraded in place when the hub opens it: the snapshots it holds
stay version 1, with the same roots, everything in it is federation, and it
gains an empty upstream ledger. Version 5 adds the SV2 upstream link's tables
(amendment 18): `pool_shares`, each share sent (or meant to be sent) to the
upstream pool with the pool's verdict, and `upstream_outages`, each interval
the pool or its JDS was unreachable or refused custom jobs; an older database
gains both, empty. An outage still open when the hub stopped is closed at its
next start. Version 6 adds the upstream path's FPPS accounting (amendment 19):
`upstream_terms` (the hub's kind-1383 terms chain), `upstream_rates` (each
settled UTC day's rate), `upstream_days` (each miner's obligation per day and
terms version, as credited), `upstream_payments` (the pool's payments to the
hub, as the chain shows them) and `ledger_entries.period_day` (the day an
upstream credit is for), with a partial index on upstream receipts' time for
a day's settlement (now `receipts_upstream_work`, which covers what the
settlement reads; it replaces `receipts_upstream_time` on open, built once on a
large table); an older database gains them on open. Version 7 adds `split_auto` (amendment 20): each UTC day's
`split=auto` federation fraction as the hub computed it from the share chain,
with its inputs; an older database gains it, empty. Version 8 adds
`key_rotations`. Version 9 adds `distributions.raw`, the transaction Bitcoin
Core's wallet signed for a distribution, written before it is sent; what an
older database holds was sent with `sendmany` and has none. Version 10 adds
`federation_fallbacks` and `fallback_snapshots`: each stretch a federated hub
mined standalone and the snapshots its standalone jobs paid, served at
`GET /federation/fallbacks` (amendment 33); an older database gains them,
empty, and a fallback open when the hub stopped is closed at its next start.
Version 11 adds `pool_shares.pool` (the pool a share went to; empty on older rows) and
`upstream_pool_periods` (TDR 06b): each period the hub mined for a pool, closed at its
next start if it was open when the hub stopped.
Versions 12 to 15 are in `implementation-status.md` (amendments 47, 48, 53 and 54). Version 16
(amendment 62) adds `pending_blocks` (each block found, until `bitcoind` answers for it),
`spend_journal` and `spend_allocations` (each payment, hash-chained, and whom it settles),
`account_settled`, and `upstream_open_work`, `upstream_luck` and `upstream_forwarding` (what the hub may
stand to owe upstream); an older database gains them on open, its unsettled work counted once from
its receipts.
Version 17 adds the work clock and daily routing totals. Version 18 migrates
those totals in place. With an active signed Nostr binding, the first accepted
share pins the split for that miner and account for the UTC day. Address-only
workers have separate totals for each declared split, so a share sent to a public
address cannot pin another worker's routing choice.
An older hub build refuses a database of a newer version.

- **Hot path in memory, every share durable.** The score ledger, bindings,
  payouts and the snapshots of the live job sets are held in memory and loaded
  at startup. Each accepted share is committed in one transaction before
  `mining.submit` is answered: the `shares` row, the signed `receipts` row, the
  miner's `scores` row and `ledger_state`. A new snapshot is committed before
  the job that commits to its root is issued. Window payouts, ledger entries,
  distributions and bindings are written when they happen.
- **Not durable:** worker counters (`workers.accepted/stale/rejected`,
  `best_share_diff`) and miners' `last_seen_ms` are flushed on every template
  refresh, so a crash loses at most one refresh interval of those counters.
  Hashrate estimates restart from zero.
- **Fail-stop.** If a write fails (disk full, I/O error) the hub stops
  accepting shares, issuing jobs and paying distributions, raises an alert and reports
  `ok: false` on `GET /health`. It never hands out a receipt it did not store,
  nor sends a payment it did not record.
  Fix the disk and restart the hub. A Bitcoin block found at that moment is sent to `bitcoind` all the same.
- **Room for a block.** The hub pauses new jobs below `storage.min_free_mib`
  (default 2048 MiB). Each disk sample updates the remaining receipt budget at
  1,200 bytes per receipt above this reserve. This is the default when
  `storage.max_receipts_per_day = 0`. A positive value sets a fixed UTC-day cap
  across both paths and adds a minute of average writes to the reserve.
  Setting `min_free_mib = 0` disables disk checks and the disk-derived budget.
- **Bound to one hub key.** `hub_meta.hub_npub` records the key that created
  the file; the hub refuses to open a database that belongs to another key.
- **Scoring terms.** At creation the hub stores `ledger.q_work` (default 67,108,864,
  allowed 2^16 through 2^40) and `ledger.alpha_fp` (default "18446743798831644672",
  allowed 2^63 through 2^64 − 2^24). The pair must also allow the weight of
  a share at the maximum Stratum difficulty of 1,073,000,000 after compact
  target rounding. The signed `/hub` response publishes the stored
  values. Changing the configuration leaves existing ledgers and legacy v1 scoring
  intact. The v2 multiplier decays by 1 − 2^-26 per difficulty-1024 quantum.
  The default window covers about 2^68 hashes, or 3.4 days at 1 PH/s,
  8.2 hours at 10 PH/s, 49 minutes at 100 PH/s and 5 minutes at 1 EH/s.

Departures from the reference DDL, all forced by retention or the engine:

| Table | Change | Why |
|---|---|---|
| `receipts` | keyed by integer `seq` (the API paging cursor), `share_hash` UNIQUE; adds `local_target`, `d_fp_after` | the signed receipt must be rebuilt byte for byte for `GET /receipts` |
| all | no `REFERENCES` clauses | `shares` is pruned after 24 h while `receipts` and `hub_shares` that point at it are kept for weeks |
| `shares` | `local_target` is the compact nBits integer, `extranonce2` holds extranonce1‖extranonce2 | matches the receipt; the dedupe key needs both extranonces |
| `distribution_outputs` | adds `script` | the payout script paid |
| `distributions` | adds `raw` (schema 9) | the transaction Bitcoin Core's wallet signed, recorded (`built`) before it is sent, and sent from here if the hub stops first |
| new | `hub_meta`, `binding_state`, `aliases`, `pay_scripts`, `standalone_blocks` | engine state the reference schema has no table for |
| new (schema 5) | `pool_shares` (`share_hash`, the hub's `job_id`, the pool's `pool_job_id` and `channel_id`, the compact pool `target`, `seq`, `verdict` = `pending`, `submitted`, `accepted`, `rejected`, `unconfirmed` or `dropped`, `code`, the accepting batch's `ack_seq`, `block`, `created_ms`, `updated_ms`), `upstream_outages` (`start_ms`, `end_ms`, `routed_ms`: when split ports went to the federation, `reason`) | the upstream pool's verdicts and outages (TDR 06 section 5.2), served by `GET /upstream/statements` and `/upstream/outages`; the reference schema's `pool_shares` comes with step 5 |
| new (schema 7) | `split_auto` (`day`, `from_day`, `terms_seq`, `share_interval_s`, `target_blocks_per_month`, `floor_bps`, `lo_height`, `hi_height`, `shares`, `left_out`, `first_height`, `first_time`, `last_height`, `last_time`, `mean_q64`, `expected_milli`, `f_bps`, `computed_ms`) | `split=auto`'s fraction for each UTC day, computed once from the day before's shares (TDR 06 section 5.4): served by `GET /split/auto`; never pruned (a row a day) |
| new (schema 6) | `upstream_terms` (`seq`, `event_id`, `created_at`, `effective_from`, `raw_event`), `upstream_rates` (`day`, `source` = `day`, `previous` or `tip`, `from_day`, `blocks`, `first_height`, `last_height`, `subsidy_sats`, `fees_sats`, `reward_sats`, `bits`, `settled_ms`), `upstream_days` (`day`, `npub`, `terms_seq`, `work`, `receipts`, `snapshot_seq`, `donation_bps`, `value_sats`, `gross_sats`, `donation_sats`, `fee_sats`, `net_sats`, `settled_ms`), `upstream_payments` (`txid`, `vout`, `sats`, `height`, `block_hash`, `block_time`, `day`, `seen_ms`); `ledger_entries.period_day` | arrangement 1's FPPS accounting (TDR 06 sections 5.5 to 5.7): served by `GET /upstream/terms`, `/upstream/days/:miner` and `/upstream/statements`; `hub_meta` keeps the payment scan's next height and last hash |
| new (no schema bump) | `block_rewards` (`height`, `block_hash`, `block_time`, `subsidy`, `totalfee`) | each block's `getblockstats` as the payment scan read it, for the day it is dated in to settle without the node's copy of the block, which a pruned node drops; rows go once no day left to settle can count them. An older build ignores the table |

All u128 values (scores, `D`, totals, rescale factors) are decimal strings.

### `split=auto`

A split port offers `split=auto` (and may have `[split] default = "auto"`) only
on a hub with `[upstream]`, whose terms (kind 1383) publish the parameters, and
`[sidecar] api_url`, the HashBridge node's read API; without them the hub
refuses that default at start and `split=auto` at authorize. Each UTC day the
hub reads the day before's main-chain shares from the node's `/share_headers`
(each share's own time, which dates it, its share target and its Bitcoin
target; shares whose Bitcoin target is more than 4x from the day's median are
left out, `left_out`), once that day is final on the share chain (a few minutes after midnight at 10-second shares),
and routes auto workers upstream at `1 - f` for the rest of the day; until
then, and on a day the share chain does not finalise (the federation stalled),
at the floor. `GET /split/auto?from=&to=` serves each day's value with its
inputs; `/hub` shows today's (`split.auto.today`), and the metrics are
`hb_split_auto_upstream_bps` and `hb_split_auto_pending`. The keys are
`[split] auto_target_blocks_per_month` (default 10), `auto_floor_bps` (1000)
and `auto_share_interval_secs` (10, the share chain's target spacing); a change
is a terms change and takes effect 24 h after the hub starts with it, from the
first UTC day that starts after that. Work credited during an upstream outage
does not count in the day's routing (audit rule 10 leaves the outage out
too), so a split worker's day is balanced over the hours the pool was up.

### Configuration

```toml
[storage]
db_path = "/data/hub/hub.sqlite"
synchronous = "full"                       # or "normal"
group_commit_ms = 2                        # coalesce Stratum submits (0..=50 ms)
retention_shares = "max(2 windows, 24h)"
receipts_days_after_maturity = 30
```

- `db_path` unset gives an in-memory database (tests and devnets only).
- `synchronous = "full"` (the default, amendment 46) fsyncs every SQLite
  commit so issued receipts survive a power loss without tripping audit
  rule 2. Stratum share submissions coalesce for up to `group_commit_ms`
  (default `2`, at most `50`; `0` disables coalescing) into one transaction so
  share throughput is not capped at `1 / fsync latency`, while candidate blocks
  and hub/pool shares bypass the wait with 0 ms delay. Note that `"full"`
  fsyncs every store write under the engine lock (ticks, bindings, and API
  writes as well as share batches); on a slow or virtualised disk where fsync
  stalls matter more than power-loss durability, `"normal"` fsyncs only at WAL
  checkpoints and before payments. After a power loss with `normal`, receipts
  a miner fetched in the last seconds may be missing on restart and their
  auditors will flag them; the ledger itself reloads consistently. A payment
  is the exception: a distribution or a cold sweep is fsynced when it is
  written, before it is sent, whatever this says, so a power loss cannot bring
  back balances it paid.
- The reference `hub.toml` puts the two retention keys in a `[retention]`
  table; this build reads them from `[storage]` (`retention.shares` is
  `retention_shares`). `retention.snapshots = "referenced"` is the only
  behaviour and has no key.

### Backup

Three things hold the hub's identity, funds, and accounting: `config/hub.nsec`,
the hub's wallet, and the SQLite database.

- **Hub wallet (required to spend swept/folded funds):**
  - **Default Bitcoin Core `hub` wallet:** lives inside bitcoind's Docker volume
    (`bitcoin`). Back it up online with `backupwallet`, copy the backup **out of
    the Docker volume** to off-host encrypted storage, and remove the staging
    copy inside the container:
    ```bash
    mkdir -p /backup
    docker compose --profile hub exec -T bitcoind \
      bitcoin-cli -conf=/etc/bitcoin/bitcoin.conf -rpcwallet=hub \
      backupwallet /home/bitcoin/.bitcoin/hub-wallet.bak
    docker compose --profile hub cp \
      bitcoind:/home/bitcoin/.bitcoin/hub-wallet.bak \
      "/backup/hub-wallet-$(date +%F).bak"
    docker compose --profile hub exec -T bitcoind \
      rm -f /home/bitcoin/.bitcoin/hub-wallet.bak
    ```
  - **BDK descriptor wallet (`--bdk-wallet`):** back up `config/wallet.desc`
    (or its encrypted form + passphrase).
- **SQLite database (`hubdata` volume):** stop `hub` cleanly (`SIGTERM` flushes
  WAL) and copy `hub.sqlite*` out of the Docker volume (the hub image does not
  ship the `sqlite3` CLI):

```bash
mkdir -p /backup
docker compose --profile hub stop hub
docker compose --profile hub run --rm --no-deps --user 0:0 -v /backup:/backup \
  --entrypoint sh hub -c "cp /data/hub/hub.sqlite* /backup/"
docker compose --profile hub start hub
```

Copying `hub.sqlite` while the hub runs can produce a torn copy; if you run
`hb-hub` directly on the host with `sqlite3` installed, you may use
`sqlite3 /data/hub/hub.sqlite ".backup /backup/hub-$(date +%F).sqlite"` online.
A restored backup loses every receipt issued after it was taken (which auditors
report as withheld receipts) **and loses any distribution recorded after the
backup**. The hub finds those in its wallet and freezes payments rather than pay
them twice: [reconcile](#the-payment-anchor-and-hb-hub-reconcile) it, with the highest snapshot
number a relay or a miner's auditor holds. Never run two copies of one hub.

### Upgrading an existing federated hub to the wallet-less node RPC user (E2)

Fresh federated installs created by `scripts/hub-up.sh` provision a dedicated
wallet-less `hbnode` RPC user for `hashbridge-node` with `rpcwhitelistdefault=0`
so `hb` retains full wallet access while `hbnode` is restricted to mining/chain
RPCs (`getblocktemplate`, `submitblock`, `getblockchaininfo`, `getblockcount`,
`getblockhash`, `getblockheader`, `getblock`, `getrawtransaction`,
`getnetworkinfo`, `estimatesmartfee`, `getmempoolinfo`, `getdifficulty`).
To apply this to an existing federated install:

1. Generate a new password and `rpcauth` line for `hbnode` (matching `scripts/hub-up.sh`).
2. Add `rpcwhitelistdefault=0`, `rpcauth=hbnode:<salt>$<hmac>`, and
   `rpcwhitelist=hbnode:getblocktemplate,submitblock,getblockchaininfo,getblockcount,getblockhash,getblockheader,getblock,getrawtransaction,getnetworkinfo,estimatesmartfee,getmempoolinfo,getdifficulty`
   to `config/bitcoin.conf` (before any `[testnet4]`/`[signet]` section header).
3. Update `config/node.toml` `[bitcoinrpc]` `username = "hbnode"` and `password`
   to match, then restart `bitcoind` and `node`.

### Upgrading Bitcoin Core from 28.1 to 31.2

The `bitcoind` image is Bitcoin Core 31.2; earlier versions of this repository ran 28.1. The next
`scripts/hub-up.sh` builds the new image and restarts `bitcoind` on it, with the same volume, chain
and `hub` wallet, and `config/bitcoin.conf` needs no change. Back up the wallet first (see
[Backup](#backup)).

### Resyncing a node that cannot follow the share chain

The hub's `/health` says **the node cannot follow a heavier fork of the share chain**, `node_fork` in it
is not null, and `hb_node_unresolvable_fork` is 1. The node was away, or cut off, for longer than the
share chain it keeps, and the federation went on along a branch it can no longer check. It will not
come back by itself: it has to read the share chain again.

There is no hurry. The hub has already moved its miners to standalone jobs, which pay your own payout
address when they find a block, credited as always; it has declared the stretch in
`GET /federation/fallbacks`, so auditors leave it out; and it holds the payment of federated blocks until
the node is well. So a second node syncs beside the first, and takes over when it is done.

> **Never delete, move or restore the hub's database (`hub.db`; `hub.sqlite` in the `hubdata` volume) to
> fix this.** It is not the share chain. It holds what you owe your miners, their receipts and what you
> have paid: without it the hub cannot pay them, and every audit of it fails. Never run
> `docker compose down -v` or `docker volume prune` here either: both take `hubdata` and the `hub` wallet
> with them. Nothing below touches the hub, `bitcoind` or their volumes.

The node's volume is `nodedata`, or what `HB_NODEDATA` in `.env` names; the other of `nodedata` and
`nodedata-b` is the spare. This moves from the first to the second (swap them if `.env` already says
`nodedata-b`):

1. **Look.** `curl -s http://127.0.0.1:8080/health` names the fork. If the federation itself has split, or
   other operators see the same, stop and agree with them which branch is the federation's first.
2. **Start a second node** on the empty spare volume, with the same image and configuration. Because the
   live `node` service holds the static IP `10.233.248.3` on the `audit` network (`docker-compose.yml`),
   a second `docker compose run ... node` would collide on that address; attach the resync container only
   to the Compose default network (`<project>_default`) and read `HB_UID:HB_GID` from `.env` (a root-run
   install uses `10001:10001`, not `$(id -u)`):
   ```bash
   PROJECT="$(basename "$PWD" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9_-')"
   HB_UID="$(awk -F= '/^HB_UID=/{gsub(/[\x27"]/, "", $2); print $2}' .env 2>/dev/null || true)"; HB_UID="${HB_UID:-10001}"
   HB_GID="$(awk -F= '/^HB_GID=/{gsub(/[\x27"]/, "", $2); print $2}' .env 2>/dev/null || true)"; HB_GID="${HB_GID:-10001}"
   HB_NODE_IMAGE="$(awk -F= '/^HB_NODE_IMAGE=/{gsub(/[\x27"]/, "", $2); print $2}' .env 2>/dev/null || true)"; HB_NODE_IMAGE="${HB_NODE_IMAGE:-hashbridge-node:0.1}"
   docker volume create "${PROJECT}_nodedata-b" >/dev/null
   docker run --rm --user 0:0 --entrypoint chown \
     -v "${PROJECT}_nodedata-b:/p2poolv2" \
     "$HB_NODE_IMAGE" -R "${HB_UID}:${HB_GID}" /p2poolv2
   docker run -d --name node-resync --network "${PROJECT}_default" \
     --user "${HB_UID}:${HB_GID}" -e RUST_LOG=info \
     -p 127.0.0.1:46885:46884 \
     -v "$PWD/config/node.toml:/etc/p2poolv2/config.toml:ro" \
     -v "${PROJECT}_nodedata-b:/p2poolv2" \
     "$HB_NODE_IMAGE"
   ```
   (If you override the Compose project name with `COMPOSE_PROJECT_NAME`, use that for `PROJECT`.) If the
   spare volume holds an earlier resync's node, it goes on from there.
3. **Wait for it** to reach the federation's tip: compare `chain_tip_height` with another hub's node, and
   `ok` must be true.
   ```bash
   curl -s http://127.0.0.1:46885/chain_info; curl -s http://127.0.0.1:46885/health
   ```
   If it reports the fork too, its peers are on the losing branch: add a peer you know to be on the other
   to `dial_peers` in `config/node.toml`, and start this step again.
4. **Cut over.** Two nodes must never have one volume open, so the second stops first:
   ```bash
   docker stop node-resync && docker rm node-resync
   echo "HB_NODEDATA='nodedata-b'" >> .env     # edit the line if there is one
   docker compose --profile hub --profile federation up -d --no-deps node
   ```
5. **Check.** Within a minute the hub links to it: `/health` has `node_fork` null and no
   `standalone_fallback`, and `GET /federation/fallbacks` has closed the stretch. The hub reads the share
   chain again and pays the federated blocks it held.
6. **To go back**, set `HB_NODEDATA` to what it was and repeat the last command of step 4: the old volume
   was never written to by any of this. Once the hub has run on the new one for a day or two, the old one
   can go. Name it in full, and read the name twice: `docker volume ls` lists it as
   `<project>_nodedata`, beside `<project>_hubdata`, which must stay.

A hub run without Compose does the same: a second node with another `[store] path`, other ports and an
empty data directory, then `[sidecar] node_url` and `api_url` pointed at it, or the directories swapped
with both nodes stopped.

### A node built with other rules

The hub's `/health` says **the node was built with other rules than the federation's**, `node_rules` in
it names what differs, and `hb_node_other_rules` is 1. The node's own `/health` gives the
`ruleset_version`, `max_payees` and `max_uncles` it was compiled with, and they are not those of
`config/network.toml`. The genesis hash does not show this, since it commits neither. The hub mines
standalone meanwhile, declares it, and holds federated blocks, as it does for a fork.

Check that `config/network.toml` is your federation's file and that `HB_RULESET_VERSION`,
`HB_MAX_PAYEES` and `HB_MAX_UNCLES` in `.env` are what it says (a file with no `ruleset_version` is
1, 256 and 3), then build the node again:

```bash
docker compose --profile hub --profile federation up -d --build --no-deps node
```

The hub goes back to the node's work by itself. If the node had joined a share chain under the wrong
rules, resync it as above. A node from before it reported its rules says nothing of them: the hub mines on
it, and on a ruleset-2 chain logs that it cannot tell.

### A node that refuses the hub's payout lists

The hub's `/health` says **the node refuses the hub's payout list**, `node_root_refused` in it gives the
node's reason, and `hb_node_root_refused` is 1. The link is up, and the node stays on the last list it
took, which its work goes on paying. After three refusals in a row the hub mines standalone and declares
it. It names the same list again at each refresh, freezes another every ten minutes, and goes back by
itself once the node takes one.

The usual reason is a list longer than the node takes: a node built with other rules that does not say
so. Check it as above. Otherwise report the reason: a list the hub makes keeps to its parameter file.

### Notes: Upstream Stratum V1 and `--own-relay` bind

- **Upstream Stratum V1 pools (`protocol = "sv1"`):** Stratum V1 runs over
  unencrypted TCP; prefer Stratum V2 (`protocol = "sv2"`) whenever an upstream
  pool supports it.
- **Local Nostr relay bind (`HB_RELAY_BIND`):** For `--own-relay` without
  `--tls`, `scripts/hub-up.sh` sets `HB_RELAY_BIND='0.0.0.0'` in `.env` so
  miners can reach the local Nostr relay on `${HB_RELAY_PORT:-7777}`.

## Retention jobs

They run inside the hub and delete 50 rows at a time (5 snapshots, each of which holds every miner's
leaf), for at most a fifth of the time and 50 ms at a stretch, so a large prune never holds the engine
lock for long. That allows about 1,000 rows/s on the disk measured, and a hub of 133 shares/s has to
delete 266 rows/s.

| Job | When | Deletes | Keeps |
|---|---|---|---|
| Shares | hourly | `shares` accepted before the cutoff | rows a `hub_shares` row references |
| Snapshots | hourly, per path | snapshots with `referenced_by IS NULL` whose job set is stale (template older than every live job of the path), except the path's newest | every referenced snapshot; on the upstream path also the last snapshot of each UTC day, the one current at its close |
| Receipts | daily | federation receipts whose credit is in a snapshot paid by a block that matured at least `receipts_days_after_maturity` days ago, and that are themselves that old | everything else, every upstream receipt included (their retention comes with upstream payouts, TDR 06 step 5) |
| Hub-shares | daily | `hub_shares` and `hub_share_proofs` sent more than `hub_share_days` ago (90 by default, 0 keeps them) | hub-shares that were blocks |

Never deleted: `ledger_entries`, `distributions`, `distribution_outputs`,
`window_payouts`, `payout_shares`, `rescales`, a miner's active and pending binding, and
referenced snapshots. (A binding a miner replaced goes as it is replaced, and the binding
of a key that never mined 30 days after its last: see [Relays](#relays).) `pool_shares` and `upstream_outages` are not pruned yet
either: the upstream statements of TDR 06 step 5 read them. `pool_shares`
grows by one row per share that meets the pool's target, a small fraction of
all shares unless the pool's difficulty is close to the hub's.

- **Share cutoff.** On a v2 ledger, the default `"max(2 windows, 24h)"` keeps
  24 hours of shares. A work quantum can span many shares, so only the duration
  applies. Legacy ledgers also keep two decay windows, capped at 131,072
  rows per path. A plain duration (`"36h"`, `"2d"`) works on either version.
  The hourly job reads bounded batches in row ID order and skips shares still
  referenced by hub-shares.
- **Receipt cutoff.** A receipt with `snapshot_seq = s` is first committed in
  snapshot `s + 1`. The daily job takes the newest snapshot paid by a block that
  matured at least N days ago and deletes the receipts committed in it or
  earlier, oldest first. Receipts that no matured block has paid yet are kept.
  The decaying ledger keeps a trace of every share in every later snapshot, so
  "the last block that paid their epoch" (Reference schemas) is read as the
  first matured block whose snapshot includes them; N days is the window
  auditors have to fetch and check them. `GET /hub` publishes N as
  `receipts_retention_days`.
- **Hub-share cutoff.** A share can be paid for as long as it is in the window, about 15 days, so
  `hub_share_days` is at least 30. `GET /hub` publishes it, and an auditor starts its federated scan
  there and says how many blocks it left out: a block older than that cannot be checked, nor can a
  newer one whose window reaches back past it, so the last 15 days of a hub's retention are the ones
  it gives up. A miner should audit at least every `hub_share_days` less 15.
- **Pruned snapshots** answer `410 Gone` on `GET /ledger/{seq}` and
  `GET /proof/{seq}/{npub}`. Unreferenced snapshots stay readable for up to an
  hour after their job set goes stale, which covers late `SnapshotReferenced`
  messages from the sidecar.

## Load test

`hb-loadtest` (and the ignored test `load_2000_workers_60s`) drives one hub's
`Engine` in process: simulated workers grind real proof of work at the minimum
share difficulty (1/65536, weight 1) against the hub's live jobs and submit
through `Engine::submit`, so every share takes the production path (dedupe,
PoW check, ledger credit, signed receipt, SQLite commit). A driver thread ticks
and refreshes as `stratum::run_driver` does. Stratum framing and TCP are not
in the loop; `01 - Build Spec.md` (hub sizing) cites Hydrapool holding 2,000
connections at about 1% CPU, so the engine and the database are the parts worth
measuring. The simulated chain never finds a block at the configured
difficulty, so no payouts run during the test.

At the regtest minimum difficulty a share costs 65,536 double-SHA256 hashes on average,
so 133 shares/s needs about 8.7 MH/s of CPU grinding. Without SHA-NI that is
more than an 8-thread desktop delivers even with midstate hashing, so the
short test **pre-grinds**: before the clock starts it grinds every worker's
shares against the first job, which stays live for 8 refreshes, then submits
them on schedule. The engine still checks each share's proof of work. Long
runs (`--duration` beyond about seven refreshes) grind live, and the achieved
rate is then this machine's hash rate.

```bash
scripts/cargo.sh test --release -p harness --test load -- --ignored --nocapture
scripts/cargo.sh run --release -p harness --bin hb-loadtest -- --duration 24h --db /target/load.sqlite
```

What it measures:

- **Shares/s** accepted, against the target `workers / share_interval`.
- **receipts == accepted**: receipt rows in the database, the engine's
  `receipts_issued` and `shares_accepted` and the generator's own count must
  all agree.
- **Snapshot commit lag**: for every accepted share, the time until the next
  snapshot (the first one whose leaves include its credit) is committed. The
  gate is p99 at most one refresh interval.
- **Submit latency**: lock wait plus `Engine::submit`, including the commit.
- **Bytes per row**: SQLite's `dbstat` per table including its indexes, after
  a WAL checkpoint.

### Results

Measured 2026-10-29 on a Windows 10 desktop, 8 logical cores, in the
`hashbridge-dev:1.88` container under Docker Desktop (WSL2 VM disk), release
build, database in the container's `/tmp`.

**2,000 workers, 60 s, pre-ground, `synchronous = normal`, 10 s refresh**
(`load_2000_workers_60s`): gate passes.

| Metric | Value |
|---|---|
| Workers / miners | 2,000 / 500 (4 workers each) |
| Shares/s (target / achieved) | 133.3 / 133.3 |
| Accepted / receipts issued / receipt rows | 8,000 / 8,000 / 8,000 (equal) |
| Rejected / stale | 0 / 0 |
| Snapshots taken | 7 |
| Snapshot commit lag p50 / p99 / max | 5,010 / 9,930 / 10,040 ms |
| Submit latency (lock wait + submit + commit) p50 / p99 / max | 0.28 / 22.4 / 53.2 ms |
| Refresh (snapshot of 500 leaves + commit + job) p99 | 28 ms |
| `shares` incl. 3 indexes | 197 B/row |
| `receipts` incl. 2 indexes | 296 B/row |
| Whole database per accepted share | 579 B |

**Same load, `synchronous = full`:** 133.3 shares/s on average and
receipts == accepted, but submit p50 4.2 ms, p99 240 ms and a worst stall of
14.7 s, refresh up to 3.3 s, and commit lag p99 10,030 ms, which fails the
gate. The disk's fsync latency is the limit (see `synchronous` above).

**Live grinding, `synchronous = normal`:** with 2,000 workers this machine
reaches 80.6 shares/s in a 40 s burst (CPU bound). A 10-minute run with
1,200 workers and the default 30 s refresh (`hb-loadtest --duration 10m
--workers 1200`) sustained 56.6 of the 80 shares/s targeted (the generator,
not the hub, fell behind) and passed the gate: 33,989 accepted = 33,989
receipts, commit lag p50 / p99 / max 14,960 / 29,730 / 30,026 ms against the
30 s refresh, submit p50 0.31 ms, p99 74 ms, refresh p99 65 ms, and 198 / 298
B per `shares` / `receipts` row, the same as the short run.

Reading the numbers:

- **receipts == accepted** held in every run, including the `full` run with
  multi-second stalls: no share was accepted without its receipt row.
- **Commit lag** is about uniform on `[0, refresh]` by construction (a share
  waits for the next refresh), so p99 is about 0.99 × refresh plus the refresh
  duration. With the default 30 s refresh the gate holds while a refresh takes
  under about 0.3 s; it took 28 ms with 500 miners.
- **The hub side has headroom.** Submit p50 of 0.28 ms puts the engine and
  database at roughly 3,000 shares/s before the lock saturates; p99 is
  dominated by WAL checkpoints and lock waits behind a refresh.
- **Not covered:** Stratum framing and TCP are outside the loop, and so are payouts: the
  simulated chain finds no block in a load test.

**24 hours, 2,000 workers, live grinding, `synchronous = normal`, 30 s refresh** (Phase 1's gate 2,
2026-11-04 on the project server: 8 cores, Xeon E5-2640 without SHA-NI, a virtual disk, with the miner
lab's stack idle beside it): gate passes.

| Metric | Value |
|---|---|
| Shares/s (target / achieved) | 133.3 / 113.9, the grinders' limit: they had every core |
| Accepted / receipts issued / receipt rows | 9,844,594 / 9,844,594 / 9,844,594 (equal) |
| Rejected / stale | 0 / 0 |
| Snapshots taken | 2,877 |
| Snapshot commit lag p50 / p99 / max | 15,030 / 29,730 / 36,340 ms |
| Submit latency p50 / p99 / max | 0.34 / 21.52 / 21,992 ms |
| Refresh p99 / max | 49.8 / 21,998 ms |
| Process memory, hours 12 to 15 | 143 to 150 MB |
| `receipts` / `shares` incl. indexes | 319 / 209 B per row, 5.2 GB in all |

It found what no short run could. The 22 s maximum was the hourly retention job: to find how old a
path's shares were, it scanned `shares` under the engine's lock, and on a path with no shares, like the
upstream path of every hub without `[upstream]`, it read the whole table. On 10 million rows that took
40 s when timed alone, and now takes 0.45 ms (`shares_path_id`). The prunes themselves were out of the
run's reach, since shares live 24 h. Timed alone (`retention_steps_are_short_on_full_tables`), a row costs
about 0.2 ms, so the old batches of 10,000 would hold the lock for 2 s each, over and over. Batches are
now 50 rows: on 3 million rows, 8.5 ms for shares and 13.6 ms for receipts on average, 175 ms at worst.

**A prune under the same load** (75 minutes on the same server, `hb-loadtest --retention-shares 5m`, so
the first hourly job, at 60 minutes, had an hour's rows to delete while shares kept coming): gate passes.

| Metric | Value |
|---|---|
| Shares/s (target / achieved) | 133.3 / 110.5 |
| Accepted / receipts issued / receipt rows | 497,227 / 497,227 / 497,227 (equal) |
| Rejected / stale | 0 / 0 |
| Pruned shares / snapshots | 363,837 / 112 |
| Snapshot commit lag p50 / p99 / max | 14,970 / 29,730 / 30,084 ms |
| Submit latency p50 / p99 / max | 0.36 / 21.16 / 135.65 ms |
| Refresh p99 / max | 63.6 / 64.5 ms |

No step took 500 ms (`hb-loadtest` logs any that does, with where its time went). An 80-minute run just before it, on which one `DELETE` removed all of an hour's
snapshots, had the same p99 and one stall of 4.16 s during a refresh. It kept no record of where that
time went, and snapshots have been deleted 5 at a time since, so that `DELETE` is the likely cause but
not a proven one; a WAL checkpoint on this virtual disk could also take that long.

## Sizing

Inputs: `W` workers, `I` seconds per share per worker (vardiff target), `M`
miners with a balance, `T_s` share retention, `N` = `receipts_days_after_maturity`,
`T_pay` the time from a share to the maturity of the first block that pays a
snapshot containing it (expected federation block interval plus 100 blocks,
about 17 h), `f` this hub's fraction of federation hub-shares, `L` leaves per
snapshot (about `M`), `S` payout script length (22 to 34 bytes).

```
R          = W / I                                   shares/s (= receipt rows/s)
shares     = R * T_s * 197 B                         rolling, T_s = 24 h by default on v2
receipts   = R * (T_pay + N days) * 296 B            rolling
snapshot   = ~200 B + L * (49 + S) B                 one row
referenced = f * 8,640/day * snapshot                grows forever (never pruned)
hub-shares = h/s * hub_share_days * 86,400 * ~1.5 KB  rolling, h = this hub's hub-shares/s
live snaps = (3600 / refresh + 8) * snapshot         rolling, unreferenced
```

Add about 10% for SQLite free pages and the WAL (it is truncated on clean
shutdown and checkpointed every ~4 MB).

Worked example, `W = 2,000`, `I = 15 s`, `M = 500`, P2WPKH scripts, `N = 30`,
`f = 10%`, 30 s refresh:

| Table | Rate | Steady size |
|---|---|---|
| `shares` (24 h) | 133 rows/s, 2.27 GB/day | 2.3 GB |
| `receipts` (30 days past maturity, `T_pay` ≈ 1 day) | 133 rows/s, 3.41 GB/day | ~106 GB |
| `snapshots`, unreferenced (1 h + live jobs) | 120/h × 36 KB | ~5 MB |
| `snapshots`, referenced | 864/day × 36 KB = 31 MB/day | +11 GB/year |

The receipt retention dominates: 30 days of receipts at the full share rate
is about 100 GB. Each halving of the share rate (doubling `I` via
`vardiff_target_secs`) or of `N` halves it. `shares` at ~200 B/row matches the
Reference schemas' 2.3 GB/day estimate (the indexes fit in the 200 B).

Worked example, `W = 25,000`, `I = 15 s` (1,667 shares/s), `N = 30`, two shapes:

| Table | 25,000 miners, one worker each | 25,000 workers on one payout address |
|---|---|---|
| `receipts` | ~1.3 TB | ~1.3 TB |
| `shares` (v2 default 24 h) | 28 to 40 GB | 28 to 40 GB |
| a snapshot (`L` leaves) | 1.78 MB | ~300 B |
| `snapshots`, referenced | 0.5 TB/year at `f` = 10%, up to 1.9 TB/year (refresh-bound) | under 0.1 GB/year |
| `workers` | 25,000 rows, a few MB | 25,000 rows, a few MB |

Receipts and shares follow the share rate, whoever mines; snapshots and ledger entries
follow the number of miners with a balance. At `I = 60 s` receipts and shares are a
quarter, about 370 GB in all. Referenced snapshots are never pruned, so a hub of
thousands of separate miners grows by terabytes a year; pruning those whose blocks are
settled and past their audits is not built.

**Share rate.** Each share is one database transaction and a signed receipt, taken one
at a time under the engine's lock. The load test held 110 shares/s (2,000 workers at
15 s, below); 1,667 shares/s is untested. Raise `vardiff_target_secs`, to 60 s for
25,000 workers (417 shares/s), and load-test at that rate before relying on it.

**Connections.** Each `[[stratum]]` port takes up to `max_sessions` connections (50,000
by default), each an open file: at start the hub raises its open-file limit to the hard
limit (Docker's default soft limit is 1,024) and holds each port's cap to its part of
that, less 256 for its own files. A full port takes a new connection in place of the one
that has gone longest without an accepted share (one that never had one first), which it
closes: connections that hold places and do no work lose them to the miners that come. A
connection must authorize a worker (or open an SV2 channel) within `authorize_timeout_secs`
(60) and is closed after `idle_timeout_secs` (600) with no share accepted, though not while
vardiff is still lowering a slow miner's difficulty (except on SV2 channels after a client
`UpdateChannel` difficulty raise, until the channel submits a valid share). On SV1 it may
authorize `max_workers_per_session` workers (4,096, for a pass-through proxy); past each
connection's first, they come from a pool of four per `max_sessions`, so all of a port's
workers take some 60 MB at most at 50,000 connections. The default
`max_sessions_per_ip` is 64 per address or IPv6 /64. Raise this for shared
proxies or farms behind NAT. The default `min_difficulty` is 1024 on mainnet,
1 on signet and testnet, and 1/65536 on regtest. Mainnet requires at least 1024.
Refused and evicted connections are logged at most once a minute per port.
`examples/hub.toml` lists the keys.

**Native Stratum V2 ingress (`protocol = "sv2"`).** A hub may expose one or more
Noise-encrypted Stratum V2 listeners beside or instead of SV1 ports. Generate a dedicated
authority key with `hb-hub sv2-key --out /secrets/sv2-authority.key` (mode `0600` on Unix;
group- or world-readable key files are refused at startup), set `[identity]
sv2_authority_key_file`, and add a `[[stratum]]` block with `protocol = "sv2"` (omit
`version_rolling`, which is SV1-only and refused on SV2 ports). The hub prints the
base58check version-1 `authority_pubkey` on `hb-hub sv2-key` and `hb-hub config-check`,
publishes it in `GET /hub` under `stratum.sv2`, and announces `["sv2_listen", path, listen,
pubkey]` plus `["sv2", pubkey]` on kind `38382`. Miners connect with `user_identity =
<address|npub|alias>[.<worker>][?<options>]` (routing options after `?` use the SV1
password grammar, e.g. `bc1q...rig1?split=auto`). Standard channels receive per-channel
`NewMiningJob`; Extended channels receive `NewExtendedMiningJob` with `extranonce_size = 4`
(`min_extranonce_size > 4` is refused). Each SV2 connection caps channels at
`min(max_workers_per_session, 256)`, exempts its first open channel from the shared
extra-channel budget, caps extra channels (`2..=N`) at `max_sessions` listener-wide and
`1,024` per IP / IPv6 `/64` when `max_sessions_per_ip = 0`, rate-limits `Open*MiningChannel`
at burst 64 / 16/s without closing healthy proxy channels, cools down `UpdateChannel` to
once per 5 s per channel, and never rate-limits valid `CloseChannel`. Federation-only ports
reserve 4,096 16-bit extranonce1 slots for upstream/split `btcagent` headroom.

**Payouts to many miners.** A distribution pays every balance due in one transaction,
and a standard transaction holds about 3,200 P2WPKH outputs. A hub with more miners due
at once than that cannot build it: the BDK wallet alerts that it is too heavy, and
Bitcoin Core's funding fails. Splitting a distribution is not built. Many workers on
one payout address are one output.

**Payouts from many small coins.** A standard transaction also spends at most about
1,465 P2WPKH coins, and a wallet of many small ones (its own fee coinbases, years of
pool payments) can hold enough for a distribution and still not fit it in one. The hub
then merges the wallet's largest coins first, at most 500 to a transaction, each to a new
change address of the wallet (never the payout address), and pays the distribution once
a block has the merges. The merges' fees come from the hub's wallet, about what spending
those coins in the distribution would have cost. Until it is paid, `/health`'s
`distribution` says what holds it up and `hb_distribution_failing` is 1
(`DistributionHeld` alerts after an hour).

`ledger_entries` depends on payouts, not shares: a block writes one entry of each kind
per account it credits (amendment 30), and a payout one per account it pays. The rows
are kept, and held in memory, for good.

**The node.** Pruned is fine. A running hub reads only recent blocks: maturity,
the block watcher's new blocks and the last day's again after a restart, and the
upstream payment scan's new blocks, whose `getblockstats` it records as it reads them
(`block_rewards`) so that a day settles without the node's copy of its blocks. After
an outage it resumes where it had settled every block (`hub_meta`
`fedwatch_scan_from`), further back if the chain changed meanwhile; blocks the node has
pruned meanwhile, or pruned from under a running watcher, are skipped with an alert,
and one among them that paid the hub and was not paid before stays unpaid. The payment
scan skips them likewise, and a day it could not read the rewards of waits, alerted,
for a node that holds them. The BDK
wallet cannot skip blocks: if the node prunes ones it has not read, it alerts and pays
nothing until a node that holds them serves it, while still sending again what it signed.
So keep the prune target well above the
longest outage you plan for: `prune=10000` keeps about six weeks of mainnet blocks.
A miner who audits from their own node needs `hub_share_days` of blocks, about 25 GB for
90 days on mainnet, or reads the chain through Esplora instead.
