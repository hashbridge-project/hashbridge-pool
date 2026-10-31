# Miner lab (private signet)

A HashBridge hub on a private signet that any Stratum V1 miner can point at:
Bitaxe, Antminer, Whatsminer, or `hb-miner` on a CPU. Everything runs in Docker:

- `bitcoind`: Bitcoin Core 28.1, official binaries verified against `SHA256SUMS`.
  Private signet with `signetchallenge=51`: anyone can mine, no signet signature,
  difficulty starts at signet's minimum and retargets every 2,016 blocks.
- `hub`: `hb-hub` in standalone mode. Stratum, signed receipts, a snapshot per job
  committed in the coinbase (`OP_RETURN "HBR1"...`), API, miner web UI, and mode A
  payouts from the node's `hub` wallet.

There is no federation sidecar yet, so every block pays the hub, which splits it by
the committed snapshot once it is 100 blocks deep.

## Bring it up

```bash
lab/up.sh 192.168.10.22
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

1. **Get an identity and bind a payout address.** The address must be a signet/testnet
   bech32 address (`tb1...`). Get one from the lab node, then run the binding step:
   ```bash
   cd lab && P=$(grep ^RPCPASS= .env | cut -d"'" -f2)
   ```
   ```bash
   docker compose exec -T bitcoind bitcoin-cli -conf=/etc/bitcoin/bitcoin.conf -rpcuser=hb -rpcpassword="$P" -named createwallet wallet_name=bitaxe load_on_startup=true
   ```
   ```bash
   docker compose exec -T bitcoind bitcoin-cli -conf=/etc/bitcoin/bitcoin.conf -rpcuser=hb -rpcpassword="$P" -rpcwallet=bitaxe getnewaddress bitaxe bech32
   ```
   ```bash
   mkdir -p bitaxe && chmod 777 bitaxe && docker run --rm --network host -v "$PWD/bitaxe:/m" hashbridge:0.1 hb-miner init --hub-api http://127.0.0.1:8080 --payout-address <tb1 address> --alias bitaxe-1 --key-file /m/miner.nsec --worker rig
   ```
   Keep `bitaxe/miner.nsec`: it is the miner's identity and signs its audits.
2. **Configure the miner** (AxeOS → Settings, or the ASIC's pool page):
   - URL `192.168.10.22`, port `3333` (AxeOS takes host and port separately; elsewhere use `stratum+tcp://192.168.10.22:3333`)
   - User `bitaxe-1.rig`. Use the alias form: a full `npub1...` username is 63+
     characters, which some firmware truncates.
   - Password: anything.
3. **Watch it work:**
   - `curl -s 192.168.10.22:8080/metrics`: shares accepted, receipts issued (should
     match), blocks found.
   - `docker compose logs -f hub`
   - Web UI `http://192.168.10.22:8080/ui/`: log in with the miner's nsec (kept in the
     browser's memory only) to see workers, receipts, balance and audit checks.

A miner without a binding is still credited and receipted, but nothing is paid
until it binds.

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
snapshots say was due (rules 1–6).

```bash
lab/audit.sh <npub or hex pubkey> <tb1 address or script hex> [donation_bps] [miner.nsec]
```

Pass `donation_bps` if the binding set one; otherwise the hub's published rate is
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
`node-a-3` and `node-b-3` volumes: each share format change (4.1, then the
payee lists of TDR 05) starts a new genesis, and the older chains stay in
`node-a`/`node-b` and `node-a-2`/`node-b-2`. Stock P2Poolv2's chain from lab
0.2 stays in the `p2pool-a` and `p2pool-b` volumes, unused.

| Node | Stratum | Dashboard and JSON API |
| --- | --- | --- |
| A | 3340 | `http://<host>:46884/dashboard` |
| B | 3341 | `http://<host>:46885/dashboard` |

For the miner, the username is a `tb1` address (P2Poolv2 pays it directly; hub
aliases don't apply) and the password can be anything. Shares need difficulty
≥ ~1,164, so use an ASIC; a CPU miner can't produce any.
`lab/fed-inspect.sh` and `python3 -I lab/fed-payout-check.py` check the
coinbases and payout splits against TDR 01. Findings are in
`docs/tdr/lab-0.2-p2poolv2-signet.md`.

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
`fed/node-a.toml`). The older Stratum proxy (ADR-005) still works against the
fork, with `stratum_url` in place of `node_url`:

```toml
[sidecar]
stratum_url = "p2pool-a:3333"
api_url = "p2pool-a:46884"
```

The hub proxies its miners into node A, commits its ledger roots in node A's
coinbases, and pays matured federated blocks from node A's window.
`lab/fed-window-check.sh <from-height>` rebuilds each paid block's window
independently and compares the hub's split with its `/window` answer. It
predates payee lists, so it only holds for blocks whose shares carry none; with
lists, the auditor below checks the windows (rules 3, 5 and 6). A miner
audits the federated path with
`P2POOL_API=http://p2pool-a:46884 lab/audit.sh <npub> <address>` (add
`FROM_HEIGHT=<h>` to skip old blocks).

## CPU smoke test

```bash
lab/test-miner.sh 60 4
```

Onboards a CPU miner from a `testminer` wallet, mines for 60 s on port 3334, and
prints shares, receipts and blocks. Verified on 2026-10-29: 69 shares, 69 receipts,
51 blocks accepted by Bitcoin Core.

## Security

This is a lab for a dedicated VM. `config/` is world-readable so the hub container
(uid 10001) can read the RPC password and hub key. The RPC port is not published
outside the Docker network. Don't reuse these keys anywhere else.
