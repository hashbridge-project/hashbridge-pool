# Miner guide

How to point a miner at a HashBridge hub, see what it earns, and check the hub is
telling the truth about it. You need a stratum URL from the hub's operator and a
Bitcoin address. Nothing else is required: no account, no app.

## Connect

In your miner's pool settings:

| Setting | Value |
| --- | --- |
| URL | `stratum+tcp://<hub>:3333` |
| User | `<your address>.<worker name>`, for example `bc1q….rig1` |
| Password | `x` |

Your address is both your identity and where you are paid. The hub binds it the
first time the miner connects, at the hub's donation rate. Workers with the same
address are one miner.

Coinbases pay listed miners directly, and the hub pays the rest in batches. See the
hub's minimum and interval at `/ui/` or `GET /hub`.

### Choosing where your work goes

If the operator runs a `split` port and an upstream pool, your password says how
your work divides between the federation and the upstream pool:

| Password | Meaning |
| --- | --- |
| `x` | The hub's default (`GET /hub`, `split`) |
| `split=50` | Half upstream, half federation. Any percent from 0 to 100 |
| `split=auto` | Upstream gets `1 − f`, where `f` is the federation's share for the day, computed from the share chain (`GET /split/auto`) |
| `path=federation` or `path=upstream` | All of it to one path |

Every worker on one connection needs the same split. Upstream work earns FPPS by
the hub's published terms (`GET /upstream/terms`), and federation work earns its
place in the share chain's payout window. A plain `federation` port takes only `x`,
`path=federation`, `split=0` and `split=auto`.

### Optional: a Nostr identity

An address is enough. A Nostr key adds a short alias for firmware that truncates
long usernames, your own donation rate, and one identity across payout address
changes. `hb-miner init` makes the key, binds your address and prints the settings:

```bash
docker run --rm -v "$HOME/.hashbridge:/m" hashbridge:0.1 hb-miner init --hub-api https://hub.example --payout-address bc1q... --alias rig1 --key-file /m/miner.nsec
```

Then use `rig1.<worker>` as the user. Keep `miner.nsec`: it is your identity, and
it signs your audits. Pass `--donation-bps 0` to opt out of the project donation.
The binding goes to the hub and to its relays (add your own with `--relay`), and a
hub also picks up bindings from its relays. A change of payout address takes effect
after the hub's published delay, so a stolen key cannot redirect your earnings at once.

## See what you earn

The hub serves a web page at `/ui/`, with four tabs: **Workers**, **Earnings**,
**Audit** and **Payouts**. An address miner's page is public, since the address is on
the chain anyway. With a Nostr identity, log in with a NIP-07 browser extension or a
pasted nsec, which stays in that tab's memory.

The page checks every answer's signature in your browser. It remembers the hub's key
the first time you visit. If the key later changes, it follows only a signed rotation
and tells you so, and shows a red warning for anything else. A rotated key is worth a
second look: check the operator announced it, because a stolen key could rotate too.

## Check the hub

The auditor recomputes what you are owed from the chain and the hub's signed answers.
It trusts the hub for nothing it can check itself, and the hub cannot tell who is
auditing. A rule that fails gives you evidence anyone can re-check.

Save this as `auditor.toml` (all the keys are in `examples/auditor.toml`):

```toml
[miner]
payout_address = "bc1q..."      # or npub and nsec_file, for a Nostr identity
chain = "signet"
# split = "auto"                # what your password says: adds rule 10

[hub]
api_base = "https://hub.example"
hub_npub = "npub1..."           # from the operator, or from GET /hub on first use

[sources]
relays = ["wss://relay.example"]   # the hub's (GET /hub) and your own

[sources.bitcoind]              # your own node, the strongest check
rpc_url = "http://127.0.0.1:38332"
rpc_cookie = "~/.bitcoin/signet/.cookie"
from_height = 0                 # first block to read: use when you started mining
p2pool_api = "https://hub.example/node"   # a HashBridge node, for federated blocks

[evidence]
publish = true
```

No node? Use an Esplora API instead of `[sources.bitcoind]`:

```toml
[sources.esplora]
url = "https://mempool.space/signet/api"
from_height = 0
p2pool_api = "https://hub.example/node"
```

Each block an explorer serves is checked against its hash, its proof of work and its
merkle root, so it cannot alter a block. It can still choose which chain it reports or
hide a block, and it reads the reward from the coinbase rather than every fee, so a
block that claims less than its fees can make rule 9 report that day. Your own node
settles those.

Run it once, or keep it watching:

```bash
docker run --rm -v "$PWD/auditor.toml:/etc/auditor.toml:ro" hashbridge:0.1 auditor --config /etc/auditor.toml run
```

```bash
docker run -d --name auditor -v "$PWD/auditor.toml:/etc/auditor.toml:ro" hashbridge:0.1 auditor --config /etc/auditor.toml watch --interval 600
```

For an upstream audit add `--path upstream` after `run`. The exit code is `2` when a
rule fails, for cron or your own alerting.

Two more keys are worth setting, under `[rules]`:

```toml
state_file = "/data/audit-state.json"   # what this audit has read: a run then reads only what is new
network_file = "/etc/network.toml"      # your copy of the federation's parameter file
```

`state_file` saves rereading the chain and asking for proofs again. Reading took about 60 ms a block even
on a lab's nearly empty blocks, so about 13 minutes over the 90 days a run looks back, and full blocks
are larger. Keep it on a volume, and if it is lost the next run starts over, with the same result. With `network_file`, a hub on any other federation is refused
before any rule runs, and with or without it, so is a hub whose share chain is not the one your node
follows.

### What the rules check

| Rule | The hub must | Which path |
| --- | --- | --- |
| 1 | Include your shares in the snapshots it committed | both |
| 2 | Issue a receipt for each share and credit it exactly; rescale only as published | both |
| 3 | Serve the header each commitment names, and sign one version of it. Checked against the coinbase or share chain, and against your relays | both |
| 4 | Prove your place in each snapshot's Merkle tree | both |
| 5 | Pay what those snapshots say you are due | both |
| 6 | Give you your place in each share's payee list | federation |
| 7 | Credit only the work its hub-shares prove, too little or too much | federation |
| 8 | Keep one history of its upstream terms, changes 24 h in advance | upstream |
| 9 | Owe you each settled day's FPPS, recomputed from your receipts and the chain | upstream |
| 10 | Split your work as your password says, day by day | federation, with `split` set |

`n/a` means a rule had nothing to judge yet: rule 9 before a day settles, or rule 5
before a block matures. A rule failing on history from before you joined is possible
if you set `from_height` too low: start at the block you started mining.

`unexplained blocks` is a report, not a failure: a block paid your hub's address, no tip on
the share chain explains what it paid, and the hub has no share from before it. A block built on a
branch that lost, with a share from the hub before it, goes to that share's snapshot, and rule 5 covers
it. So this should be rare, and a hub showing many of these outside a known network problem is worth
asking about.

`left out N blocks` is a report too: a hub keeps hub-shares for `hub_share_days` (`GET /hub`), and a
block that paid shares older than that can't be checked. Audit more often than that, less about 15
days: a block pays shares up to about 15 days old. Anything after that is lost to you for good.

If the audit stops with "relays hold a key rotation the hub does not serve", you may
not be talking to the real hub: its old key may be in someone else's hands. Stop
mining there and contact the operator through a channel you already trust.

### What a passing audit cannot tell you

It cannot show the hub will still be there tomorrow: between blocks, a hub holds what
it owes you, up to its published distribution policy. It also cannot show a block
never existed, and a hub can lie about its own past until it rotates a stolen key.
The threat model is in `01 - Build Spec.md` §10.
