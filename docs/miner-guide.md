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

**When the upstream pool fails.** A hub may list backup pools, which `GET /upstream/pools`
shows, each labelled `vetted` (on the project's list, `pools/README.md`) or `custom`. While
no pool takes the hub's jobs, your upstream work goes on as solo work the hub still owes you
FPPS on, for `outage_solo_secs` (`GET /hub`); after that every worker mines the federation,
an upstream-only port's too, until a pool is back. The hub lists each outage
(`GET /upstream/outages`), and rule 10 leaves the work in it out, up to 6 hours a day
(`max_outage_secs_per_day`): a hub that claims longer outages fails it. To have rule 10
check an upstream-only port, set `split = 100`. Rule 10 judges each UTC day once it is over,
so today's line reads "not judged" until midnight UTC. Automatic routing uses the
sharechain from two UTC days earlier. If it was not final at midnight, or the
deviation exceeds the usual limit by at most one routing quantum, the auditor
reports an inconclusive result. Rule 7 can pass with a note when it judged at least
one span and at most 2% of work remains unverified. Larger gaps require review.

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

### Experimental: paid in eHash (mode B)

A hub whose `GET /hub` lists `payout_modes: ["A", "B"]` (and an `ehash` object) runs a
Cashu mint, and its web pages say so in an orange banner. Bound mode B, your settled
balance is yours to mint as eHash, tokens in sats you can send to anyone with a Cashu
wallet that speaks to this hub's mint, and redeem on chain whenever you like. It is an
experiment (amendment 54): eHash is an IOU of this one hub, not bitcoin, and a hub that
fails or cheats can leave it unpaid. Hold little and redeem often.

```bash
hb-miner init --hub-api https://hub.example --payout-address bc1q... --key-file miner.nsec --mode b
hb-miner ehash-mint   --hub-api https://hub.example --key-file miner.nsec --wallet ehash.json --all
hb-miner ehash-send   --wallet ehash.json --amount 5000          # prints a cashuB token
hb-miner ehash-receive --wallet ehash.json                       # reads a token on stdin
hb-miner ehash-redeem --wallet ehash.json --address bc1q...      # paid by the next distribution
hb-miner ehash-restore --wallet ehash.json                       # finishes anything interrupted
```

The wallet file holds your tokens' secrets: keep it `0600` and back it up. A mode B
balance you leave unminted for the hub's `hold_days` (at most 14) is paid on chain as in
mode A. Your payout address still matters: it receives that fallback. Point the auditor
at the wallet (`[miner] ehash_wallet_file`, or `--ehash-wallet`) and rule 12 checks your
redemptions were paid, as well as every issuance and the mint's public lists.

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
It trusts the hub for nothing it can check itself. The hub does see whose receipts
and proofs are asked for, and when, so it can tell that you audit; what it signs it
cannot take back, and it signs the same answers for anyone who asks. A rule that
fails gives you evidence anyone can re-check.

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
from_height = 260000            # first block to read: the chain's height when you started mining
p2pool_api = "https://hub.example/node"   # a HashBridge node's read-only API, for federated blocks

[rules]
state_file = "/data/audit-state.json"
grace_blocks = 1152             # after maturity: the hub's distribution interval (7 days) and a day

[evidence]
publish = false                 # true once a run has passed
```

`hb-miner init` prints this config for you, with `from_height` at the chain's height
as you ran it and `grace_blocks` from the hub's distribution interval. When signed
`/hub` advertises `p2pool_api`, `hb-miner init` fills it in automatically; otherwise it
leaves `p2pool_api` commented out so you can set the node read API your federated hub's
operator publishes (without it no federated block is audited, and the report says so).
Publish evidence once a run has passed: an auditor set up wrong would publish
failures that are its own.

`grace_blocks` is how long after a block matures rule 5 waits for the hub to pay it. A
hub pays within its distribution interval (`GET /hub`, `distribution.interval_days`), so
set it to that many days of blocks (144 a day) and a day more for the payment to
confirm; with less, rule 5 fails each time a payment is on its way.

No node? Use an Esplora API instead of `[sources.bitcoind]`. Only on mainnet does an
explorer have to mine what it shows you. On signet, testnet4 and regtest a block costs
it nothing to make (a signet block's authority is its signature, which the auditor does
not check), so there the auditor takes the explorer's word for blocks and payments, and
its report says so: run your own node on those chains.

```toml
[sources.esplora]
url = "https://mempool.space/api"
from_height = 970000
anchor_height = 969000          # a block you know is on the chain, from your wallet
anchor_hash = "000000..."       # or a second explorer, at or below from_height
p2pool_api = "https://hub.example/node"
```

What the auditor checks of an explorer's answers:

- every header hashes to the block it names, carries bits within the chain's
  proof-of-work limit and meets them;
- on mainnet, without a configured anchor, the auditor anchors to a built-in
  mainnet checkpoint (block 900,000); within 4,032 blocks of an anchor (the
  checkpoint, `anchor_height`/`anchor_hash`, or rolled/saved anchors in `state_file`),
  headers link continuously by their previous-block hash; across longer spans above
  an anchor on mainnet and signet, the auditor steps across each 2,016-block retarget
  boundary—requiring a full 10-header `prev_hash`-linked PoW batch, non-future
  timestamps within 7,200 s of the auditor's clock, period-constant bits, and
  Bitcoin's exact retarget `nBits` computed from the epoch's opening and closing
  timestamps (clamped to `[1/4, 4]` times the 2-week target timespan and capped at the
  chain's proof-of-work limit), without linking skipped intra-epoch blocks—and saves
  the highest reached retarget anchor to `state_file` once it is at least 12 blocks
  below the tip;
- a block's transactions match its merkle root, with no transaction listed twice;
- header times, difficulty and the median time past come from those headers, and a
  block's reward from its coinbase, whose merkle branch must reach the header.

What an explorer can still do: hide a block (a payment in it is then missing from
rule 5), or report a chain that is not the best one, as long as every block in it
carries real work at a difficulty the rules allow. On mainnet, within 4,032 blocks of a
configured or persisted anchor, that costs as much as mining the whole span; across
longer spans stepped from an old anchor or the built-in checkpoint, forging a false
branch requires mining 10 linked headers per 2,016-block boundary at each epoch's exact
retargeted difficulty rather than every skipped block in between (because the explorer
chooses boundary timestamps, a forged branch can drop difficulty fourfold per period and
costs about 12 blocks of work at the anchor's difficulty in total), so pin
`anchor_height`/`anchor_hash` near `from_height` when possible. Off mainnet it costs
nothing at all, as above.
An explorer whose tip is below the block the last run read 12 deep is behind, and the
audit stops until it catches up: try again later. One that shows another block there
stops the audit too; check with another explorer or your own node, and if the chain
did change, `auditor forget --scan` starts the scan over and keeps what the state file
holds of the hub. The reward is read from the coinbase rather than every fee, so a
block that claims less than its fees can make rule 9 report that day. Your own node
settles all of these.

Run it once, or keep it watching:

```bash
docker run --rm -v "$PWD/auditor.toml:/etc/auditor.toml:ro" hashbridge:0.1 auditor --config /etc/auditor.toml run
```

```bash
docker run -d --name auditor -v "$PWD/auditor.toml:/etc/auditor.toml:ro" hashbridge:0.1 auditor --config /etc/auditor.toml watch --interval 600
```

For an upstream audit add `--path upstream` after `run`. The exit code is `0` when all judged
rules pass, `3` when nothing failed but a rule was `not_judged` (e.g., Rule 7 when declared
fallbacks excluded work), and `2` when a rule fails, for cron or your own alerting, and also when the hub leaves the audit
unable to run: an answer not signed by its key, one too large or not JSON, a list
whose pages never end, rate limiting without end, numbers the audit cannot work with.
Then the webhook gets `{ hub_npub, miner_npub, path, checked_ms, hub_fault }` instead
of a report, and `watch` goes on. Exit `1` is the auditor's own trouble, which `watch`
retries: its config, your node unreachable, the hub unreachable or restarting (a 5xx),
or the hub refusing its signature (a 401 or 403). For the last, check `nsec_file` holds
your miner's key, your clock is within a minute of the hub's, and `api_base` is the
origin the hub announces (`public_base_url`; the hub's refusal names it).

A few more keys are worth setting, under `[rules]`:

```toml
state_file = "/data/audit-state.json"   # what this audit has read, and what it has seen of the hub
network_file = "/etc/network.toml"      # your copy of the federation's parameter file
max_unpaid_sats = 10000000              # the most of your due a hub may hold back unpaid
max_interval_days = 7                   # the longest a hub may take to pay an upstream day once settled
max_settle_days = 7                     # the latest after an upstream day a hub's terms may settle it
max_outage_secs_per_day = 21600         # the most of a day's listed upstream outage rule 10 leaves out
```

`state_file` saves rereading the chain and asking for proofs again. Reading took about 60 ms a block even
on a lab's nearly empty blocks, so about 13 minutes over the 90 days a run looks back, and full blocks
are larger. It also keeps what the auditor has seen of the hub, which later runs hold it to, where a
change would cost you: the fee, default donation rate and payout minimum it published when you first
audited it (a fee raised since fails rule 5, since it re-prices every block; a leaf committing a donation
rate above that default does too, for a miner without its own), its upstream terms as of the last run
(a version published since, dated before that run, fails rule 8), whether it has served an upstream path
(one it had cannot go: an answer that it has none fails rules 5, 8 and 10), and each upstream day's due
as the auditor recomputed it, which still counts once the hub has deleted that day's receipts. A first
run can only take the hub at its word for these, and says so; audit daily, so that the last read is
never far back. If the operator announced a change you accept, `auditor forget` clears what the auditor
has seen of the hub and keeps the chain scan. Keep the file on a volume. If it is lost the next run
starts over, as a first run; if it does not read, the audit stops rather than start over. Runs that
share it (a federation and an upstream audit, `watch` and a manual `run`) take turns. With
`network_file`, a hub on any other federation is refused before any rule runs, and so is a node on any
other share chain than the file's; with or without it, so is a hub whose share chain is not the one
your node follows.

`max_unpaid_sats` caps what rule 5 lets a hub hold back below its distribution minimum: a hub that
published a minimum of a million bitcoin would otherwise never owe anything. Without it, 10,000,000 sats,
above any minimum pools commonly set. A hub whose minimum is above it is named in the report: rule 5
then fails whenever your unpaid balance is between the two, and the failure says so. Raise it if you
accept the hub's minimum. `max_interval_days` and `max_settle_days` do the same for how long rule 5
waits before an upstream day's due counts: a hub that published an interval of ten years would
otherwise never owe one. The defaults are the spec's: a hub pays within 7 days, and settles a day at
most 7 days after it.

Count all workers for your miner identity across both paths and any linked account.
Use `--accepted N` while mining to check that the hub issued at least N receipts.
New receipts can arrive after you read the counter, so this mode skips the upper bound.
For both checks, use the `--accepted N@from_ms..to_ms` argument printed by hb-miner,
or `N@to_ms` for a cumulative count. Wait until every receipt feed has advanced more
than a minute beyond the end time. Rule 2 includes that extra minute when checking for
missing receipts and excludes the final minute when checking for excess. It allows
up to `min(32, 4 + N/200)` extra receipts in the latter check. For stopped workers
with drained queues, `--accepted-exact N` checks equality. A count spanning pruned
history can be inconclusive. Counter discrepancies stay local.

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
| 8 | Keep one history of its upstream terms, changes 24 h in advance, none backdated past your last audit | upstream |
| 9 | Owe you each settled day's FPPS, recomputed from your receipts and the chain | upstream |
| 10 | Split your work as your password says, day by day | federation, with `split` set |
| 11 | Deliver your work to your own pool account (Arrangement 2) | upstream, with `account` set |
| 12 | Mint only what you asked for, sign with the keys it publishes, list every token it issued and burned and hold their sum, and pay each redemption on chain (mode B) | a hub that mints eHash |

For a mode B miner, rule 5 counts the eHash you minted (once rule 12 has checked it) as
paid, and waits the hub's `hold_days` (no longer than `[rules] max_ehash_hold_days`,
14 by default) before it expects a block's due on chain.

`n/a` means a rule had nothing to judge yet: rule 9 before a day settles, or rule 5
before a block matures. A rule failing on history from before you joined is possible
if you set `from_height` too low: start at the block you started mining.

`not_judged` (exit `3` from `auditor run`, and a webhook alert on every `auditor watch`
pass) means no rule failed, but at least one rule could not judge all of the audited
window. On a federated hub, this happens under rule 7 whenever the hub declared a
standalone fallback between two committed snapshots while work was credited — including
after an honest hub restart if the hub refreshes and serves a standalone job briefly
before the sharechain node delivers its first work. That `not_judged` status (and the
recurring `watch` alert) persists for as long as the restart stretch remains inside the
audited snapshot/block window (up to `hub_share_days` / `receipts_retention_days`, or
until you advance `from_height` past the restart).

After you change your payout address, the snapshots from before the change still pay
the old one, and an audit set to the new address fails rule 5 on each of them ("leaf
pays script … instead of the bound …"). That is your change, not the hub's doing: the
failures name the old script, and they stop once no block the audit reads pays a
snapshot from before it (on a federation, about two weeks of blocks; set `from_height`
past them to skip the wait). Rule 5 also counts every payment to your script, so give
no other identity of yours the same address: one payment would count for both.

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

### Cross-check federation data

Federated TLS installs expose five read-only routes under /node by default.
Operators can disable them with --no-node-api. Cross-check the signed hub URL
against at least one independent federation operator’s /node URL on the same
network. Never ask for a node administrator password.
