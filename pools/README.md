# Vetted upstream pools

A hub with `[upstream]` mines custom jobs for Stratum V2 pools, or the jobs of
Stratum V1 pools (`protocol = "sv1"`, amendment 50), and owes its miners FPPS
for that work, whatever the pools pay (TDR 06, TDR 06b). Each hub
picks its own pools. These files list the pools the HashBridge project has run
a hub against, one file per chain: `mainnet.toml`, `signet.toml`,
`testnet4.toml`. There is none for regtest, where every pool is custom.

The lists are compiled into `hb-hub` and the auditor, so a release's list is
exactly as trustworthy as its binaries. Nothing fetches or updates them at run
time.

## Vetted and custom

A configured SV2 pool is **vetted** when its `pool`, `jds` and
`authority_pubkey` equal one SV2 entry's `mining_url`, `jds_url` and
`authority_pubkey` in the hub's chain's list; a Stratum V1 pool when its
`pool` equals an SV1 entry's `mining_url` (it has no job declarator or key).
Otherwise it is **custom**. The account (`user_identity`) and the
fee are the hub's own and do not affect the label.

The label informs: the hub logs it at start, `hb-hub config-check` prints it,
`/upstream/pools` and the dashboard show it, and the auditor's report lists
it. It never gates a pool: a custom pool works exactly as a vetted one does.
The hub warns when a pool shares an endpoint with an entry without matching it
whole, which catches a typo or a key the pool rotated after the list was last
updated.

`scripts/hub-up.sh` offers the entries for the chain and copies the chosen
ones into `hub.toml`. A later release that changes an entry changes only its
label and the warning, never a hub's connections.

## What vetted means

All of:

1. The pool pays FPPS on an account the hub mines into (arrangement 1).
2. SV2: its JDS takes full-template declarations, the hub's own template and
   coinbase. SV1: its jobs follow the chain tip, and it accepts shares from
   the hub's 8-byte extranonce2 (in `btcagent` mode, by session id).
3. SV2: its authority key came from the pool over an authenticated channel and
   was confirmed from a second source. SV1: its endpoint came from the pool
   over an authenticated channel and was confirmed from a second source.
4. A HashBridge hub of the stated version ran against it for at least 7 days.
   Every share verdict was accounted for. The pool's payments to the hub's
   address came to `hb-fpps-1`'s obligation for that work, net of the
   published fee, give or take the pool's rounding.
5. The entry is dated. An entry not re-verified for a year is dropped.

No pool has been vetted on any chain yet (TDR 06 §8 risk 1, phase plan 4.2).

## An entry

```toml
[[pool]]
name = "examplepool"            # unique in the file
mining_url = "pool.example:3333"
jds_url = "pool.example:3334"
authority_pubkey = "9auq..."    # base58check, as [upstream] takes it
scheme = "fpps"                 # the only scheme built
pool_fee_bps = 250              # the fee the pool published when verified
verified = "2026-12-01"         # the last day the project's hub ran against it
verified_with = "0.2.0"         # the HashBridge version that did
signup = "https://pool.example/signup"
notes = "KYC above 1 BTC a day; payout minimum 0.001 BTC"

[[pool]]
name = "examplev1"
protocol = "sv1"                # a Stratum V1 pool: no jds_url or authority_pubkey
mining_url = "stratum.example:3333"
scheme = "fpps"
pool_fee_bps = 200
verified = "2026-12-01"
verified_with = "0.2.0"
```

`protocol` (`sv2` when left out), `signup` and `notes` may be left out. The
build refuses a list with an unknown key, a duplicate name, a protocol other
than `sv2` or `sv1`, a scheme other than `fpps`, a fee above 10000, an
endpoint that is not `host:port`, an SV2 entry whose key is not an SV2
authority key, an SV1 entry with a `jds_url` or `authority_pubkey`, or a
`verified` that is not a date.

## Proposing a pool

Open an issue with the evidence for each of the five points above: the pool's
statement of its FPPS terms, the declarations it took, where its key came from
and the second source that confirmed it, and the hub's `/upstream/statements`
and the pool's payments for the seven days.
