# Draft NIP: mining pool ledger events

Status: **draft, in-repo, not submitted** (phase plan 1.4 and 3.6). The kind numbers are
provisional, chosen inside NIP-01's ranges, until this is registered. `03 - Reference
Schemas.md` has the fields; this page says what each event is for and how to check it.
The byte formats are pinned by `fixtures/v1` and reproduced in Rust, Python and JavaScript.

A hub is a mining pool operator who signs what it owes. These events let a miner compare
what a hub serves against what it told everyone, and let the evidence outlive the hub.

| Kind | Name | Signed by | Replaceable | `d` tag |
| --- | --- | --- | --- | --- |
| 38380 | Payout binding | Miner | addressable | hub pubkey, or `any` |
| 38381 | Snapshot header | Hub | addressable | `<path>:<snapshot_seq>` |
| 38382 | Hub announcement | Hub | addressable | `hub` |
| 1380 | Rescale | Hub | regular | |
| 1381 | Evidence | Miner (auditor) | regular | |
| 1382 | Key rotation | Old hub key, confirmed by the new | regular | |
| 1383 | Upstream terms | Hub | regular | |

`<path>` is `federation` or `upstream`.

## 38380: payout binding

Binds a miner's key to a payout script. A hub applies the newest one that has aged past
its published `payout_change_delay_blocks`, and queues a newer one, so a stolen miner key
cannot redirect earnings at once. Tags: `d`, `script` (hex), optionally `p`, `addr`,
`chain`, `alias`, `donation_bps`, `public`. A hub takes these from relays and over HTTP alike.

A miner whose username is its bitcoin address publishes nothing: mining as the address
binds it.

## 38381: snapshot header

`content` is the canonical `SnapshotHeader` in hex, and its tagged hash is the
`hub_ledger_root` a coinbase commits. Tags duplicate the fields for filtering: `path`,
`seq`, `scale_gen`, `root`, `tree_root`, `total_stored`, `leaf_count`, `chain`, and `share`
when a hub-share references it.

Published for every upstream snapshot, whose only record is this signature, and for every
federation snapshot a hub-share referenced.

**The check that makes this worth doing:** a hub signs one header per snapshot. An auditor
compares the header the hub's API serves against the one on its relays. Two headers signed
by the hub for one snapshot are a ledger told two ways, and fail audit rule 3. Only the hub's
own signature counts, so a relay cannot frame it, and a relay having nothing proves nothing.

## 38382: hub announcement

The fields of `GET /hub` in tags, so a miner can discover and compare hubs through relays
alone: `api`, `stratum` (path, url — SV1 ports only), `sv2_listen` (path, listen, authority_pubkey
— one per SV2 port), `sv2` (authority_pubkey — 2 elements, present when any SV2 port is
configured), `fee_bps`, `donation_bps`, `project_address`, `payout_mode`, `federation_id`,
`chain`, `version`, `relay`. Empty `content`.

## 1380: rescale

`content` is the canonical signed `Rescale` in hex. Tags: `path`, `scale_gen_old`,
`scale_gen_new`, `factor_fp`, `at_seq`. Scores rescale when they near overflow, and an
auditor carries a miner's score across one with this factor.

## 1381: evidence

Published by an auditor when a rule fails. Tags: `rule`, `p` (the hub), `seq`. `content` is
JSON holding what the rule needs to be re-run: receipts, headers, Merkle paths, what was
expected and what arrived. Nothing in it needs trusting the auditor.

## 1382: key rotation

Two events. The old key signs the **rotation**, with tags `new_pubkey`, `effective_seq` and
`effective_seq_upstream` (the first snapshot the new key signs on each path, since each has
its own sequence) and `chain`. The new key signs the **confirmation**, tag `e` naming the
rotation's id. Both are required.

To follow a chain, start from a key you already trust. Each link's `pubkey` must be the key
before it, and its confirmation must be signed by the key it names. A key cannot come back
and a chain cannot take effect earlier than the link before it. A miner may anchor on any key
in the chain, since each link was signed by the key it replaces.

From `effective_seq` on, a receipt, rescale or header under the old key is refused, so a key
lost after rotating cannot write new history. Earlier ones keep verifying under the key that
signed them.

An auditor also looks on its relays for rotations by the keys it follows. A confirmed rotation
the hub's API does not serve means the hub it is talking to may be holding a retired key, and
the audit stops.

A thief holding the current key can rotate to a key of their own. That is public, the web UI
and auditor report it, and the operator can say so out of band. The event does not prevent it.

## 1383: upstream terms

`content` is JSON with what the hub owes for upstream work: pool, scheme, fees, the FPPS method
and split parameters. Tags: `seq`, `prev` (the id of the version before it), `effective_from`.
Versions form a hash chain. A change takes effect no sooner than 24 h after it is published,
and a rewritten history fails rule 8.

## Relay policy

A hub publishes to at least two relays it lists in `GET /hub` and 38382, and auditors read from
those plus their own. A hub should run one relay itself, so evidence against it cannot be censored
by a relay it chose. Any NIP-01 relay works, with `#d` and `#e` filtering.
