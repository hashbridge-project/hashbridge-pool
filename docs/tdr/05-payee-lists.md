# TDR 05: Per-share payee lists, dust fold and output cap

Date: 2026-10-30. Status: **draft**, input to ADR-006 step 4 (consensus
changes 4.2 and 4.3). Defines the rules the node (`hashbridge-node`), the hub's
Rust (`fed_sidecar`) and `tools/pyledger` must implement identically, pinned by
shared vectors as `fixtures/node-ipc-v3.txt` pins the IPC.

## 1. What a share carries

A share keeps one **fallback script**, its header's `miner_bitcoin_address`
(the hub's payout address), and adds a **payee list** in its body:

```
payees: [ (script, part) ]      part: u32, in units of 2^-32 of the share
```

- At most `max_payees` entries. Scripts are standard output scripts of at
  most 34 bytes (P2PKH, P2SH, P2WPKH, P2WSH, P2TR), unique, and sorted by
  byte value. Every `part` is positive and `Σ part ≤ 2^32`.
- The fallback script owns the rest of the share, `2^32 − Σ part`, so an empty
  list is today's share: all of it pays the miner address.
- The list is committed through the commitment slot the share transaction
  layer used (`share_witness_root`, renamed `payee_root`):
  `payee_root = SHA256d(CompactSize(n) || for each: CompactSize(len) || script || part_le32)`.
  The empty list commits `SHA256d(0x00)`. Peers recompute it from the body,
  as they recompute the witness root today.

A fixed denominator keeps the arithmetic exact: no division by a per-share
total, and the fallback absorbs every rounding remainder.

**Where the list lives in the node.** The header carries only `payee_root`
(inside the coinbase proof, so header sync checks it with the proof of work).
The list itself is in the share body. P2Poolv2's window reads headers only, and
headers are never pruned, so a list in the header would grow the header store
by up to ~30 GB a year. Instead the node writes each body's list to a
`PayeeLists` column family when it stores the body, prunes it with the body,
and the window reads it from there. The node already requires bodies for every
share it confirms, so every share in a paid window has its list.

## 2. The window

Unchanged from ADR-004 up to the per-share weight `W` (`10·d`, uncle terms
unchanged: an uncle's own `9·d_u` is split by the uncle's payees, the nephew's
`d_u` bonus by the nephew's). Each share then splits `W`:

```
payee i:  floor(W · part_i / 2^32)
fallback: W − Σ floor(W · part_i / 2^32)
```

and the window sums by script. Each script's weight is also kept per fallback
script it came through (`contrib[script][fallback]`), for the fold below.

## 3. Outputs, iterative dust/cap fold and post-fold output cap

1. Amounts as ADR-004: `amount_s = floor(reward · w_s / Σw)`, outputs sorted by
   address, the remainder to the last.
2. **Iterative payee fold.** Over the active scripts that appear only as payees
   (never as any share's fallback), ordered ascending by `(amount_s, script_bytes)`:
   fold a payee-only script when `amount_s < dust_sats` or while more than
   `max_outputs` active scripts remain (each fold decrements the remaining count
   for that pass). Folding script `s` removes `s` and adds `contrib[s][f]` to
   each fallback `f`, conserving `Σw`. Because folding can activate a fallback
   that previously had zero weight (keeping the active count above `max_outputs`),
   this pass repeats until no foldable payee-only script remains to fold.
   Implementations maintain floor amounts and the last-address remainder
   incrementally in `O(log N)` per fold (since `Σw` is invariant) and run the
   exact step-1 split once on the converged weights.
3. **Post-fold output cap (ADR-0007).** Once every foldable payee has folded, if
   more than `max_outputs` outputs still remain (which happens only when distinct
   fallback scripts alone exceed `max_outputs`), sort the post-fold outputs
   ascending by `(amount_s, script_bytes)`, drop the smallest
   `len - max_outputs` scripts, and recompute step 1 once more over the
   surviving `<= max_outputs` scripts (redistributing the dropped weight
   proportionally).

All products are computed in 256 bits: `W · part` and the hub's
`2^32 · score · …` overflow 128.

No window can emit more than `max_outputs` payout outputs (500 on mainnet),
bounding coinbase weight across every node and hub.

## 4. How a hub derives its list (audit check F1)

From the snapshot the share commits, with leaves `(script_i, score_i, b_i)`,
total `T`, hub fee `fee_bps` and project script `P`:

```
part_i   = floor(2^32 · score_i · (10000 − b_i) · (10000 − fee_bps) / (T · 10^8))
part_P   = floor(2^32 · Σ_i score_i · b_i / (T · 10^4))
```

- `b_i` is the donation rate leaf `i` commits (snapshot version 2,
  `implementation-status.md` amendment 15), the miner's rate when the
  snapshot was taken. A version-1 snapshot's leaves commit none, and the hub
  takes the miner's rate when it derives the list.
- Leaves with the same script are merged by summing parts; `P` is merged the
  same way.
- Entries are ordered by part (largest first, ties by script) and the first
  `max_payees` kept; the rest are dropped, so their share stays with the
  fallback and the hub owes it from its ledger.
- The hub fee and every rounding remainder stay with the fallback.

This is ADR-004's per-miner due (amendment 5) moved from distribution time
into the coinbase. The donation goes to the project address directly, so the
hub no longer holds it.

**What the hub still owes from its fallback income:** for each block, the
dropped leaves and every payee the fold moved to its fallback, each at what
the snapshot's split gives them. The hub credits those to its ledger as today;
everything else was paid on-chain. Precisely:

- The hub rebuilds the window as today (ADR-005 step 3, `p2pool::attribute`),
  now with each share's list, and checks the coinbase against §2–§3.
- A hub-share's value `V_s` is its whole weight's, not a part of the hub's
  output: `V = floor(R · W_hub / ΣW)` over the window's payee total `R`, split
  across the hub's shares by weight as today.
- For each leaf of the snapshot `s` committed, the hub credits the leaf's net
  due (amendment 5's split of `V_s`, at the rate the leaf commits, so the
  same `b_i` as the list) unless the leaf's script is in `s`'s list
  and the block's coinbase pays that script. It credits the leaf's donation
  to the project account unless the project script is in `s`'s list and the
  coinbase pays it. A list script with no output in the coinbase was folded.
- The fee stays with the hub, and so does every rounding difference, either
  way: an on-chain amount is a floor of a floor of the same split, so it can
  differ from the ledger's due by a few sats.

The auditor's rule for upstream credits changes the same way (ADR-006 §7).

## 5. Parameters

| Name | Value now | Where it goes |
| --- | --- | --- |
| `max_payees` | 16 (256 under ruleset 1, amendment 61) | `networks/<chain>.toml` |
| `max_outputs` | 500 | same |
| `dust_sats` | 10,000 mainnet; 546 test networks | same |

With 16 entries of up to 39 bytes, a list is under 1 KB (10 KB with 256), well inside the
200 KiB body limit (TDR 04 §2).

## 6. Vectors

`fixtures/v1/payout-lists.json`, generated by the hub's Rust and checked by
`tools/pyledger` and the node:
- hub derivation: snapshots → lists (F1), with fee, donation, duplicate
  scripts and truncation at `max_payees`;
- windows with lists → outputs before and after the fold, with uncles,
  dust, the cap and ties;
- `payee_root` of each list.

## 7. The node change (code map, 2026-10-30)

One format break, in this order of work:

1. **Cut the share transaction layer.** `ShareBlock.transactions`, the share
   coinbase, script and prevout validation, the transaction store and its
   column families, the transaction P2P messages (their discriminants stay
   reserved), the API endpoint and the CLI command. `bitcoinconsensus` goes.
   Two traps: `BlockTxids` is the node's "body stored" marker throughout
   `store/` and `node/`, and becomes `BitcoinCoinbase`, which only a stored
   body writes; and `BIP141_COMMITMENT_HEADER` moves out of the share coinbase
   module, because the bitcoin coinbase parser uses it. Share hashes and the
   genesis are unchanged, and an existing store opens and drops the old
   column families. **Done** (`hashbridge-node` 66af46c).
2. **Drop `miner_address`** (the share-chain P2TR address) from the header and
   commitment. Nothing pays it once the share coinbase is gone; the payout
   identity stays bound by `miner_bitcoin_address`. Authorize, config, hub IPC,
   the sim and display code stop requiring it, and the `p2poolv2_wallet`
   crate shrinks to the codec the CLI uses, or goes. **Done** (1cc915d: the
   wallet crate went).
3. **Payee lists.** The body carries the list, `payee_root` replaces
   `share_witness_root`, peers check the list (§1) and recompute the root.
   `PayeeLists` feeds the window: `ConfirmedEntry` and `UncleEntry` carry a
   fallback key and a list, `add_entry_difficulty` splits by it, and the
   interner keys by script. The producer and validator already share
   `append_proportional_distribution`; the fold (§3) goes there, after it.
   **Built**: the list ends the body; the node reproduces every case of
   §6's vectors; `/shares` and `/share` serve each share's list.
4. **Hub IPC.** `SetRoot` also carries the list, which the node commits in
   the job; the hub derives it (§4). IPC version 3
   (`fixtures/node-ipc-v3.txt`): the node checks the list before committing
   it, and answers `SubmitResult` once the share chain has decided, so a
   share it then rejects (say, by median time past) is not reported as
   taken. The hub's side, the ledger rule (§4) and audit rule 6 (F1) are in
   `implementation-status.md` amendment 10.

**Lab, 2026-10-31.** An Antminer S21 mined through the lab hub into node A
on a new chain (genesis `e8c85565…`); node B synced it. Every hub-share
listed the bound miner at 4,209,497,444 / 2^32 (its score net of 1% donation
and 1% fee), the project at 1%, and a second bound miner at one part, which
folded as dust. The signet coinbases paid the miner about 98% directly, the
project 1%, and the hub's fallback the fee and the fold. The hub attributed
12 matured windows with no mismatch and nothing unattributed; its `/window`
answer for height 13,482 gives the hub-share `V_s` = 26.9 BTC against a
0.27 BTC hub output. `lab/audit.sh` with `P2POOL_API` passed rules 1 to 6
for the miner (6,349 receipts, 106 snapshots, 0 sats due through the
ledger). The node's share_sync fixture is re-recorded from this chain.

**Lab, 2026-10-31, second run** (node without its stratum server, hub with
address onboarding and audit rules 6 and 7). A CPU miner mined as
`tb1p…lgryw.cpu0` with no binding step next to the S21; every hub-share listed
it at one part, which folded as dust, and the hub owes it from the ledger.
Rule 7 caught two real faults on the first pass: vardiff credited the S21 at
more than the share chain difficulty, and the hub forgot snapshots of
hub-shares the node first refused but the chain later took as uncles
(`implementation-status.md` amendment 14). On a fresh chain after those fixes
(696 shares, 662 uncles, 1,135 hub-shares refused past median time in the
post-idle burst, all counted through their proofs), `lab/audit.sh` passed
rules 1 to 7 for the S21 by npub and for the CPU miner from its address alone.

## Open
- Sorting outputs by script bytes instead of address strings, which would make
  non-address scripts possible. Kept as ADR-004 for now.
- ~~**Donation rates are not in the snapshot.**~~ **Resolved, 2026-10-31**
  (`implementation-status.md` amendment 15). A version-2 snapshot's leaf is
  `(npub, script, score, donation_bps)`, so the list and the hub's ledger
  split use the same committed `b_i`, anyone holding the leaves can check the
  project's part, and audit rule 5 fails a leaf whose rate is not the
  miner's. Version-1 snapshots keep their bytes and roots, and use the
  miner's binding as before. For the ledger side, the hub still reads which
  leaves were listed from the share body on the chain, never by re-deriving
  the list.
