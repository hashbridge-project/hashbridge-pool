# Draft RFC issue for p2poolv2/p2poolv2: `hub_ledger_root`

Status: **draft, not posted** (phase plan 0.6, ticket #7). Before posting:
1. Review against [01-sharechain.md](01-sharechain.md).
2. Re-check the line references against upstream `master` on the day.
3. Attach TDR 01.
4. Link the thread from `docs/decisions.md`.

The text below the line is the issue body.

The spec calls this "the ninth committed value", because the wiki lists eight.
P2Poolv2 v0.16.2 commits eleven, so in upstream terms it is the twelfth. The
issue uses upstream's numbering.

---

**Title:** RFC: optional 32-byte `ledger_root` in the share header and commitment, for pool front-ends

### Summary

We propose one optional field, `ledger_root: Option<[u8; 32]>`, in
`ShareHeader`. It would be appended as the last value of the share commitment
digest. Peers check only that it is well-formed. They never interpret it. It
lets a node that aggregates many downstream miners (a "hub") bind a commitment
to its own internal ledger into each share's proof of work. The hub's miners
can then audit the hub against its commitments.

We have read v0.16.2 (`de1c1c73`) and understand there is no version field.
Format changes ride on a genesis reset. We are asking whether this field could
go into the next reset, and if not, what you would prefer instead.

We would write the patch, tests and docs. It would be contributed under the
project's MIT OR Apache-2.0 licence.

### Motivation

HashBridge is a federation of pools ("hubs") built on P2Poolv2.
- Each hub runs a stratum front-end for small miners. The front-end is Hydrapool's code, which comes from `p2poolv2_lib`.
- Each hub joins the sharechain as **one** miner, with its own `miner_bitcoin_address`.
- The hub pays its miners from its share of the window.

This is the remote-node situation the wiki's SV2 page describes: whoever runs
the node can cheat the miners behind it. To bound that, the hub does three things:
1. It signs a receipt for every local share.
2. For every job set, it publishes a snapshot of its score ledger as a Merkle tree.
3. It commits the root of that snapshot into the coinbase its miners hash.

A miner's auditor can then prove under-crediting or under-payment from
signed data plus the sharechain. The hub's payout `V_s` per share is computable
by anyone from the window.

The root has to be bound to the share's PoW and has to be visible to anyone
who holds the share. Otherwise a hub could show different roots to different
miners.

### Why not something that exists already

- **An extra coinbase output.** `validate_with_chain_context` rebuilds the
  entire Bitcoin coinbase from the window and header and requires byte equality
  (`p2poolv2_lib/src/shares/validation/mod.rs:959-979`), so peers would reject
  it. That is correct behaviour, and we don't want to weaken it.
- **The scriptSig `pool_signature` push.** It works today, and it is our
  fallback. It is parsed back and reused verbatim
  (`p2poolv2_lib/src/shares/validation/mod.rs:951-972`;
  `p2poolv2_lib/src/stratum/work/coinbase.rs:347-431`), and it is bound to the
  PoW. But it lives in the body, not the header, so header-first sync never sees
  it. Its 16-byte limit is a local config rule
  (`p2poolv2_config/src/lib.rs:59,157-161`). And by design it is "a tag, not
  consensus", so nothing guarantees it is present or well-formed. We would
  rather not overload a field whose documented meaning is a vanity tag.

### Proposal

1. **Header.** Add `ledger_root: Option<[u8; 32]>` to `ShareHeader`
   (`p2poolv2_lib/src/shares/share_block/mod.rs:58-106`), after
   `coinbase_proof`. Encode it the way the optional addresses are already
   encoded: a bool flag, then 32 bytes when present. `None` costs one byte.
   Decode must reject a flag other than 0 or 1, so there is exactly one
   encoding.
2. **Commitment.** Append the same `flag ‖ bytes` encoding as the last item of
   `commitment_digest`, after `miner_address`
   (`p2poolv2_lib/src/shares/share_commitment.rs:168-197`). It goes after the
   per-miner tail so that `build_commitment_prefix` / `build_commitment_suffix`
   keep their per-template caching (`:110-157`). The root is per template, not
   per miner, so the notify path could also put it into the suffix. Your call.
   `COMMITMENT_TAIL_SIZE` (`:101`) and `CoinbaseProof` need the matching change
   (`p2poolv2_lib/src/shares/coinbase_proof.rs:131-205`).
3. **Validation rule.** A peer accepts a share whose `ledger_root` is `None` or
   `Some(32 bytes)`, and nothing else. The value plays no part in payout, chain
   work or difficulty. It is checked only through the commitment, which
   `validate_coinbase_proof` already does once item 2 lands. In our spec this is
   "validation rule 6: the committed root is present and well-formed; its
   content is validated by that hub's miners, not by peers".
4. **Stratum/config.** An optional hook, or a `Fn() -> Option<[u8;32]>` per
   template in `start_notify`, so a front-end can supply the root per job. The
   default is `None`, so solo nodes and today's miners are unaffected.
5. **API.** Return `ledger_root` in the share JSON (`/share`, `/share_headers`)
   so auditors can fetch it without parsing the binary format.

**Activation.** The header encoding and the commitment both change, so
this is a format break (`share_block/mod.rs:221-226,247-274`;
`share_commitment.rs:110-197`). We understand the project's mechanism is a new
genesis, which changes the protocol tag
(`p2poolv2_lib/src/node/behaviour/request_response.rs:15-58`). We would like the
field to ship with the next planned reset of testnet4 / signet, or the first
mainnet genesis, rather than forcing a reset of its own.

### Cost

- 1 byte per share header when absent; 33 bytes when present.
- One extra 33-byte update to the SHA-256 commitment preimage, which stays well inside the existing 64-byte block padding logic.
- No change to payout, window, uncles, difficulty or P2P messages.

### Questions for maintainers

1. Is an opaque, peer-uninterpreted 32-byte field acceptable in the header in
   principle? Would you prefer a more generic name such as `extension_root` /
   `aux_commitment`, so other front-ends (SV2 job declaration, ecash mints) can
   use the same slot?
2. Does the next genesis reset have a date, and is there a design doc for
   format changes between resets?
3. If you would rather not add it, is using `pool_signature` (up to 36 bytes:
   `"HBR1" ‖ root`) something you would object to? Would you accept a small patch
   that allows raw bytes and a configurable length there?
4. Two things came up while reading the code; we may simply have missed where
   they are handled.
   - Validation takes `fee`, `fee_address`, `donation` and `donation_address`
     from the share's own header without bounds
     (`p2poolv2_lib/src/shares/validation/mod.rs:999-1035`,
     `p2poolv2_lib/src/accounting/payout/payout_distribution.rs:93-118`). A
     share with `fee = 10000` would seem to pay the window nothing.
   - A value above 10,000 looks like it would underflow
     `total_amount - div_amount`.

   Is there a bound we didn't find?

### What we are not asking for

We are not asking for changes to the payout rule: no output cap, no dust floor,
no roll-over. Hubs fit the existing rule as ordinary payout addresses. We are
not asking for anything that peers must interpret.

Reference reading of the codebase, with file:line notes: (attach TDR 01).
