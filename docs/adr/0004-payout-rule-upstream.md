# ADR-004: Adopt P2Poolv2's payout rule; hubs pay the project donation

Status: accepted, 2026-10-30. Supersedes [ADR-003](0003-payout-rule.md).
Implementation: `crates/fed-sidecar/src/payout.rs`. Vectors:
`fixtures/v1/payout.json` (100 synthetic windows) and
`fixtures/v1/payout-lab.json` (real P2Poolv2 coinbases). The Python
implementation in `tools/pyledger` reproduces both.

## Context

ADR-003 was provisional until TDR 01 read P2Poolv2's code. Its cap, dust floor,
carried-over weight and window-weighted donation output match nothing in
upstream. A P2Poolv2 peer rebuilds every share's coinbase and requires byte
equality (`build_expected_outputs`), so a federation on P2Poolv2 can only use
upstream's rule. Lab 0.2 then checked that rule against live coinbases from two
v0.16.2 nodes: 13 consecutive blocks matched to the satoshi, with 144 uncles in
the window (`docs/tdr/lab-0.2-p2poolv2-signet.md`).

## Decision

**1. The payout rule is P2Poolv2's, unchanged** (TDR 01 §4):

1. **Weights.** Each window share credits its payee `10·d`, plus `1·d_u` for
   each uncle it includes. Each uncle credits its own payee `9·d_u`. `d` is
   `Target::difficulty(network)` of the share target
   (`hubledger::target::p2pool_difficulty`). Sums saturate at `u128::MAX`, and
   zero-weight payees are dropped.
2. **Cuts.** The paying share's donation cut is taken first, then its fee cut.
   Each is `floor(remaining · bps / 10000)` off the top and is made only when
   its bps is non-zero. A cut whose product overflows u64 is skipped.
3. **Split.** Payees are sorted by address string (rust-bitcoin's
   `Address::from_script(script, network)` display: base58check for P2PKH and
   P2SH, with mainnet's version bytes or the test networks', and lowercase
   bech32 / bech32m for a witness program). Every payee but the last gets
   `floor(remaining · w / W)`, and the last gets the rest. Every payee with
   weight gets an output, even one of 0 sats.
4. **Output order:** `[donation] [fee] [payees in address order]`.

There is no output cap, no dust floor and no carried-over weight. Output
count is bounded by the number of distinct payees in the window. In a
HashBridge federation the payees are hubs, and P2Poolv2's 200 KiB body limit
allows thousands of them.

A window with no weight, a payee script with no address form, or a cut above
10,000 bps is refused. Payee scripts are those with an address form: P2PKH,
P2SH and witness programs. (The first version of this rule named segwit scripts
only; a peer's share may name a legacy address, which the node pays, so the
rule names those too: review finding F-C1, 2026-11-06.)

**2. Hubs pay the project donation at distribution.** Under upstream's rule,
one donation rate, taken from the header of the share that pays, applies to
the whole coinbase. A per-hub or per-miner rate cannot be expressed in it. So:

- Shares commit **no donation** (`donation = 0`, no `donation_address`), and
  coinbases carry no donation output.
- Each hub charges each miner the miner's own rate (its binding override, or
  the hub default) when it splits a hub-share's payout `V_s`. It then pays the
  accumulated donation to the project address from its wallet, in its
  distribution batches. Standalone hubs do the same, so the donation behaves
  identically on both paths.
- The fee cut (upstream's node-operator fee) is not used either. The hub fee
  stays a per-miner deduction at distribution, as today.
- **Consensus enforcement (Amendment 55):** On the HashBridge sharechain
  (`hashbridge-node` `35fe06826ec2b52b3b756251531759432bdaa54f`), all non-zero
  share-header `donation*`/`fee*` finder cuts are consensus-forbidden (`0` bps)
  and rejected in share validation and config; in lockstep,
  `fed_sidecar::p2pool::attribute` rejects any coinbase with non-zero outputs
  outside the window (`AttributionError::UnaccountedSats`) or duplicate outputs
  to a window payee. For blocks whose paying share is not on the sharechain,
  `attribute_by_tip` rejects cut-bearing coinbases and `attribute_no_share`
  falls back to own/latest-share attribution without failing Rule 6 (relying on
  node consensus to forbid cuts on-chain).

## Consequences

- The project donation is a hub wallet payment, not a consensus-checked
  coinbase output. A hub that skipped it would cheat the project but not its
  miners. The donation total each hub owes is public (rule 5's arithmetic over
  its snapshots), so the project can audit hubs the way miners do.
- Rule 5 no longer grosses up by a committed rate: the coinbase took nothing.
  The per-miner split becomes `gross = floor(V_s · score · (10000 − b_i) /
  (total · 10000))`, then the hub fee. That is `miner_due` with
  `committed_bps = 0`. The engine and auditor change in the follow-up commit
  that also adds the donation payment.
- `FedParams` loses `max_outputs` and `dust_sats` and gains `chain`. The
  simulated sharechain starts from a genesis share that pays `project_script`
  until it leaves the window, as upstream's genesis does (lab 0.2 finding 6).
- `SnapshotHeader.donation_bps_committed` stays in format v1 as the hub's
  score-weighted average rate. It is informational and no longer committed into
  shares.

## Upstream notes (for the RFC thread)

- **Producer and validator disagree when the cuts take everything.**
  `fill_distribution_from_shares` returns early with no payee outputs when the
  remainder is 0, but `build_expected_outputs` still appends zero-value
  outputs. A node with a 10,000 bps donation or fee would build shares its
  peers reject. This rule follows the validator.
- **No bound on header cuts** (TDR 01 §4): `donation`/`fee` above 10,000 bps
  underflow `include_address_and_cut`. This rule refuses them. Since Amendment
  55 the node refuses any header cut in share validation and subtracts with a
  check (`hashbridge-node` `35fe0682`); see "Consensus enforcement" above.

## Rejected

- **ADR-003's rule:** no P2Poolv2 peer would accept its coinbases.
- **A coinbase cut at the finder's rate:** this keeps the donation on-chain,
  but a miner's own rate would only move its hub's average, so opting out would
  do almost nothing unless the whole hub opted out.
- **Proposing ADR-003's cap and roll-over upstream:** this is a larger
  consensus change that alters P2Poolv2's own small-miner payouts, and hubs
  don't need it.
