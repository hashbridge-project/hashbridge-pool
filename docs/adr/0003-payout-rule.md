# ADR-003: Consensus payout rule

Status: **superseded by [ADR-004](0004-payout-rule-upstream.md)** (2026-10-30). It was
accepted for v0.1, provisional until TDR 01-sharechain, on 2026-10-28.
Implementation: `crates/fed-sidecar/src/payout.rs`; vectors: `fixtures/v1/payout.json`.

**Rule.**
1. `W = Σ window_weight`. Donation `= floor(total · Σ(w_i · bps_i) / (W · 10000))`,
   zeroed below the dust floor. `pool = total − donation`.
2. Effective weight `e_i = window_weight_i + unpaid_weight_i`. Rank by `e_i`
   descending, ties by payout script bytes ascending. Keep the top `max_outputs`.
3. `amount_i = floor(pool · e_i / Σe)` over the kept set. Drop every output below
   the dust floor and repeat until nothing is dropped. If everything was dropped,
   the top-ranked hub alone receives the pool.
4. The rounding remainder goes to the first output.
5. Outputs: hubs in rank order, then the donation output.
6. Unpaid weight becomes 0 for paid hubs and `e_i` for the others.

A hub's `bps_i` is the weight-averaged donation rate its window shares
committed. With no weight anywhere, the finder takes the whole coinbase.

**Properties tested.** Outputs sum to the total; the result doesn't depend on
input order; a hub's payout is monotone in its weight; dust rolls forward.

**Rejected.** Redistribute-to-paid: small hubs in a large federation would never
be paid. Stateless top-N: same problem. Hydrapool's 100-output cap is a default,
not a limit; `max_outputs` = 256 (`params.toml`).

**Open.** P2Poolv2's uncle weighting is not modelled (no uncles in v0.1).
`unpaid_weight` is held as state rather than replayed from a 2,016-block
checkpoint.
