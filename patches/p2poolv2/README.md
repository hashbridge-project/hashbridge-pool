# HashBridge patches to P2Poolv2

**Superseded by the fork (ADR-006).** The patch below is now a commit in the
HashBridge node repository, and `lab/fed-up.sh` builds that repository. It
stays here as the form to offer upstream.

The patches here apply on top of P2Poolv2 **v0.16.2**
(`de1c1c7326e7fbdefca12a09eb168d462658f02e`, the TDR 00 pin), in file order,
with `git am`. `lab/fed-up.sh` applies them and builds the node image
`p2poolv2:0.16.2-hb1`.

Each patch is **MIT OR Apache-2.0**, matching P2Poolv2's licence (TDR 00), so
it can be offered upstream unchanged. It was written for upstream rather than
copied from HashBridge's AGPL crates. The plan is in ADR-005: keep this
branch thin, rebase it onto each upstream release we adopt, offer it as a PR
with the `hub_ledger_root` RFC, and fork only if TDR 03's triggers fire.

| Patch | What it does |
| --- | --- |
| `0001-stratum-per-session-pool-signature-…` | Adds the stratum method `mining.set_pool_signature [hex]`, which sets the pool signature in that session's coinbase scriptSig and sends a fresh notify. The signature must be as long as the configured one. The configured limit rises from 16 to 40 bytes. The hub uses it to put `"HBR1" ‖ hub_ledger_root` in every coinbase its miners hash (ADR-005 step 2). |

Rebasing onto a new release:

```bash
git -C ~/upstream/p2poolv2 checkout -B hashbridge/next <new tag>
```

```bash
git -C ~/upstream/p2poolv2 am ~/hashbridge/patches/p2poolv2/*.patch
```

Then run upstream's tests (`cargo test -p p2poolv2_lib --lib stratum::` and
`cargo clippy --workspace --all-targets -- -D warnings` under Rust 1.99), and
regenerate the files here with `git format-patch <new tag>`.
