# TDR 00: Build, crates, licences

Phase plan workstream 0.3, first-issues ticket #4. Status: code reading only,
2026-10-28. Nothing was built. The source builds and the signet lab (0.1, 0.2)
are still to do once the lab server exists. Every reference below is
`path:line` in the pinned checkout named in the table. Wiki pages are not cited.

## Pinned commits

| Name used below | Repository | Tag | Commit | Commit date |
| --- | --- | --- | --- | --- |
| **P2P-HEAD** | p2poolv2/p2poolv2 | v0.16.2 | `de1c1c7326e7fbdefca12a09eb168d462658f02e` | 2026-10-28 |
| **P2P-0.12** | p2poolv2/p2poolv2 | v0.12.0 | `8eca024bde6c2de74620dce2f9cc7fb9a544c5c0` | 2026-06-12 |
| **P2P-0.4.5** | p2poolv2/p2poolv2 | hydrapool.v0.4.5 | `383696e9a2a2bf85f3e9a511033f3fde47db60d6` | 2026-01-15 |
| **HYD-HEAD** | 256foundation/hydrapool | v2.6.0 | `f7674e4ade0030e6c772e437d2de0cc314789e1c` | 2026-06-12 |
| **HYD-2.1.5** | 256foundation/hydrapool | v2.1.5 | `d179a7352c3e86e71d6b9e31f41705c3c424c20f` | 2026-01-15 |
| **SRI** | stratum-mining/stratum | (main) | `fe6991047d2480af312da18d74005245d1de453c` | 2026-10-28 |
| **CDK** | cashubtc/cdk | (main) | `3523c8a9f168a9e3c63979d1ca46461f0b72b861` | 2026-10-28 |

The phase plan expected one pair, Hydrapool v2.1.5 on P2Poolv2 v0.4.5. That
pair exists (HYD-2.1.5 / P2P-0.4.5), but both projects have moved on since.
Hydrapool's latest release, v2.6.0, consumes P2Poolv2 v0.12.0, and P2Poolv2's
head is four minor versions later still. Hub-side findings (TDR 02) therefore
come from **P2P-0.12**, the code Hydrapool actually runs. Federation-side
findings (TDR 01) come from **P2P-HEAD**, the code an upstream RFC would patch.
Material differences between versions are noted where they occur.

## MSRV and toolchain

| | MSRV (`rust-version`) | Pinned toolchain | Edition |
| --- | --- | --- | --- |
| P2P-HEAD | 1.88 (`Cargo.toml:27`) | `1.99.0` (`rust-toolchain.toml:2`, pinned in commit `6c2d1cc5`, 2026-10-02) | 2024 (`Cargo.toml:17`) |
| P2P-0.12 | 1.88 (`Cargo.toml:25`) | `stable` (`rust-toolchain.toml:2`) | 2024 (`Cargo.toml:15`) |
| P2P-0.4.5 | 1.88 (`Cargo.toml:24`) | `stable` (`rust-toolchain.toml:2`) | 2024 (`Cargo.toml:14`) |
| HYD-HEAD | 1.88.0 (`Cargo.toml:5`) | none | 2024 (`Cargo.toml:4`) |
| HYD-2.1.5 | 1.88.0 (`Cargo.toml:5`) | none | 2024 (`Cargo.toml:4`) |

Every pinned version declares 1.88, which matches our workspace
(`Cargo.toml:16`) and the `hashbridge-dev:1.88` image. P2P-HEAD develops on
1.99.0, though, so a 1.88 build is the declared floor but not what its CI
exercises. Phase 0.3's source build should run under both 1.88 and 1.99.

## Crate graph

### P2Poolv2 (P2P-HEAD, `Cargo.toml:2-11`)

Workspace members: `bitcoindrpc`, `p2poolv2_wallet`, `p2poolv2_config`,
`p2poolv2_lib`, `p2poolv2_node`, `p2poolv2_cli`, `p2poolv2_api`,
`p2poolv2_tests`, `p2poolv2_sim`. Every crate sets `publish = false`
(`Cargo.toml:28`, inherited through `publish.workspace = true`), so **none is
on crates.io**. They can only be consumed as git dependencies pinned by tag,
which is how Hydrapool consumes them.

```
p2poolv2_node (bin "p2poolv2", "verify_chain")
 ├─ p2poolv2_lib ──┬─ bitcoindrpc
 │                 ├─ p2poolv2_config ── p2poolv2_wallet, bitcoindrpc
 │                 └─ p2poolv2_wallet
 ├─ p2poolv2_api ── p2poolv2_lib
 ├─ p2poolv2_cli ── p2poolv2_lib, p2poolv2_wallet
 └─ bitcoindrpc
p2poolv2_sim ── p2poolv2_node, p2poolv2_lib, p2poolv2_config, bitcoindrpc
p2poolv2_tests (dev) ── p2poolv2_lib[test-utils, hydrapool-pplns-accounting], p2poolv2_api, bitcoindrpc
```

Sources: `p2poolv2_lib/Cargo.toml:45,52-53`, `p2poolv2_config/Cargo.toml:21-22`,
`p2poolv2_api/Cargo.toml:17`, `p2poolv2_cli/Cargo.toml:21-22`,
`p2poolv2_node/Cargo.toml:29-32`, `p2poolv2_sim/Cargo.toml:23-26`,
`p2poolv2_tests/Cargo.toml:24-25,39`.

`p2poolv2_lib` holds everything that matters to us: the stratum server, the
work/coinbase builder, the accounting (both PPLNS variants), the sharechain,
the RocksDB store and the libp2p node. It has one feature that matters,
`hydrapool-pplns-accounting` (`p2poolv2_lib/Cargo.toml:17`), which selects
Hydrapool's accounting path (TDR 02).

The workspace grew between versions. P2P-0.4.5 had five crates plus tests
(`Cargo.toml` members: `bitcoindrpc`, `p2poolv2_lib`, `p2poolv2_node`,
`p2poolv2_cli`, `p2poolv2_api`). P2P-0.12 added `p2poolv2_config`. P2P-HEAD added
`p2poolv2_wallet` and `p2poolv2_sim`.

Key third-party versions (from each `Cargo.lock`):

| | bitcoin | libp2p | rocksdb |
| --- | --- | --- | --- |
| P2P-HEAD | 0.32.102 | 0.56.0 | 0.25.0 |
| P2P-0.12 / HYD-HEAD | 0.32.6 | 0.53.2 | 0.24.0 |
| P2P-0.4.5 / HYD-2.1.5 | 0.32.6 | 0.53.2 | 0.23.0 |

P2P-0.12 also depends on `rust_decimal` 1.36 (`Cargo.toml:70-74`). It is gone
from P2P-HEAD's manifests. TDR 02 covers where it was used.

### Hydrapool

Hydrapool is a thin binary crate (`src/main.rs`, `src/background_tasks.rs`,
`src/signal.rs`, `src/bin/hydrapool_cli.rs`). It consumes four P2Poolv2 crates
as git dependencies:

| Hydrapool | P2Poolv2 tag | Crates | Reference |
| --- | --- | --- | --- |
| v2.6.0 (HYD-HEAD) | `v0.12.0` (lock: `8eca024b`, `Cargo.lock:482`) | `p2poolv2_lib` with `features = ["hydrapool-pplns-accounting"]`, `p2poolv2_cli`, `p2poolv2_api`, `bitcoindrpc` | `Cargo.toml:40-43` |
| v2.1.5 (HYD-2.1.5) | `hydrapool.v0.4.5` (lock: `383696e9`, `Cargo.lock:490`) | `p2poolv2_lib`, `p2poolv2_cli`, `p2poolv2_api`, `bitcoindrpc` (no feature flag) | `Cargo.toml:34-37` |

The phase plan's "v0.4.5 at Hydrapool v2.1.5" is confirmed. Hydrapool does not
use `p2poolv2_node`, `p2poolv2_config` or the libp2p node: `src/main.rs:18-35`
imports the stratum server, GBT/notify/tracker actors, ZMQ listener, store and
writer, the `sharechain_pplns::Payout` type, stats/metrics and the API server
from `p2poolv2_lib` / `p2poolv2_api`. `src/background_tasks.rs:73` uses
`simple_pplns::SimplePplnsShare`. `src/bin/hydrapool_cli.rs:17` re-exports
`p2poolv2_cli::commands`. So **Hydrapool is P2Poolv2's stratum and accounting
code run without the sharechain**. That matters for TDR 02: the "Hydrapool
code" we would extend lives in the P2Poolv2 repository.

### SRI and CDK

Neither tree references SRI or CDK. There are no `sv1_api`, `*_sv2`, `cdk` or
`cashu` crates in any of the five `Cargo.lock` files, and no source references
outside docs. Both are therefore dependencies we would add ourselves (spec §1:
SV2 translator, Phase 3.3; mint, Phase 3.4).

- **SRI** (`stratum-mining/stratum` at `fe699104`): the workspace now contains
  only `stratum-core` (`Cargo.toml:4-6`) and the protocol crates under `sv1/`
  and `sv2/`: `stratum-core` 0.7.0, `sv1_api` 7.0.0, `binary_sv2` 8.0.0,
  `codec_sv2` 8.0.0, `framing_sv2` 9.0.0, `noise_sv2` 2.1.0, `mining_sv2`
  13.0.0, `job_declaration_sv2` 11.0.0, `template_distribution_sv2` 8.0.0,
  `channels_sv2` 9.0.0 and others. Each crate's own `Cargo.toml` declares
  `license = "MIT OR Apache-2.0"`, as does `LICENSE.md:1-2`. **The role binaries
  the spec names (`pool_sv2`, `translator_sv2`) are no longer in this
  repository.** Phase 3.3 must locate their current home and pin it, and verify
  that licence separately.
- **CDK** (`cashubtc/cdk` at `3523c8a9`): workspace version 0.18.0, MSRV 1.85.0,
  `license = "Apache-2.0 OR MIT"` (`Cargo.toml:39-43`, `LICENSE.md:1-2`). The
  spec's "MIT (verify)" becomes MIT or Apache-2.0.

## Licences

| Component | Licence | Reference |
| --- | --- | --- |
| Hydrapool (all versions read) | AGPLv3 (`license = "AGPLv3"`, which is not an SPDX id; the file is the AGPL v3 text) | HYD-HEAD `Cargo.toml:7`, `LICENSE:1-2`; HYD-2.1.5 `Cargo.toml:7` |
| P2Poolv2 ≤ v0.15.2 | AGPL-3.0-or-later (P2P-0.12 `Cargo.toml:17`), "AGPLv3" (P2P-0.4.5 `Cargo.toml:16`) | |
| P2Poolv2 ≥ v0.15.3 | **MIT OR Apache-2.0** (P2P-HEAD `Cargo.toml:19`, `LICENSE-MIT`, `LICENSE-APACHE`) | relicensed in commit `70a8b0b9` (2026-09-07, "Relicense from AGPL-3.0 to MIT OR Apache-2.0"; contributor consent collected in upstream issue 611); first release containing it is v0.15.3 (2026-09-21, `CHANGELOG.md:171-178`) |
| P2Poolv2 dependency policy | permissive only; "any copyleft licence (GPL, AGPL, LGPL, MPL) is disqualifying" | P2P-HEAD `deny.toml:14-29` |
| SRI protocol crates | MIT OR Apache-2.0 | SRI per-crate `Cargo.toml`, `LICENSE.md:1-2` |
| CDK | Apache-2.0 OR MIT | CDK `Cargo.toml:41` |
| HashBridge | AGPL-3.0-only | our `Cargo.toml:15`, ADR-001 |

Consequences:

1. The spec's licensing paragraph (§1, "Hydrapool and P2Poolv2 are AGPLv3") is
   half out of date. Hydrapool is still AGPLv3, but P2Poolv2's current code is
   permissive. ADR-001's choice, AGPL-3.0-only for all of HashBridge, is still
   valid: we link Hydrapool (AGPL) into the hub, and MIT/Apache code can be
   combined into an AGPL work.
2. **Upstreaming gets one new constraint.** A patch to P2Poolv2 (the RFC, TDR 01)
   must be contributed under MIT OR Apache-2.0. Code that we write in our
   AGPL crates cannot be pasted into an upstream PR unless every author agrees
   to dual-license it. The RFC's reference implementation should therefore be
   written for upstream from the start, either as a fresh patch against
   P2P-HEAD or by relicensing the relevant `hubledger` pieces (tagged hash, the
   commitment encoder) under MIT OR Apache-2.0 too. `deny.toml` would also
   reject any AGPL dependency, so upstream cannot depend on `hubledger`.
3. A hub that pins Hydrapool v2.6.0 runs AGPL P2Poolv2 v0.12.0. A sidecar built
   on P2P-HEAD runs MIT/Apache code. Both combine into an AGPL HashBridge, but the
   two components ship at P2Poolv2 versions four minors apart. TDR 01 and 02
   record where those versions differ in ways that matter.

## Impact on v0.1

| Finding | v0.1 today | Change needed? |
| --- | --- | --- |
| MSRV 1.88 everywhere | `rust-version = "1.88"`, dev image 1.88 | No. Add a 1.99 job when the sidecar starts depending on P2P-HEAD. |
| P2Poolv2 crates are git-only (`publish = false`) | no upstream dependency yet | When 1.3 / 2.1 add them: pin by tag **and** commit in `Cargo.toml`, as Hydrapool does, and add the git source to `cargo-deny`'s allow list. |
| Hydrapool is a thin wrapper on `p2poolv2_lib` | `hub-api` is our own engine | Affects 1.3 (TDR 02): integrating Hydrapool means depending on `p2poolv2_lib@v0.12.0` with `hydrapool-pplns-accounting`, not on a Hydrapool library. Hydrapool publishes no library crate. |
| P2Poolv2 is now MIT OR Apache-2.0 | ADR-001: AGPL-3.0-only | Licence choice stands. The upstream RFC's reference patch must be MIT/Apache (see consequence 2). Spec §1's licence table should be amended. |
| SRI roles moved out of `stratum-mining/stratum` | not started (3.3) | Re-pin in Phase 3.3. Spec §1 "SRI crates, e.g. `pool_sv2` on crates.io" is stale. |
| CDK is MIT OR Apache-2.0 | not started (3.4) | None. Close the "(verify)" in spec §1. |
