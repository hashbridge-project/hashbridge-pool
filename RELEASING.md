# Releasing

No release has been made. This is the policy and the checklist for the first one; the parts that
publish anything (signed images, `cargo-dist` binaries, phase plan 3.5) need a project key and a
registry that do not exist yet.

## Versions

SemVer on the workspace version in `Cargo.toml`, one version for all crates. While it is `0.x`, a
minor bump may break things, with the change named in `CHANGELOG.md`.

What counts as breaking, even in a patch's clothing:

- **Consensus.** The share format and the payout rule. A hub and node pair must agree with their
  federation, so these go through a parameter change, never a plain upgrade.
- **Audit formats.** Receipt, snapshot and leaf bytes, and event layouts. These are pinned in
  `fixtures/v1` and in the Rust, Python and JavaScript implementations. A format change adds a version:
  old roots are on chain and must keep verifying. Record it in `docs/implementation-status.md`.
- **The database.** A schema bump upgrades in place on start and cannot be rolled back by an older
  build, which refuses it. Back up first.
- **Config.** Unknown keys are refused, so a removed key stops a hub from starting. Say so.

## Checklist

1. On a clean tree, run everything: `scripts/cargo.sh test --workspace`, then `fmt --all -- --check`
   and `clippy --workspace --all-targets -- -D warnings`.
2. `python -I tools/pyledger/pyledger.py fixtures/v1` and `node web/hb.test.js`.
3. `scripts/regtest-smoke.sh`, with `CHEAT=underpay EXPECT_RULE=5` as well.
4. `lab/two-hubs/up.sh`, leave it mining, and `lab/two-hubs/audit.sh`: every miner on both hubs passes.
5. The S21 lab across a UTC midnight on the release's images, audited on both paths.
6. The same for the node fork: `.hb-cargo.sh test --workspace` on the server, under its own toolchain.
7. Date the changelog and bump the version. Tag both repositories with the same version.

## Rolling a hub forward

Back up the database and key (`docs/operator.md`), then `docker compose up -d --build hub`. Stratum
drops for the restart: miners reconnect by themselves, and their firmware's backup pool covers the gap.
A hub restarts with its ledger exactly as committed. To roll back, restore the backup: an older build
refuses a newer schema, and shares mined since then would be lost, which auditors report as withheld
receipts.

## Reproducibility

Not yet attempted. The gap to document when it is: the images are built from `rust:1.88` and Debian by
tag, not by digest.
