# Releasing

This document defines the versioning policy, pre-release verification checklist, lockstep tagging
procedure across `hashbridge-pool` and `hashbridge-node`, artifact verification commands, and
digest-pinned container supply-chain rules.

Both repositories ship automated release workflows (`.github/workflows/release.yml`) triggered on
`v*` tags (and `workflow_dispatch` for dry runs). They build Linux `x86_64` and `aarch64` release
tarballs, CycloneDX and SPDX JSON SBOMs, `SHA256SUMS`, and multi-arch (`linux/amd64`,
`linux/arm64`) container images. Pushing container images to GHCR and signing them with keyless
Sigstore `cosign` + SLSA provenance attestations is enabled when repository variable
`ENABLE_GHCR=true`.

## Versions

SemVer on the workspace version in `hashbridge-pool/Cargo.toml`, one version for all crates. While
it is `0.x`, a minor bump may break things, with the change named in `CHANGELOG.md`.

What counts as breaking, even in a patch's clothing:

- **Consensus.** The share format and the payout rule. A hub and node pair must agree with their
  federation, so these go through a parameter change, never a plain upgrade.
- **Audit formats.** Receipt, snapshot and leaf bytes, and event layouts. These are pinned in
  `fixtures/v1` and in the Rust, Python and JavaScript implementations. A format change adds a
  version: old roots are on chain and must keep verifying. Record it in
  `docs/implementation-status.md`.
- **The database.** A schema bump upgrades in place on start and cannot be rolled back by an older
  build, which refuses it. Back up first.
- **Config.** Unknown keys are refused, so a removed key stops a hub from starting. Say so.

## Pre-Release Checklist

1. **Workspace unit, integration, and lint gates (`hashbridge-pool`):** On a clean tree, run:
   ```bash
   scripts/cargo.sh fmt --all -- --check
   scripts/cargo.sh clippy --workspace --all-targets -- -D warnings
   scripts/cargo.sh test --workspace
   ```
2. **Cross-implementation vectors, web UI, and installer:**
   ```bash
   python -I tools/pyledger/pyledger.py fixtures/v1
   node web/hb.test.js
   docker run --rm -v "$PWD":/work -w /work hashbridge-dev:1.88 bash scripts/test-hub-up.sh
   ```
3. **Real Bitcoin Core 28.1 regtest & RBF checks:**
   ```bash
   scripts/regtest-smoke.sh
   BDK=1 scripts/regtest-smoke.sh
   FRAGMENTED=1 scripts/regtest-smoke.sh
   CHEAT=underpay EXPECT_RULE=5 scripts/regtest-smoke.sh
   docker build -t hashbridge-bitcoind:28.1 -f docker/bitcoind.Dockerfile docker
   scripts/core-rbf-check.sh
   ```
   (Plus `RBF=1` / fee-bump tests in `crates/harness/tests/wallet.rs` covering distribution and
   coin-merge BIP-125 fee bumps, output-order-independent `vout` re-keying, and 6-block reorg
   surveillance.)
4. **Multi-hub federation & 3-hub chaos soak:** Bring up the multi-hub lab (`lab/two-hubs/up.sh`
   and 3-hub federation soak with `lab/two-hubs/chaos.sh` covering node/hub/bitcoind kills,
   partitions, silent TCP drops, latency/loss, and live key rotation), leave it mining, and run
   `lab/two-hubs/audit.sh`: every miner on every hub must pass Rules 1–7.
5. **Hardware ASIC soak across UTC midnight:** Run the S21 lab (`lab/`) across a UTC midnight on
   the release images and verify `lab/audit.sh` passes Rules 1–10 on both paths (including
   `split=auto` midnight carry and daily `hb-fpps-1` settlement).
6. **Sharechain node fork (`hashbridge-node`):** Verify ASCII-only compliance and run under Rust
   `1.99.0` (`.hb-cargo.sh` or CI):
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo nextest run --workspace
   cargo nextest run -p p2poolv2_lib --features sim
   ```
7. **Lockstep tagging:** Follow the lockstep procedure below to pin `DEFAULT_NODE_COMMIT`, date
   `CHANGELOG.md`, bump `Cargo.toml`, and push matching tags to both repositories.

## Lockstep Tagging Procedure (`v0.2.0-rc1` and Releases)

`hashbridge-pool` and `hashbridge-node` are tagged in lockstep so every hub release pins an exact,
audited sharechain node commit via `DEFAULT_NODE_COMMIT` in `scripts/hub-up.sh`:

1. **Finalize and tag `hashbridge-node` first (on `origin` only — never push to `upstream`):**
   ```bash
   cd ../hashbridge-node
   git checkout main && git pull origin main
   NODE_SHA="$(git rev-parse HEAD)"
   git tag -s v0.2.0-rc1 -m "HashBridge Node v0.2.0-rc1"
   git push origin v0.2.0-rc1
   ```
2. **Pin `DEFAULT_NODE_COMMIT`, bump version, and tag `hashbridge-pool`:**
   - Set `DEFAULT_NODE_COMMIT` in `scripts/hub-up.sh` to `$NODE_SHA`.
   - Set `[workspace.package] version` in `Cargo.toml` (e.g. `0.2.0` for `v0.2.0-rc1` and `v0.2.0`;
     `release.yml` enforces that tag `v*` matches `v<version>` or `v<version>-rc*`).
   - Date `CHANGELOG.md` and commit the release prep on `main`.
   - Push `main` and the matching tag:
     ```bash
     git tag -s v0.2.0-rc1 -m "HashBridge Pool v0.2.0-rc1"
     git push origin main v0.2.0-rc1
     ```
3. **Confirm both release workflows complete cleanly:**
   - `hashbridge-pool/.github/workflows/release.yml` publishes `hashbridge-pool-<tag>-x86_64-unknown-linux-gnu.tar.gz`,
     `hashbridge-pool-<tag>-aarch64-unknown-linux-gnu.tar.gz`, `.cdx.json` + `.spdx.json` SBOMs,
     `SHA256SUMS`, and (when `ENABLE_GHCR=true`) the signed multi-arch `ghcr.io/<owner>/hashbridge-pool:<tag>` image.
   - `hashbridge-node/.github/workflows/release.yml` publishes `hashbridge-node-<tag>-x86_64-unknown-linux-gnu.tar.gz`,
     `hashbridge-node-<tag>-aarch64-unknown-linux-gnu.tar.gz`, `.cdx.json` + `.spdx.json` SBOMs,
     `SHA256SUMS`, and (when `ENABLE_GHCR=true`) the signed multi-arch `ghcr.io/<owner>/hashbridge-node:<tag>` image.

## Verifying Release Artifacts

### Tarballs and SBOMs (`SHA256SUMS`)

Download the release tarball(s), SBOM(s), and `SHA256SUMS` from the release page into one directory
and verify:

```bash
sha256sum --ignore-missing -c SHA256SUMS
```

Inspect the accompanying CycloneDX (`.cdx.json`) or SPDX (`.spdx.json`) SBOM for the exact locked
Rust crate dependency tree shipped in that tag:

```bash
jq '.components | length' hashbridge-pool-v0.2.0-rc1.cdx.json
```

### Signed Container Images (`cosign` & Provenance)

When `ENABLE_GHCR=true` publishes images to GHCR, verify the keyless Sigstore signature and build
provenance attestation against the release workflow identity before deploying:

```bash
IMAGE="ghcr.io/<owner>/hashbridge-pool:v0.2.0-rc1"
DIGEST="$(docker buildx imagetools inspect "$IMAGE" --format '{{.Manifest.Digest}}')"

cosign verify \
  --certificate-identity-regexp "^https://github\\.com/<owner>/hashbridge-pool/\\.github/workflows/release\\.yml@refs/tags/v" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  "ghcr.io/<owner>/hashbridge-pool@${DIGEST}"

gh attestation verify "oci://ghcr.io/<owner>/hashbridge-pool@${DIGEST}" \
  --owner <owner>
```

Repeat with `hashbridge-node` for the node container image.

## Rolling a Hub Forward

Back up the database and key (`docs/operator.md`), then `docker compose up -d --build hub`. Stratum
drops for the restart: miners reconnect by themselves, and their firmware's backup pool covers the
gap. A hub restarts with its ledger exactly as committed. To roll back, restore the backup: an older
build refuses a newer schema, and shares mined since then would be lost, which auditors report as
withheld receipts.

## Supply Chain & Reproducibility

Every base image and third-party service container across both repositories is pinned by both
human-readable tag **and** immutable multi-arch OCI manifest list digest (`tag@sha256:...`):

| Repository / File | Pinned Image Reference |
| --- | --- |
| `hashbridge-pool/docker/Dockerfile`, `docker/dev.Dockerfile` | `rust:1.88-bookworm@sha256:af306cfa71d987911a781c37b59d7d67d934f49684058f96cf72079c3626bfe0` |
| `hashbridge-pool/docker/Dockerfile`, `docker/bitcoind.Dockerfile`, `docker/bitcoin-node.Dockerfile` | `debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` |
| `hashbridge-pool/docker-compose.yml` (`relay`) | `scsibug/nostr-rs-relay:0.9.0@sha256:03f54bfbffff80a50db62c9287913bd25a2dec08033b56d2122bc2550363d5c5` |
| `hashbridge-pool/docker-compose.yml` (`prometheus`) | `prom/prometheus:v3.1.0@sha256:6559acbd5d770b15bb3c954629ce190ac3cbbdb2b7f1c30f0385c4e05104e218` |
| `hashbridge-pool/docker-compose.yml` (`grafana`) | `grafana/grafana:11.4.0@sha256:d8ea37798ccc41061a62ab080f2676dda6bf7815558499f901bdb0f533a456fb` |
| `hashbridge-pool/docker-compose.yml` (`caddy`) | `caddy:2.9.1-alpine@sha256:b4e3952384eb9524a887633ce65c752dd7c71314d2c2acf98cd5c715aaa534f0` |
| `hashbridge-node/docker/p2poolv2/Dockerfile`, `docker/dev.Dockerfile` | `rust:1.99-slim-trixie@sha256:f6c4a35d21dbb3c89d7a8d056c193e94fc09037f2b58dd858b09c39a47dd02d7` |
| `hashbridge-node/docker/p2poolv2/Dockerfile` (runner) | `debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0` |

Both Bitcoin Core Dockerfiles (`docker/bitcoind.Dockerfile` for 28.1 and
`docker/bitcoin-node.Dockerfile` for 31.2 multiprocess) verify `SHA256SUMS.asc` against the pinned
Guix builder PGP keys in `docker/bitcoin-core-keys/` (`MIN_PGP_SIGS=3`, refusing any `BADSIG` or
`REVKEYSIG`) before extracting the tarball.

### Refreshing Pinned Image Digests

Always pin the **multi-arch manifest list** digest (never a single-platform `amd64` digest) so
both `linux/amd64` and `linux/arm64` builds resolve from the same reference:

```bash
docker buildx imagetools inspect <image>:<tag> --format '{{.Manifest.Digest}}'
```

Verify that both `linux/amd64` and `linux/arm64` appear in the full manifest list
(`docker buildx imagetools inspect <image>:<tag>`), update the `@sha256:...` digest in the
corresponding Dockerfile(s) or `docker-compose.yml`, validate `docker compose -f docker-compose.yml config`,
and commit the refresh with the image changelog/security advisory noted in the commit message.

Remaining reproducibility gap: container builds still pull Debian runtime packages (`ca-certificates`,
`curl`, `gnupg`) from unpinned `apt` repos rather than a `snapshot.debian.org` timestamp, and Rust
release binaries are built with `--locked` but not yet verified bit-for-bit identical across
independent hosts (e.g. via `--remap-path-prefix` and `SOURCE_DATE_EPOCH`).
