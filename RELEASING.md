# Releasing

This document defines the versioning policy, pre-release verification checklist, lockstep tagging
procedure across `hashbridge-pool` and `hashbridge-node`, artifact verification commands, and
digest-pinned container supply-chain rules.

Both repositories ship automated release workflows (`.github/workflows/release.yml`) triggered on
`v*` tags (and `workflow_dispatch` for dry runs; dry runs never publish releases or push container
images even when dispatched on a tag ref). They build Linux `x86_64` and `aarch64` release tarballs
natively on `ubuntu-latest` and `ubuntu-24.04-arm` inside digest-pinned Rust containers, generate
CycloneDX and SPDX JSON SBOMs, produce and sign `SHA256SUMS`, and optionally build and push
multi-arch (`linux/amd64`, `linux/arm64`) container images when repository variable
`ENABLE_GHCR=true` (skipped otherwise so tarball releases never block on multi-arch container builds).

### Dual-Forge Support (GitHub Mirror & Self-Hosted Forgejo/Gitea)

Both repositories are developed on a self-hosted Forgejo/Gitea instance and mirrored to GitHub for
public CI and releases. `.github/workflows/release.yml` works on both forges without editing YAML:

- **GitHub release mirror (`github.server_url == 'https://github.com'`):** Runs natively with
  keyless Sigstore OIDC `cosign` signing (for `SHA256SUMS` and GHCR images) and GitHub SLSA
  provenance attestations (`actions/attest-build-provenance`), pushing images to `ghcr.io` when
  `vars.ENABLE_GHCR == 'true'`.
- **Self-hosted Forgejo/Gitea Actions (or key-based signing on GitHub):** Set secret
  `COSIGN_PRIVATE_KEY` (and optional `COSIGN_PASSWORD`) to sign `SHA256SUMS` (`SHA256SUMS.sig`) and
  container digests using a project cosign key, and optionally set `vars.CONTAINER_REGISTRY`
  (default `ghcr.io`), `vars.REGISTRY_USERNAME`, `secrets.REGISTRY_PASSWORD`, `vars.AMD64_RUNNER`
  (default `ubuntu-latest`), and `vars.ARM64_RUNNER` (default `ubuntu-24.04-arm`) so self-hosted
  registries and runner labels work without editing YAML. GitHub-only OIDC and attestation steps
  are automatically skipped on non-GitHub forges, and `cosign` signing runs only on real `v*` tag
  pushes (never on `workflow_dispatch` dry runs).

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

## Binary Compatibility (`glibc` Baselines)

Prebuilt Linux release tarballs (`x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`) are
compiled inside digest-pinned official Rust Debian containers rather than on the host runner's
Ubuntu libc:

- **`hashbridge-pool` (`hb-hub`, `auditor`, `hb-miner`):** Built in `rust:1.88-bookworm` — requires
  **`glibc >= 2.36`** (Debian 12 Bookworm, Ubuntu 24.04+, or equivalent).
- **`hashbridge-node` (`p2poolv2`, `p2poolv2_cli`):** Built in `rust:1.99-slim-trixie` — requires
  **`glibc >= 2.41`** (Debian 13 Trixie or equivalent; hosts on older distributions should run the
  official container image).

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
3. **Real Bitcoin Core 31.2 regtest & RBF checks:**
   ```bash
   scripts/regtest-smoke.sh
   BDK=1 scripts/regtest-smoke.sh
   FRAGMENTED=1 scripts/regtest-smoke.sh
   CHEAT=underpay EXPECT_RULE=5 scripts/regtest-smoke.sh
   BITCOIN_BIN=/path/to/bitcoin/bin scripts/regtest-faults.sh
   docker build -t hashbridge-bitcoind:31.2 -f docker/bitcoind.Dockerfile docker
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
   `CHANGELOG.md`, align workspace versions, and push matching tags to both repositories.

## Lockstep Tagging Procedure (`v0.2.0-rc1` and Releases)

`hashbridge-pool` and `hashbridge-node` are tagged in lockstep so every hub release pins an exact,
audited sharechain node commit via `DEFAULT_NODE_COMMIT` in `scripts/hub-up.sh`:

1. **Finalize and tag `hashbridge-node` first (on `origin` only — never push to `upstream`):**
   - `hashbridge-node` intentionally keeps upstream P2Poolv2's `[workspace.package] version`
     (`0.16.2`) in `Cargo.toml` to minimize fork diff and cherry-pick conflicts, while accepting
     lockstep HashBridge semver tags (`^v[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?$`, e.g. `v0.2.0-rc1`,
     `v0.2.0`) pinned by exact commit SHA via `DEFAULT_NODE_COMMIT` in `scripts/hub-up.sh`.
   ```bash
   cd ../hashbridge-node
   git checkout main && git pull origin main
   NODE_SHA="$(git rev-parse HEAD)"
   git tag -s v0.2.0-rc1 -m "HashBridge Node v0.2.0-rc1"
   git push origin v0.2.0-rc1
   ```
2. **Pin `DEFAULT_NODE_COMMIT`, bump version, and tag `hashbridge-pool`:**
   - Set `DEFAULT_NODE_COMMIT` in `scripts/hub-up.sh` to `$NODE_SHA`.
   - Set `[workspace.package] version` in `hashbridge-pool/Cargo.toml` (e.g. `0.2.0` for
     `v0.2.0-rc1` and `v0.2.0`; `hashbridge-pool`'s `release.yml` enforces that tag `v*` matches
     `Cargo.toml` as `v<version>` or `v<version>-rc*`).
   - Date `CHANGELOG.md` and commit the release prep on `main`.
   - Push `main` and the matching tag:
     ```bash
     git tag -s v0.2.0-rc1 -m "HashBridge Pool v0.2.0-rc1"
     git push origin main v0.2.0-rc1
     ```
3. **Confirm both release workflows complete cleanly:**
   - `hashbridge-pool/.github/workflows/release.yml` publishes `hashbridge-pool-<tag>-x86_64-unknown-linux-gnu.tar.gz`,
     `hashbridge-pool-<tag>-aarch64-unknown-linux-gnu.tar.gz`, `.cdx.json` + `.spdx.json` SBOMs,
     `SHA256SUMS` + `SHA256SUMS.sig` (+ `SHA256SUMS.pem` for keyless OIDC), and (when
     `ENABLE_GHCR=true`) the signed multi-arch container image.
   - `hashbridge-node/.github/workflows/release.yml` publishes `hashbridge-node-<tag>-x86_64-unknown-linux-gnu.tar.gz`,
     `hashbridge-node-<tag>-aarch64-unknown-linux-gnu.tar.gz`, `.cdx.json` + `.spdx.json` SBOMs,
     `SHA256SUMS` + `SHA256SUMS.sig` (+ `SHA256SUMS.pem` for keyless OIDC), and (when
     `ENABLE_GHCR=true`) the signed multi-arch container image.

## Verifying Release Artifacts

### Tarballs, SBOMs, and Signed `SHA256SUMS`

Download the release tarball(s), SBOM(s), `SHA256SUMS`, and `SHA256SUMS.sig` (plus `SHA256SUMS.pem`
for keyless GitHub OIDC releases) into one directory. Verify the signature on `SHA256SUMS` **first**,
then check the SHA-256 digests:

- **Keyless GitHub OIDC release (GitHub mirror):**
  ```bash
  cosign verify-blob \
    --certificate SHA256SUMS.pem \
    --signature SHA256SUMS.sig \
    --certificate-identity-regexp "^https://github\\.com/<owner>/hashbridge-pool/\\.github/workflows/release\\.yml@refs/tags/v" \
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
    SHA256SUMS

  gh attestation verify SHA256SUMS --owner <owner>
  gh attestation verify hashbridge-pool-v0.2.0-rc1-x86_64-unknown-linux-gnu.tar.gz --owner <owner>
  ```
- **Key-based release (self-hosted Forgejo/Gitea Actions or pinned project key `cosign.pub`):**
  ```bash
  cosign verify-blob \
    --key cosign.pub \
    --signature SHA256SUMS.sig \
    SHA256SUMS
  ```
- **Verify downloaded files against the verified `SHA256SUMS` and inspect SBOMs:**
  ```bash
  sha256sum --ignore-missing -c SHA256SUMS
  jq '.components | length' hashbridge-pool-v0.2.0-rc1.cdx.json
  ```

### Signed Container Images (`cosign` & Provenance)

When `ENABLE_GHCR=true` publishes images to `ghcr.io` (or `CONTAINER_REGISTRY`), verify the image
signature and provenance attestation before deploying:

```bash
REGISTRY="ghcr.io"
IMAGE="${REGISTRY}/<owner>/hashbridge-pool:v0.2.0-rc1"
DIGEST="$(docker buildx imagetools inspect "$IMAGE" --format '{{.Manifest.Digest}}')"

# Keyless GitHub OIDC:
cosign verify \
  --certificate-identity-regexp "^https://github\\.com/<owner>/hashbridge-pool/\\.github/workflows/release\\.yml@refs/tags/v" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  "${REGISTRY}/<owner>/hashbridge-pool@${DIGEST}"

gh attestation verify "oci://${REGISTRY}/<owner>/hashbridge-pool@${DIGEST}" \
  --owner <owner>

# Or key-based (Forgejo/Gitea / project cosign.pub):
cosign verify --key cosign.pub "${REGISTRY}/<owner>/hashbridge-pool@${DIGEST}"
```

Repeat with `hashbridge-node` for the node container image.

## Rolling a Hub Forward

Back up the database, wallet, and hub key (`docs/operator.md`). If upgrading from a release before
`v0.2.0-rc3`, ensure `blockmaxweight=3900000` is present at the top of `config/bitcoin.conf` (and
restart `bitcoind`) so Bitcoin Core reserves headroom for 500-output federation coinbases.

Then rebuild or pull **both** `hub` and `node` (`scripts/hub-up.sh` passes `--build` by default
when using local source images unless `--no-build` or `HB_IMAGE`/`HB_NODE_IMAGE` is set, or
pass `--pull` for prebuilt GHCR images; rebuilding `hub` alone leaves `node` on the old image):

```bash
# Source build (check out both repos at the matching release tag first):
git fetch --tags && git checkout <tag>
git -C ../hashbridge-node fetch --tags && git -C ../hashbridge-node checkout <tag>
docker compose --profile hub --profile federation up -d --build hub node

# Prebuilt GHCR images (requires HB_IMAGE and HB_NODE_IMAGE set in .env to ghcr.io/hashbridge-project/...):
docker compose --profile hub --profile federation pull hub node
docker compose --profile hub --profile federation up -d --no-deps hub node
```

Stratum drops for the restart: miners reconnect by themselves, and their firmware's backup pool covers the
gap. A hub restarts with its ledger exactly as committed. To roll back, restore the backup: an older
build refuses a newer schema, and shares mined since then would be lost, which auditors report as
withheld receipts.

## Supply Chain & Reproducibility

Every base image, third-party service container, and GitHub Action across both repositories is pinned
by immutable digest or 40-character commit SHA:

| Repository / File | Pinned Image Reference | Platforms |
| --- | --- | --- |
| `hashbridge-pool/docker/Dockerfile`, `docker/dev.Dockerfile` | `rust:1.88-bookworm@sha256:af306cfa71d987911a781c37b59d7d67d934f49684058f96cf72079c3626bfe0` | `linux/amd64`, `linux/arm64` |
| `hashbridge-pool/docker/Dockerfile`, `docker/bitcoind.Dockerfile`, `docker/bitcoin-node.Dockerfile` | `debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | `linux/amd64`, `linux/arm64` |
| `hashbridge-pool/docker-compose.yml` (`relay`, optional `--profile relay`) | `scsibug/nostr-rs-relay:0.9.0@sha256:03f54bfbffff80a50db62c9287913bd25a2dec08033b56d2122bc2550363d5c5` | `linux/amd64` only (upstream) |
| `hashbridge-pool/docker-compose.yml` (`prometheus`) & `hashbridge-node/docker/docker-compose.metrics.yml` | `prom/prometheus:v3.1.0@sha256:6559acbd5d770b15bb3c954629ce190ac3cbbdb2b7f1c30f0385c4e05104e218` | `linux/amd64`, `linux/arm64` |
| `hashbridge-pool/docker-compose.yml` (`grafana`) & `hashbridge-node/docker/docker-compose.metrics.yml` | `grafana/grafana:11.4.0@sha256:d8ea37798ccc41061a62ab080f2676dda6bf7815558499f901bdb0f533a456fb` | `linux/amd64`, `linux/arm64` |
| `hashbridge-pool/docker-compose.yml` (`caddy`) | `caddy:2.9.1-alpine@sha256:b4e3952384eb9524a887633ce65c752dd7c71314d2c2acf98cd5c715aaa534f0` | `linux/amd64`, `linux/arm64` |
| `hashbridge-node/docker/p2poolv2/Dockerfile`, `docker/dev.Dockerfile` | `rust:1.99-slim-trixie@sha256:f6c4a35d21dbb3c89d7a8d056c193e94fc09037f2b58dd858b09c39a47dd02d7` | `linux/amd64`, `linux/arm64` |
| `hashbridge-node/docker/p2poolv2/Dockerfile` (runner) | `debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0` | `linux/amd64`, `linux/arm64` |
| `hashbridge-node/docker/bitcoind/Dockerfile` | `alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab` | `linux/amd64`, `linux/arm64` |
| `hashbridge-node/.devcontainer/Dockerfile` | `mcr.microsoft.com/devcontainers/rust:1-trixie@sha256:b7d424781c0e8b5b2897f0c57cb69a15675cc2bbd260be24dce6e0672914830e` | `linux/amd64`, `linux/arm64` |

Note on architecture support: all core hub, node, Bitcoin Core, Prometheus, Grafana, and Caddy
images are multi-arch (`linux/amd64` + `linux/arm64`). `scsibug/nostr-rs-relay:0.9.0` (used only
in the optional `--profile relay`) is published upstream as `linux/amd64`-only; ARM64 operators who
want a local relay should build `nostr-rs-relay` from source or point `--relay` at an external
NIP-01 relay.

Both Bitcoin Core Dockerfiles (`docker/bitcoind.Dockerfile` for 31.2 and
`docker/bitcoin-node.Dockerfile` for 31.2 multiprocess) verify `SHA256SUMS.asc` against the 7 pinned
Guix builder PGP keys in `docker/bitcoin-core-keys/`, deduplicating by distinct primary key
fingerprint (`VALIDSIG` `$NF`, `MIN_PGP_SIGS=3`, refusing any `BADSIG` or `REVKEYSIG`) before
extracting the tarball.

### Refreshing Pinned Image Digests

Always pin the **multi-arch manifest list** digest (never a single-platform `amd64` digest, except
for upstream single-arch images like `scsibug/nostr-rs-relay`) so both `linux/amd64` and
`linux/arm64` builds resolve from the same reference:

```bash
docker buildx imagetools inspect <image>:<tag> --format '{{.Manifest.Digest}}'
```

Verify the expected architectures appear in the full manifest list
(`docker buildx imagetools inspect <image>:<tag>`), update the `@sha256:...` digest in the
corresponding Dockerfile(s) or Compose file(s), validate `docker compose -f docker-compose.yml config`,
and commit the refresh with the image changelog/security advisory noted in the commit message.

Remaining reproducibility gap: container builds still pull Debian runtime packages (`ca-certificates`,
`curl`, `gnupg`) from unpinned `apt` repos rather than a `snapshot.debian.org` timestamp, and Rust
release binaries are built with `--locked` but not yet verified bit-for-bit identical across
independent hosts (e.g. via `--remap-path-prefix` and `SOURCE_DATE_EPOCH`).

## P2 release gate

Set repository variables RELEASE_PGP_PUBLIC_KEY (armored public key) and
RELEASE_PGP_FINGERPRINT (uppercase primary fingerprint). Protect the v* tag
namespace against updates. Manual runs also require an existing signed tag.
Only the verified commit feeds builds, the workspace checks, both independent
vector readers and the Core smoke suite. Tag pushes verify the cosign signatures
on the checksum manifest and enabled container digest before publishing the
release. Self-hosted runners must provide the project signing key.
