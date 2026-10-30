#!/usr/bin/env bash
# Run cargo inside the pinned Rust toolchain container (no local Rust needed).
#   scripts/cargo.sh test --workspace
#   scripts/cargo.sh run -p harness --bin hb-devnet
# Build the image once: docker build -t hashbridge-dev:1.88 -f docker/dev.Dockerfile docker
# Extra docker flags (e.g. port publishing) go in DOCKER_ARGS.
set -euo pipefail
cd "$(dirname "$0")/.."
SRC="$(pwd -W 2>/dev/null || pwd)"
export MSYS_NO_PATHCONV=1
exec docker run --rm ${DOCKER_ARGS:-} \
  -v "$SRC":/work \
  -v hb-cargo-registry:/usr/local/cargo/registry \
  -v hb-target:/target \
  -e CARGO_TARGET_DIR=/target \
  -e RUST_LOG="${RUST_LOG:-info}" \
  -w /work \
  "${HB_DEV_IMAGE:-hashbridge-dev:1.88}" cargo "$@"
