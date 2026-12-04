#!/usr/bin/env bash
# Run every fuzz target in Docker for FUZZ_RUNS iterations each (default 10000).
#   fuzz/smoke.sh                         every target
#   FUZZ_RUNS=1000000 fuzz/smoke.sh sv2_coinbase
# Seeds come from fixtures/ (fuzz/seed_corpus.py) into fuzz/corpus/<target>,
# which libFuzzer grows; crashes land in fuzz/artifacts/<target>. Both are
# git-ignored. Exits non-zero on the first target that finds a crash.
#
# The build shares the hb-target volume under its own directory, so it never
# waits on another worktree's /target/.cargo-lock; set FUZZ_TARGET_DIR to move it.
set -euo pipefail
cd "$(dirname "$0")/.."
SRC="$(pwd -W 2>/dev/null || pwd)"
export MSYS_NO_PATHCONV=1

IMAGE="${HB_FUZZ_IMAGE:-hashbridge-fuzz:nightly}"
FUZZ_RUNS="${FUZZ_RUNS:-10000}"
FUZZ_TARGET_DIR="${FUZZ_TARGET_DIR:-/target/fuzz}"
FUZZ_ARGS="${FUZZ_ARGS:-}"
TARGETS="${*:-hubledger_binary ipc_and_payees nostr_and_stratum_text sv2_coinbase sv1_wire ehash_wire sv2_ingress}"

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  docker build -t "$IMAGE" -f fuzz/Dockerfile fuzz
fi

# The registry volume is the one scripts/cargo.sh uses; sources are
# toolchain-independent. The nightly's own cargo home stays in the image.
exec docker run --rm ${DOCKER_ARGS:-} \
  -v "$SRC":/work \
  -v hb-cargo-registry:/usr/local/cargo/registry \
  -v hb-target:/target \
  -e CARGO_TARGET_DIR="$FUZZ_TARGET_DIR" \
  -e FUZZ_RUNS="$FUZZ_RUNS" \
  -e FUZZ_ARGS="$FUZZ_ARGS" \
  -e TARGETS="$TARGETS" \
  -w /work \
  "$IMAGE" bash -c '
set -euo pipefail
python3 -I fuzz/seed_corpus.py fixtures fuzz/corpus
for t in $TARGETS; do
  echo "=== $t: $FUZZ_RUNS runs"
  mkdir -p "fuzz/corpus/$t" "fuzz/artifacts/$t"
  cargo fuzz run --target-dir "$CARGO_TARGET_DIR" "$t" "fuzz/corpus/$t" -- \
    -runs="$FUZZ_RUNS" -max_len=65536 -rss_limit_mb=2048 -timeout=10 \
    -artifact_prefix="fuzz/artifacts/$t/" $FUZZ_ARGS
done
echo "=== all targets ran $FUZZ_RUNS runs with no crash"
'
