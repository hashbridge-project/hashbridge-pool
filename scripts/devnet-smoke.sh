#!/usr/bin/env bash
# End-to-end check of the shipped binaries against a local devnet:
#   hb-devnet -> hb-miner init -> hb-miner mine -> auditor run
# Runs inside the toolchain container:
#   scripts/cargo.sh build --bins && docker run ... scripts/devnet-smoke.sh
# or directly on a machine with the binaries on PATH (BIN=/path/to/target/debug).
set -euo pipefail
BIN="${BIN:-/target/debug}"
WORK="$(mktemp -d)"
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$WORK"' EXIT

"$BIN/hb-devnet" --hubs 2 --miners-per-hub 1 --base-port 3330 --audit-every 0 > "$WORK/devnet.log" 2>&1 &
for _ in $(seq 1 50); do curl -sf http://127.0.0.1:3341/health >/dev/null 2>&1 && break; sleep 0.2; done
grep -E "^hub|^network" "$WORK/devnet.log"

# A new miner onboards onto hub 0.
ADDR_SCRIPT="0014$(printf 'smoke-miner' | sha256sum | cut -c1-40)"
"$BIN/hb-miner" init --hub-api http://127.0.0.1:3341 --payout-script "$ADDR_SCRIPT" \
  --alias smoke-rig --donation-bps 0 --key-file "$WORK/miner.nsec" --worker cpu0 | tee "$WORK/init.txt"

NPUB=$(grep '^Your npub' "$WORK/init.txt" | awk '{print $3}')
HUB=$(grep '^hub_npub' "$WORK/init.txt" | cut -d'"' -f2)

timeout 60 "$BIN/hb-miner" mine --url 127.0.0.1:3340 --user smoke-rig.cpu0 --threads 2 > "$WORK/miner.log" 2>&1 || true
tail -2 "$WORK/miner.log"
sleep 8   # let the last blocks mature and distribute

cat > "$WORK/auditor.toml" <<EOF
[miner]
npub = "$NPUB"
nsec_file = "$WORK/miner.nsec"
payout_script = "$ADDR_SCRIPT"
donation_bps = 0
chain = "regtest"
[hub]
api_base = "http://127.0.0.1:3341"
hub_npub = "$HUB"
[sources]
network = "http://127.0.0.1:3339"
[rules]
grace_blocks = 1
[evidence]
publish = true
EOF
"$BIN/auditor" --config "$WORK/auditor.toml" run
echo "exit: $?"
