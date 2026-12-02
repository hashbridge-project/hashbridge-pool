#!/usr/bin/env bash
# Start a new share chain: build the node for it and write its parameter file. The chain's
# clock starts now, so ASERT has nothing to catch up on. Every node of it builds with the
# same two values, which scripts/hub-up.sh reads from the file.
#
#   scripts/new-network.sh --chain signet --out my-network.toml
#
#   --chain NAME        signet, testnet4 or mainnet: the file starts from networks/NAME.toml
#   --out FILE          where to write the file
#   --floor-bits HEX    an easier share floor, for a test network with little hashrate. Eight
#                       hex digits, the node's compact target
#   --genesis-time T    seconds since the epoch; defaults to now, and must not be in the future
#   --tag IMAGE         the node image to build (hashbridge-node:0.1)
#   --seed MULTIADDR    a node to dial; repeat for more
#   --dns-seed H:P      a DNS seed host:port to resolve; repeat for more
#
# Environment: NODE_SRC (the node's source, ../hashbridge-node).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

CHAIN=""; OUT=""; FLOOR=""; TIME=""; TAG=hashbridge-node:0.1; SEEDS=(); DNS_SEEDS=()
usage() { sed -n '/^#   scripts/,/^# Environment/p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-1}"; }
plain() { [[ "$1" =~ ^[^[:space:][:cntrl:]]+$ ]] && [[ "$1" != *[\"\'\\]* ]]; }
dns_seed_ok() {
  plain "$1" || return 1
  if [[ "$1" =~ ^\[[0-9A-Fa-f:]+\]:([0-9]{1,5})$ ]]; then
    [ $((10#${BASH_REMATCH[1]})) -ge 1 ] && [ $((10#${BASH_REMATCH[1]})) -le 65535 ]
  elif [[ "$1" =~ ^[^]:[]+:([0-9]{1,5})$ ]]; then
    [ $((10#${BASH_REMATCH[1]})) -ge 1 ] && [ $((10#${BASH_REMATCH[1]})) -le 65535 ]
  else
    return 1
  fi
}
while [ $# -gt 0 ]; do
  case "$1" in
    --chain) CHAIN="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --floor-bits) FLOOR="$2"; shift 2 ;;
    --genesis-time) TIME="$2"; shift 2 ;;
    --tag) TAG="$2"; shift 2 ;;
    --seed) SEEDS+=("$2"); shift 2 ;;
    --dns-seed) DNS_SEEDS+=("$2"); shift 2 ;;
    -h|--help) usage 0 ;;
    *) echo "unknown option $1" >&2; usage ;;
  esac
done
for s in "${SEEDS[@]+"${SEEDS[@]}"}"; do
  [[ "$s" =~ ^/[A-Za-z0-9./:_-]+$ ]] || { echo "invalid --seed multiaddr: $s" >&2; exit 1; }
done
for s in "${DNS_SEEDS[@]+"${DNS_SEEDS[@]}"}"; do
  dns_seed_ok "$s" || { echo "invalid --dns-seed host:port: $s" >&2; exit 1; }
done
BASE="$ROOT/networks/$CHAIN.toml"
[ -f "$BASE" ] || { echo "--chain: no networks/$CHAIN.toml" >&2; usage; }
[ -n "$OUT" ] || { echo "--out is required" >&2; usage; }
# The hub takes hex in lowercase only: the federation's id hashes it as written.
FLOOR="$(printf '%s' "$FLOOR" | tr 'A-F' 'a-f')"
[ -n "$TIME" ] || TIME="$(date +%s)"
[ "$TIME" -le "$(date +%s)" ] || {
  echo "--genesis-time is in the future: no share could follow genesis until then" >&2
  exit 1
}
SRC="${NODE_SRC:-$ROOT/../hashbridge-node}"

docker build -t "$TAG" \
  --build-arg HASHBRIDGE_SHARE_FLOOR_BITS="$FLOOR" \
  --build-arg HASHBRIDGE_GENESIS_TIME="$TIME" \
  -f "$SRC/docker/p2poolv2/Dockerfile" "$SRC"

NETWORK="$CHAIN"; [ "$CHAIN" != mainnet ] || NETWORK=bitcoin
HASH="$(docker run --rm -e RUST_LOG=error --entrypoint p2poolv2_cli "$TAG" genesis --network "$NETWORK" | tr -d '\r' | tail -1 | tr 'A-F' 'a-f')"
[ "${#HASH}" -eq 64 ] || { echo "the node printed no genesis hash: $HASH" >&2; exit 1; }

LIST=""
for s in "${SEEDS[@]+"${SEEDS[@]}"}"; do LIST="$LIST\"$s\", "; done
LIST="${LIST%, }"
DNS_LIST=""
for s in "${DNS_SEEDS[@]+"${DNS_SEEDS[@]}"}"; do DNS_LIST="$DNS_LIST\"$s\", "; done
DNS_LIST="${DNS_LIST%, }"
sed -e "s/^genesis_time = .*/genesis_time = $TIME/" \
    -e "s/^genesis_share_hash = .*/genesis_share_hash = \"$HASH\"/" \
    -e "s|^seeds = .*|seeds = [$LIST]|" \
    -e "s|^dns_seeds = .*|dns_seeds = [$DNS_LIST]|" \
    "$BASE" > "$OUT"
if [ ${#DNS_SEEDS[@]} -gt 0 ] && ! grep -q '^dns_seeds =' "$OUT"; then
  printf 'dns_seeds = [%s]\n' "$DNS_LIST" >> "$OUT"
fi
[ -z "$FLOOR" ] || sed -i "s/^floor_bits = .*/floor_bits = \"$FLOOR\"/" "$OUT"
echo "Wrote $OUT: chain $CHAIN, genesis $HASH, time $TIME."
