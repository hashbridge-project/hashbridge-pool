#!/usr/bin/env bash
# Start a new share chain: build the node for it and write its parameter file. The chain's
# clock starts now, so ASERT has nothing to catch up on. Every node of it builds with the
# same values, which scripts/hub-up.sh reads from the file.
#
#   scripts/new-network.sh --chain signet --out my-network.toml
#
#   --chain NAME        signet, testnet4 or mainnet: the file starts from networks/NAME.toml
#   --out FILE          where to write the file
#   --floor-bits HEX    an easier share floor, for a test network with little hashrate. Eight
#                       hex digits, the node's compact target
#   --max-uncles N      how many uncles a share may name, 0 to 3; 0 is a chain without them
#   --genesis-time T    seconds since the epoch; defaults to now, and must not be in the future
#   --tag IMAGE         the node image to build (hashbridge-node:0.1)
#   --seed MULTIADDR    a node to dial; repeat for more
#   --dns-seed H:P      a DNS seed host:port to resolve; repeat for more
#
# Environment: NODE_SRC (the node's source, ../hashbridge-node).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

CHAIN=""; OUT=""; FLOOR=""; TIME=""; UNCLES=""; TAG=hashbridge-node:0.1; SEEDS=(); DNS_SEEDS=()
usage() { sed -n '/^#   scripts/,/^# Environment/p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-1}"; }
plain() { [[ "$1" =~ ^[^[:space:][:cntrl:]]+$ ]] && [[ "$1" != *[\"\'\\]* ]]; }
dns_seed_ok() {
  plain "$1" || return 1
  local host="${1%:*}" port="${1##*:}"
  [[ "$1" == *:* ]] && [[ "$port" =~ ^[0-9]{1,5}$ ]] &&
    [ $((10#$port)) -ge 1 ] && [ $((10#$port)) -le 65535 ] || return 1
  if [[ "$host" =~ ^\[([0-9A-Fa-f:]+)\]$ ]]; then
    [[ "${BASH_REMATCH[1]}" == *:* ]]
  elif [[ "$host" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$ ]]; then
    [ ${#host} -le 253 ]
  else
    return 1
  fi
}
while [ $# -gt 0 ]; do
  case "$1" in
    --chain) CHAIN="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --floor-bits) FLOOR="$2"; shift 2 ;;
    --max-uncles) UNCLES="$2"; shift 2 ;;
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
[ -z "$FLOOR" ] || [[ "$FLOOR" =~ ^[0-9a-f]{8}$ ]] || { echo "--floor-bits must be 8 hex digits" >&2; exit 1; }
[ -n "$TIME" ] || TIME="$(date +%s)"
[[ "$TIME" =~ ^[0-9]{1,12}$ ]] || { echo "--genesis-time must be whole seconds" >&2; exit 1; }
[ "$TIME" -le "$(date +%s)" ] || {
  echo "--genesis-time is in the future: no share could follow genesis until then" >&2
  exit 1
}
param() { tr -d '\r' < "$BASE" | sed -n "s/^$1 = \([0-9]*\)$/\1/p"; }
RULESET="$(param ruleset_version)"; PAYEES="$(param max_payees)"
[ -n "$RULESET" ] && [ -n "$PAYEES" ] || { echo "$BASE names no ruleset_version and max_payees" >&2; exit 1; }
[ -n "$UNCLES" ] || UNCLES="$(param max_uncles)"
[[ "$UNCLES" =~ ^[0-3]$ ]] || { echo "--max-uncles must be 0 to 3" >&2; exit 1; }
SRC="${NODE_SRC:-$ROOT/../hashbridge-node}"

docker build -t "$TAG" \
  --build-arg HASHBRIDGE_SHARE_FLOOR_BITS="$FLOOR" \
  --build-arg HASHBRIDGE_GENESIS_TIME="$TIME" \
  --build-arg HASHBRIDGE_RULESET_VERSION="$RULESET" \
  --build-arg HASHBRIDGE_MAX_PAYEES="$PAYEES" \
  --build-arg HASHBRIDGE_MAX_UNCLES="$UNCLES" \
  -f "$SRC/docker/p2poolv2/Dockerfile" "$SRC"

NETWORK="$CHAIN"; [ "$CHAIN" != mainnet ] || NETWORK=bitcoin
HASH="$(docker run --rm -e RUST_LOG=error --entrypoint p2poolv2_cli "$TAG" genesis --network "$NETWORK" | tr -d '\r' | tail -1 | tr 'A-F' 'a-f')"
[ "${#HASH}" -eq 64 ] || { echo "the node printed no genesis hash: $HASH" >&2; exit 1; }

SEED_LIST=""
for s in "${SEEDS[@]+"${SEEDS[@]}"}"; do SEED_LIST="$SEED_LIST\"$s\", "; done
SEED_LIST="${SEED_LIST%, }"
DNS_LIST=""
for s in "${DNS_SEEDS[@]+"${DNS_SEEDS[@]}"}"; do DNS_LIST="$DNS_LIST\"$s\", "; done
DNS_LIST="${DNS_LIST%, }"
NEW_TIME="$TIME" NEW_HASH="$HASH" NEW_FLOOR="$FLOOR" NEW_UNCLES="$UNCLES" SEED_LIST="$SEED_LIST" DNS_LIST="$DNS_LIST" \
  awk '
    BEGIN { seen_seeds = 0; seen_dns = 0 }
    /^genesis_time[ \t]*=/ { print "genesis_time = " ENVIRON["NEW_TIME"]; next }
    /^genesis_share_hash[ \t]*=/ { print "genesis_share_hash = \"" ENVIRON["NEW_HASH"] "\""; next }
    /^floor_bits[ \t]*=/ && ENVIRON["NEW_FLOOR"] != "" { print "floor_bits = \"" ENVIRON["NEW_FLOOR"] "\""; next }
    /^max_uncles[ \t]*=/ { print "max_uncles = " ENVIRON["NEW_UNCLES"]; next }
    /^seeds[ \t]*=/ { print "seeds = [" ENVIRON["SEED_LIST"] "]"; seen_seeds = 1; next }
    /^#?[ \t]*dns_seeds[ \t]*=/ {
      seen_dns = 1
      if (ENVIRON["DNS_LIST"] != "") {
        print "dns_seeds = [" ENVIRON["DNS_LIST"] "]"
      } else if ($0 ~ /^dns_seeds[ \t]*=[ \t]*\[.*".*\]/) {
        print $0
      } else {
        print "# dns_seeds = []"
      }
      next
    }
    { print }
    END {
      if (!seen_seeds) print "seeds = [" ENVIRON["SEED_LIST"] "]"
      if (!seen_dns) {
        if (ENVIRON["DNS_LIST"] != "") print "dns_seeds = [" ENVIRON["DNS_LIST"] "]"
        else print "# dns_seeds = []"
      }
    }
  ' "$BASE" > "$OUT"
echo "Wrote $OUT: chain $CHAIN, ruleset $RULESET, max_uncles $UNCLES, genesis $HASH, time $TIME."
