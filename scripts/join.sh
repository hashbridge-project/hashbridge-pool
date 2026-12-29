#!/usr/bin/env bash
# Join an existing HashBridge federation in one command (phase plan 3.1).
# Wraps scripts/hub-up.sh with parameter, seed, and optional --seed-api preflight checks.
#
#   scripts/join.sh --host hub.example --peer /dns4/seed.example/tcp/6884
#   scripts/join.sh --chain testnet4 --host hub.example --dns-seed seed.testnet4.example:6884
#   scripts/join.sh --chain testnet4 --host hub.example --params https://example.org/testnet4.toml --seed-api http://seed.example:46884
#
#   --chain NAME          testnet4 (default), signet, or mainnet (needs HB_ALLOW_MAINNET=1)
#   --host HOST           what miners connect to; also the API's public name (required)
#   --params FILE_OR_URL  network parameter file or https:// URL (default: networks/CHAIN.toml)
#   --peer MULTIADDR      a federation node multiaddr to dial; repeat for more
#   --dns-seed HOST:PORT  a DNS seed endpoint to resolve; repeat for more
#   --seed-api URL        optional seed node read API (e.g. http://seed:46884); checks
#                         GET /chain_info genesis_blockhash against genesis_share_hash
#   --bdk                 pay from a BDK wallet of the hub's own (alias for --bdk-wallet)
#   --bdk-wallet          same as --bdk
#   --cold-address A      with --bdk: sweep excess funds to this address
#   --own-relay           also run a Nostr relay here
#   --relay URL           a NIP-01 relay to publish to; repeat for more
#   --tls                 Caddy in front of the API, on ports 80 and 443
#   --prune MB            prune Bitcoin Core to MB of blocks (550 or more, or 0)
#   --project-address A   where the project donation goes
#   --share-interval S    seconds between a worker's shares (1..600)
#   --receipt-days N      days receipts are kept after block maturity
#   --private-farm        private farm defaults (--share-interval 60 --receipt-days 3)
#   --pool NAME=ACCOUNT   mine for vetted SV2 pool NAME; repeat for backups
#   --split-default S     upstream default split with --pool (auto or 0..100)
#   --max-unsettled-sats N  with --pool: max sats the hub may owe before pool settles
#   --no-node-api         disable the federated HTTPS read gateway
#   --mint                experimental: enable mode B eHash minting beside the hub
#   --signet-challenge H  private signet challenge, in hex
#   --node-commit SHA     expected hashbridge-node commit SHA (or 'any')
#   --build               rebuild container images before starting
#   --no-build            skip building container images on start
#   --pull                pull container images before starting
#   --no-start            write the configs and stop
#
# Environment: HB_API_PORT, HB_ALLOW_MAINNET, NODE_SRC, NODE_COMMIT, HB_POOLS_DIR.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

CHAIN="testnet4"
HOST=""
PARAMS=""
PEERS=()
DNS_SEEDS=()
SEED_API=""
EXTRA_ARGS=()
NO_START=false
TLS=false

usage() { sed -n '/^#   scripts/,/^# Environment/p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-1}"; }
die() { echo "Error: $*" >&2; exit 1; }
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

toml_string_array() {
  local key="$1" file="$2"
  tr -d '\r' < "$file" | awk -v key="$key" '
    BEGIN { in_arr = 0 }
    !in_arr && $0 ~ ("^[ \t]*" key "[ \t]*=") {
      sub(/^[^=]*=[ \t]*/, "", $0)
      in_arr = 1
    }
    in_arr {
      line = $0
      while (length(line) > 0) {
        if (match(line, /^[ \t\[]+/)) { line = substr(line, RLENGTH + 1); continue }
        if (substr(line, 1, 1) == "#") { break }
        if (substr(line, 1, 1) == "]") { in_arr = 0; break }
        if (substr(line, 1, 1) == ",") { line = substr(line, 2); continue }
        if (substr(line, 1, 1) == "\"") {
          line = substr(line, 2)
          i = index(line, "\"")
          if (i == 0) { print "\001"; in_arr = 0; break }
          print substr(line, 1, i - 1)
          line = substr(line, i + 1)
          continue
        }
        print "\001"; in_arr = 0; break
      }
    }
  '
}

while [ $# -gt 0 ]; do
  case "$1" in
    --first-node) die "--first-node starts a new federation; use scripts/hub-up.sh instead of scripts/join.sh" ;;
    --standalone) die "--standalone does not join a federation; use scripts/hub-up.sh instead of scripts/join.sh" ;;
    --chain) CHAIN="$2"; shift 2 ;;
    --host) HOST="$2"; shift 2 ;;
    --params) PARAMS="$2"; shift 2 ;;
    --peer) PEERS+=("$2"); shift 2 ;;
    --dns-seed) DNS_SEEDS+=("$2"); shift 2 ;;
    --seed-api) SEED_API="$2"; shift 2 ;;
    --bdk|--bdk-wallet) EXTRA_ARGS+=(--bdk-wallet); shift ;;
    --own-relay|--private-farm|--mint|--no-node-api|--build|--no-build|--pull) EXTRA_ARGS+=("$1"); shift ;;
    --tls) TLS=true; EXTRA_ARGS+=(--tls); shift ;;
    --no-start) NO_START=true; EXTRA_ARGS+=(--no-start); shift ;;
    --cold-address|--relay|--prune|--project-address|--share-interval|--receipt-days|--pool|--split-default|--max-unsettled-sats|--signet-challenge|--node-commit)
      EXTRA_ARGS+=("$1" "$2"); shift 2 ;;
    -h|--help) usage 0 ;;
    *) echo "unknown option $1" >&2; usage ;;
  esac
done

env_val() {
  local key="$1" raw=""
  [ -f .env ] || return 1
  raw="$(tr -d '\r' < .env | awk -v k="$key" '
    /^[ \t]*#/ || /^[ \t]*$/ { next }
    {
      s = $0
      sub(/^[ \t]*(export[ \t]+)?/, "", s)
      eq = index(s, "=")
      if (eq > 0 && substr(s, 1, eq - 1) == k) {
        val = substr(s, eq + 1)
        seen = 1
      }
    }
    END { if (seen) print val; else exit 1 }
  ')" || return 1
  case "$raw" in
    \'*\') raw="${raw#\'}"; raw="${raw%\'}" ;;
    \"*\") raw="${raw#\"}"; raw="${raw%\"}" ;;
    *)
      raw="${raw%%[[:space:]]#*}"
      raw="${raw#"${raw%%[![:space:]]*}"}"
      raw="${raw%"${raw##*[![:space:]]}"}"
      ;;
  esac
  printf '%s' "$raw"
}

if [ -f .env ]; then
  if [ -z "${HB_ALLOW_MAINNET+x}" ] && v="$(env_val HB_ALLOW_MAINNET)"; then
    export HB_ALLOW_MAINNET="$v"
  fi
  if [ -z "${HB_API_PORT+x}" ] && v="$(env_val HB_API_PORT)" && [ -n "$v" ]; then
    HB_API_PORT="$v"
  fi
fi

case "$CHAIN" in
  signet|testnet4) ;;
  mainnet)
    [ "${HB_ALLOW_MAINNET:-}" = 1 ] || die "mainnet is not enabled without HB_ALLOW_MAINNET=1" ;;
  *) die "--chain must be testnet4 or signet (got $CHAIN)" ;;
esac

[ -n "$HOST" ] || die "--host is required: what miners connect to"
for p in "${PEERS[@]+"${PEERS[@]}"}"; do
  [[ "$p" =~ ^/[A-Za-z0-9./:_-]+$ ]] || die "invalid --peer multiaddr: $p"
done
for d in "${DNS_SEEDS[@]+"${DNS_SEEDS[@]}"}"; do
  dns_seed_ok "$d" || die "invalid --dns-seed host:port: $d"
done

TMP_FILES=()
cleanup() {
  for f in "${TMP_FILES[@]+"${TMP_FILES[@]}"}"; do
    [ -z "$f" ] || rm -f "$f"
  done
}
trap cleanup EXIT

if [ -z "$PARAMS" ]; then
  PARAMS="networks/$CHAIN.toml"
fi
PARAMS_FILE="$PARAMS"
if [[ "$PARAMS" == https://* ]] || [[ "$PARAMS" == http://* ]]; then
  plain "$PARAMS" && [[ "$PARAMS" != *@* ]] || die "invalid --params URL (credentials/@ not allowed): $PARAMS"
  PROTO_FLAG="=https"
  if [[ "$PARAMS" == https://* ]]; then
    [[ "$PARAMS" =~ ^https://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?(/.*)?$ ]] ||
      die "invalid --params https:// URL: $PARAMS"
  else
    PROTO_FLAG="=http,https"
    if [[ "$PARAMS" =~ ^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]{1,5})?(/.*)?$ ]]; then
      :
    elif [ "${HB_ALLOW_INSECURE_PARAMS:-}" = 1 ] && [[ "$PARAMS" =~ ^http://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?(/.*)?$ ]]; then
      :
    else
      die "refusing non-localhost http:// --params URL; use https:// (or set HB_ALLOW_INSECURE_PARAMS=1)"
    fi
  fi
  PARAMS_FILE="$(mktemp)"
  TMP_FILES+=("$PARAMS_FILE")
  curl -fsSL --proto "$PROTO_FLAG" --max-redirs 3 --max-filesize 65536 --connect-timeout 10 --max-time 20 -o "$PARAMS_FILE" "$PARAMS" ||
    die "failed to download parameter file from $PARAMS"
fi

[ -f "$PARAMS_FILE" ] || die "parameter file not found: $PARAMS_FILE"
[ -s "$PARAMS_FILE" ] || die "parameter file is empty: $PARAMS_FILE"

param_val() {
  tr -d '\r' < "$PARAMS_FILE" | sed -n "s/^[ \t]*$1[ \t]*=[ \t]*\"\{0,1\}\([^\"]*\)\"\{0,1\}[ \t]*\(#.*\)\{0,1\}$/\1/p" | head -n1
}

SCHEMA="$(param_val schema)"
FILE_CHAIN="$(param_val chain)"
GENESIS_TIME="$(param_val genesis_time)"
FLOOR_BITS="$(param_val floor_bits)"
GENESIS_HASH="$(param_val genesis_share_hash)"

[ "$SCHEMA" = "1" ] || die "$PARAMS: expected schema = 1, got ${SCHEMA:-<missing>}"
[ "$FILE_CHAIN" = "$CHAIN" ] || die "$PARAMS: chain is ${FILE_CHAIN:-<missing>}, expected $CHAIN"
[[ "$GENESIS_TIME" =~ ^[0-9]{1,12}$ ]] || die "$PARAMS: genesis_time must be whole seconds, got ${GENESIS_TIME:-<missing>}"
[[ "$FLOOR_BITS" =~ ^[0-9a-f]{8}$ ]] || die "$PARAMS: floor_bits must be 8 lowercase hex digits, got ${FLOOR_BITS:-<missing>}"
[[ "$GENESIS_HASH" =~ ^[0-9a-f]{64}$ ]] || die "$PARAMS: genesis_share_hash must be 64 lowercase hex digits, got ${GENESIS_HASH:-<missing>}"

FILE_PEERS=()
while IFS= read -r s; do
  [ -n "$s" ] || continue
  plain "$s" && [[ "$s" =~ ^/[A-Za-z0-9./:_-]+$ ]] || die "$PARAMS: invalid seed multiaddr: $s"
  FILE_PEERS+=("$s")
done < <(toml_string_array seeds "$PARAMS_FILE")

FILE_DNS_SEEDS=()
while IFS= read -r d; do
  [ -n "$d" ] || continue
  dns_seed_ok "$d" || die "$PARAMS: invalid dns_seed host:port: $d"
  FILE_DNS_SEEDS+=("$d")
done < <(toml_string_array dns_seeds "$PARAMS_FILE")

TOTAL_SEEDS=$(( ${#FILE_PEERS[@]} + ${#FILE_DNS_SEEDS[@]} + ${#PEERS[@]} + ${#DNS_SEEDS[@]} ))
if [ "$TOTAL_SEEDS" -eq 0 ]; then
  die "no federation seeds or peers configured for $CHAIN. Pass --peer <multiaddr>, --dns-seed <host:port>, or a seeded --params <file>."
fi

if [ -n "$SEED_API" ]; then
  plain "$SEED_API" && [[ "$SEED_API" != *@* ]] &&
    [[ "$SEED_API" =~ ^https?://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?(/.*)?$ ]] ||
    die "--seed-api must be an http:// or https:// URL without credentials, not $SEED_API"
  SEED_PROTO="=http,https"
  [[ "$SEED_API" != https://* ]] || SEED_PROTO="=https"
  SEED_URL="${SEED_API%/}/chain_info"
  CHAIN_INFO="$(curl -fsSL --proto "$SEED_PROTO" --max-redirs 3 --max-filesize 65536 --connect-timeout 10 --max-time 15 "$SEED_URL")" ||
    die "failed to query seed node API at $SEED_URL"
  SEED_GENESIS=""
  if command -v python3 >/dev/null 2>&1; then
    SEED_GENESIS="$(printf '%s' "$CHAIN_INFO" | python3 -c 'import json,sys; d=json.load(sys.stdin); print((d.get("genesis_blockhash") or "").lower())' 2>/dev/null || true)"
  fi
  if [ -z "$SEED_GENESIS" ]; then
    SEED_GENESIS="$(printf '%s' "$CHAIN_INFO" | tr -d '\r\n ' | sed -n 's/.*"genesis_blockhash":"\([0-9a-fA-F]\{64\}\)".*/\1/p' | tr 'A-F' 'a-f')"
  fi
  [[ "$SEED_GENESIS" =~ ^[0-9a-f]{64}$ ]] ||
    die "seed API $SEED_URL returned no valid genesis_blockhash"
  [ "$SEED_GENESIS" = "$GENESIS_HASH" ] ||
    die "genesis_share_hash mismatch with $SEED_URL: expected $GENESIS_HASH, seed reports $SEED_GENESIS"
fi

CMD=("$ROOT/scripts/hub-up.sh" --chain "$CHAIN" --host "$HOST" --params "$PARAMS_FILE")
for p in "${PEERS[@]+"${PEERS[@]}"}"; do CMD+=(--peer "$p"); done
for d in "${DNS_SEEDS[@]+"${DNS_SEEDS[@]}"}"; do CMD+=(--dns-seed "$d"); done
for a in "${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}"; do CMD+=("$a"); done

"${CMD[@]}"

API_PORT="${HB_API_PORT:-8080}"
UI_URL="http://127.0.0.1:$API_PORT/ui/#/federation"
[ "$TLS" = false ] || UI_URL="https://$HOST/ui/#/federation"
cat <<EOF

Federation join verification ($CHAIN):
  1. Check hub & sidecar health:
       curl -sf http://127.0.0.1:$API_PORT/health
  2. Open the public federation status page:
       $UI_URL
  3. Verify independently with the auditor (Rules 1-12):
       cp examples/auditor.toml config/auditor.toml   # fill in [miner], [hub], [sources]
       docker compose --profile hub exec hub auditor --config /etc/hashbridge/auditor.toml run
     (see docs/operator.md to point auditor at your own Bitcoin node & node API).
EOF
