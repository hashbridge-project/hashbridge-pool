#!/usr/bin/env bash
# One command to a running hub (phase plan 3.1's join script, in Compose). It writes
# the configs and secrets on the first run, keeps them after that, and starts the
# profiles. See docs/operator.md. Run with no arguments on a terminal, it asks.
#
#   scripts/hub-up.sh
#   scripts/hub-up.sh --chain signet --host hub.example --peer /dns4/seed.example/tcp/6884
#   scripts/hub-up.sh --chain testnet4 --host hub.example --standalone --private-farm
#
#   --wizard              ask for each choice (the default with no arguments on a terminal)
#   --chain NAME          signet or testnet4. Mainnet needs HB_ALLOW_MAINNET=1: no release
#                         has been reviewed for real funds (phase plan 3.7 and phase 4)
#   --signet-challenge H  a private signet's challenge, in hex
#   --host HOST           what miners connect to; also the API's public name
#   --peer MULTIADDR      a federation node to dial; repeat for more
#   --dns-seed HOST:PORT  a DNS seed endpoint to resolve; repeat for more
#   --first-node          start a new federation: there is no share chain to wait for
#   --params FILE         the network's parameter file, from scripts/new-network.sh;
#                         networks/CHAIN.toml by default, and its seeds are dialled too
#   --standalone          no federation: the hub mines solo for its miners
#   --relay URL           a NIP-01 relay to publish to; repeat for more (the policy is two)
#   --own-relay           also run a relay here, in the relay profile
#   --project-address A   where the project donation goes; without it none is charged
#   --bdk-wallet          pay from a wallet of the hub's own, config/wallet.desc, not Core's
#   --cold-address A      with --bdk-wallet: sweep what is not owed to miners to this address
#   --no-node-api         disable the federated HTTPS read gateway
#   --tls                 Caddy in front of the API, on ports 80 and 443
#   --share-interval S    seconds between a worker's shares (vardiff), 15 by default; the
#                         database grows with the share rate (docs/operator.md, Sizing)
#   --receipt-days N      days receipts are kept after the block paying them matures, 30 by
#                         default: how long your miners have to audit them
#   --private-farm        every miner on this hub is yours: --share-interval 60 and
#                         --receipt-days 3 unless given, for about a twentieth of the disk
#   --prune MB            prune the Bitcoin node to MB of blocks (550 or more; 0 keeps the
#                         whole chain, the default, over 700 GB on mainnet)
#   --pool NAME=ACCOUNT   mine for the pool NAME in pools/CHAIN.toml (SV2, or Stratum V1
#                         where its entry says protocol = "sv1"), on your account
#                         there, and owe your miners FPPS for that work (TDR 06b); repeat
#                         for backups, tried in order. Port 3333 then splits each worker's
#                         work by its password. A pool not on the list: the wizard, or
#                         [upstream] in config/hub.toml by hand
#   --split-default S     with --pool: the split of a worker whose password names none,
#                         auto or the upstream percent 0 to 100; auto on a federated hub,
#                         100 on a standalone one, where auto is not offered
#   --max-unsettled-sats N  with --pool: the most the hub may stand to owe its miners for
#                         work the pools have yet to pay it for. Past it, or past what its
#                         wallet holds, that work goes to the federation. Mainnet needs it
#   --node-commit SHA     expected hashbridge-node git commit (or 'any' for a local branch)
#   --mint                experimental (amendment 54): the hub mints eHash for miners bound
#                         mode B, and a Cashu mintd runs beside it in the mint profile. It
#                         writes HB_EXPERIMENTAL_EHASH='1' to .env, config/ehash.seed, an
#                         [ehash] section and config/mintd.{env,toml}. On mainnet it also
#                         needs HB_ALLOW_MAINNET_EHASH=1
#   --build               rebuild container images before starting (default for local builds)
#   --no-build            skip building container images on start
#   --pull                pull container images before starting
#   --no-start            write the configs and stop
#
# Environment: HB_STRATUM_PORT, HB_API_PORT, HB_API_BIND, HB_NODE_P2P_PORT, HB_GRAFANA_PORT,
# HB_PROMETHEUS_PORT, HB_RELAY_PORT, HB_MINTD_PORT, NODE_SRC (the node's source, ../hashbridge-node),
# NODE_COMMIT (pinned hashbridge-node commit SHA, or 'any'),
# HB_POOLS_DIR (the vetted pool lists, pools/ by default; for scripts/test-hub-up.sh),
# HB_ROOTLESS=1 (a rootless container engine the script does not detect).
set -euo pipefail
cd "$(dirname "$0")/.."

DEFAULT_NODE_COMMIT="b7305ac0a225254e58b5d01a141073fee7ef6215"
NODE_COMMIT_EXPLICIT=false
if [ -n "${NODE_COMMIT:-}" ]; then
  NODE_COMMIT_EXPLICIT=true
else
  NODE_COMMIT="$DEFAULT_NODE_COMMIT"
fi
NODE_SRC_EXPLICIT=false
[ -z "${NODE_SRC:-}" ] || NODE_SRC_EXPLICIT=true

CHAIN=""; CHALLENGE=""; HOST=""; PEERS=(); DNS_SEEDS=(); FIRST=false; STANDALONE=false; RELAYS=(); PARAMS=""
OWN_RELAY=false; PROJECT=""; TLS=false; NO_NODE_API=false; START=true; BDK=false; COLD=""
SHARE_INTERVAL=""; RECEIPT_DAYS=""; PRIVATE=false; PRUNE=""; WIZARD=false; SAME=""
POOL_ARGS=(); SPLIT_DEFAULT=""; MAX_UNSETTLED=""; MINT=false; BUILD_MODE="auto"
# The upstream pools chosen, in order (the primary first), and whether one was entered by hand.
UP_NAME=(); UP_URL=(); UP_JDS=(); UP_KEY=(); UP_FEE=(); UP_ACCT=(); UP_PROTO=(); UP_CUSTOM=false
usage() { sed -n '/^#   scripts/,/^# HB_ROOTLESS/p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-1}"; }
die() { echo "$*" >&2; exit 1; }
# The parameter file of a chain's federation. Retired ruleset-1 Testnet4 stays in
# networks/legacy/testnet4-v1.toml so we refuse mixing ruleset 2 onto that old genesis.
LEGACY_TESTNET4_V1=networks/legacy/testnet4-v1.toml
default_params() {
  echo "networks/$1.toml"
}
# What follows goes into TOML strings, .env and URLs: no spaces, quotes or backslashes.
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
[ $# -gt 0 ] || [ ! -t 0 ] || WIZARD=true
while [ $# -gt 0 ]; do
  case "$1" in
    --wizard) WIZARD=true; shift ;;
    --share-interval) SHARE_INTERVAL="$2"; shift 2 ;;
    --receipt-days) RECEIPT_DAYS="$2"; shift 2 ;;
    --private-farm) PRIVATE=true; shift ;;
    --prune) PRUNE="$2"; shift 2 ;;
    --chain) CHAIN="$2"; shift 2 ;;
    --signet-challenge) CHALLENGE="$2"; shift 2 ;;
    --host) HOST="$2"; shift 2 ;;
    --peer) PEERS+=("$2"); shift 2 ;;
    --dns-seed) DNS_SEEDS+=("$2"); shift 2 ;;
    --first-node) FIRST=true; shift ;;
    --params) PARAMS="$2"; shift 2 ;;
    --standalone) STANDALONE=true; shift ;;
    --relay) RELAYS+=("$2"); shift 2 ;;
    --own-relay) OWN_RELAY=true; shift ;;
    --project-address) PROJECT="$2"; shift 2 ;;
    --bdk-wallet) BDK=true; shift ;;
    --cold-address) COLD="$2"; shift 2 ;;
    --no-node-api) NO_NODE_API=true; shift ;;
    --tls) TLS=true; shift ;;
    --pool) POOL_ARGS+=("$2"); shift 2 ;;
    --max-unsettled-sats) MAX_UNSETTLED="$2"; shift 2 ;;
    --split-default) SPLIT_DEFAULT="$2"; shift 2 ;;
    --node-commit) NODE_COMMIT="$2"; NODE_COMMIT_EXPLICIT=true; shift 2 ;;
    --mint) MINT=true; shift ;;
    --build) BUILD_MODE="build"; shift ;;
    --no-build) BUILD_MODE="no-build"; shift ;;
    --pull) BUILD_MODE="pull"; shift ;;
    --no-start) START=false; shift ;;
    -h|--help) usage 0 ;;
    *) echo "unknown option $1" >&2; usage ;;
  esac
done
for a in "${POOL_ARGS[@]+"${POOL_ARGS[@]}"}"; do [[ "$a" == ?*=?* ]] || die "--pool takes NAME=ACCOUNT, not $a"; done

# Safe KEY=VALUE .env reader/writer (never sources arbitrary shell commands, handles CRLF
# and single/double/unquoted values; explicit caller env takes precedence).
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

write_atomic() {
  local target="$1" mode="$2" dir base tmp
  dir="$(dirname "$target")"
  base="$(basename "$target")"
  tmp="$(umask 077 && mktemp "$dir/.${base}.tmp.XXXXXX")"
  if ! cat > "$tmp"; then
    rm -f "$tmp"
    return 1
  fi
  chmod "$mode" "$tmp"
  mv -f "$tmp" "$target"
}

env_set() {
  local key="$1" val="$2"
  if [ -f .env ]; then
    {
      tr -d '\r' < .env | awk -v k="$key" '
        {
          s = $0
          sub(/^[ \t]*(export[ \t]+)?/, "", s)
          eq = index(s, "=")
          if (eq > 0 && substr(s, 1, eq - 1) == k) next
          print
        }
      '
      printf "%s='%s'\n" "$key" "$val"
    } | write_atomic .env 600
  else
    printf "%s='%s'\n" "$key" "$val" | write_atomic .env 600
  fi
}

if [ -f .env ]; then
  if [ "$NODE_COMMIT_EXPLICIT" = false ] && v="$(env_val NODE_COMMIT)" && [ -n "$v" ]; then
    NODE_COMMIT="$v"
  fi
  if [ "$NODE_SRC_EXPLICIT" = false ] && v="$(env_val NODE_SRC)" && [ -n "$v" ]; then
    NODE_SRC="$v"
  fi
  for _ev in HB_ALLOW_MAINNET HB_ALLOW_MAINNET_EHASH HB_EXPERIMENTAL_EHASH \
             HB_STRATUM_PORT HB_API_PORT HB_API_BIND HB_NODE_P2P_PORT \
             HB_GRAFANA_PORT HB_PROMETHEUS_PORT HB_RELAY_PORT HB_RELAY_BIND \
             HB_MINTD_PORT HB_ROOTLESS HB_IMAGE HB_NODE_IMAGE; do
    if [ -z "${!_ev+x}" ] && v="$(env_val "$_ev")"; then
      printf -v "$_ev" '%s' "$v"
      export "$_ev"
    fi
  done
  unset _ev v
fi

# The wizard: each choice asked in turn, with what was passed or the usual as the default,
# then the command that makes the same hub without questions.
ask() { # VAR question default
  local reply
  read -r -p "$2${3:+ [$3]}: " reply
  printf -v "$1" '%s' "${reply:-$3}"
}
yes_to() { # question default(y|n)
  local reply
  read -r -p "$1 [$([ "$2" = y ] && echo Y/n || echo y/N)]: " reply
  [[ "${reply:-$2}" =~ ^[Yy] ]]
}

# Upstream pools (TDR 06b). A pool's fields go into TOML strings in hub.toml: each has a
# shape. The hub checks the authority key itself when it starts. A Stratum V1 pool
# (protocol sv1, amendment 50) has no JDS and no authority key.
endpoint() { # host:port
  [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*:[0-9]{1,5}$ ]] && [ $((10#${1##*:})) -ge 1 ] && [ $((10#${1##*:})) -le 65535 ]
}
pool_ok() { # name endpoint jds key fee [protocol]
  [[ "$1" =~ ^[A-Za-z0-9._-]{1,64}$ ]] && endpoint "$2" &&
    case "${6:-sv2}" in
      sv1) [ -z "$3" ] && [ -z "$4" ] ;;
      sv2) endpoint "$3" && [[ "$4" =~ ^[1-9A-HJ-NP-Za-km-z]{40,60}$ ]] ;;
      *) false ;;
    esac && [[ "$5" =~ ^[0-9]{1,5}$ ]] && [ $((10#$5)) -le 10000 ]
}
acct_ok() { plain "$1" && [ $(($(printf '%s' "$1" | wc -c))) -le 255 ]; }
# The chain's vetted list, pools/CHAIN.toml, into V_*: TOML as the shipped files are
# written, one key per line, [[pool]] headers, strings and integers.
load_pools() {
  V_NAME=(); V_URL=(); V_JDS=(); V_KEY=(); V_FEE=(); V_VER=(); V_SIGNUP=(); V_PROTO=()
  POOLS_FILE="${HB_POOLS_DIR:-pools}/$CHAIN.toml"
  [ -f "$POOLS_FILE" ] || return 0
  local n u j k f s v g p
  while IFS=$'\037' read -r n u j k f s v g p; do
    p="${p:-sv2}"
    { pool_ok "$n" "$u" "$j" "$k" "$f" "$p" && [ "$s" = fpps ] && [[ "$v" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] &&
      { [ -z "$g" ] || plain "$g"; }; } || die "$POOLS_FILE: the pool \"$n\" is not as pools/README.md says"
    V_NAME+=("$n"); V_URL+=("$u"); V_JDS+=("$j"); V_KEY+=("$k"); V_FEE+=("$((10#$f))"); V_VER+=("$v"); V_SIGNUP+=("$g")
    V_PROTO+=("$p")
  done < <(tr -d '\r' < "$POOLS_FILE" | awk '
    function out() { if (p) printf "%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\n", v["name"], v["mining_url"],
      v["jds_url"], v["authority_pubkey"], v["pool_fee_bps"], v["scheme"], v["verified"], v["signup"], v["protocol"] }
    /^[ \t]*#/ || /^[ \t]*$/ { next }
    /^[ \t]*\[/ { out(); p = ($0 ~ /^[ \t]*\[\[pool\]\][ \t]*(#.*)?$/); split("", v); next }
    p && /^[ \t]*[A-Za-z_]+[ \t]*=/ {
      k = $0; sub(/^[ \t]*/, "", k); sub(/[ \t]*=.*/, "", k)
      s = $0; sub(/^[^=]*=[ \t]*/, "", s)
      # A string ends at its next quote; one with none ends in a control character,
      # which no check passes.
      if (s ~ /^"/) { s = substr(s, 2); i = index(s, "\""); s = i ? substr(s, 1, i - 1) : "\001" }
      else sub(/[ \t]*(#.*)?$/, "", s)
      v[k] = s
    }
    END { out() }')
}
vetted() { # NAME: its place in the list
  local i
  for ((i = 0; i < ${#V_NAME[@]}; i++)); do [ "${V_NAME[i]}" != "$1" ] || { echo "$i"; return 0; }; done
  return 1
}
add_pool() { # name endpoint jds key fee account [protocol]
  UP_NAME+=("$1"); UP_URL+=("$2"); UP_JDS+=("$3"); UP_KEY+=("$4"); UP_FEE+=("$5"); UP_ACCT+=("$6")
  UP_PROTO+=("${7:-sv2}")
}
# The wizard's pool menu: one pool from the list or entered by hand, onto UP_*, or false for
# none. Takes the menu's default (a number, or nothing) and the account's.
pick_pool() {
  local i n=${#V_NAME[@]} pick name url jds key fee acct proto
  [ "$n" -gt 0 ] || echo "No pool has been vetted for $CHAIN yet (pools/README.md)."
  for ((i = 0; i < n; i++)); do
    echo "  $((i + 1))) ${V_NAME[i]}: fee ${V_FEE[i]} bps, verified ${V_VER[i]}${V_SIGNUP[i]:+, sign up at ${V_SIGNUP[i]}}$([ "${V_PROTO[i]}" != sv1 ] || echo ', Stratum V1')"
  done
  while :; do
    proto=sv2
    if [ "$n" -gt 0 ]; then ask pick "A pool's number, c to enter another (v for a Stratum V1 one), or Enter for none" "$1"
    else ask pick "c to enter a pool (v for a Stratum V1 one), or Enter for none" "$1"; fi
    case "$pick" in
      "") return 1 ;;
      v|V)
        proto=sv1; jds=""; key=""
        ask name "The pool's name, for the logs and the terms" ""
        ask url "Its Stratum V1 mining endpoint, host:port" ""
        ask fee "Its fee, in basis points (250 is 2.5%)" ""
        pool_ok "$name" "$url" "" "" "$fee" sv1 && { UP_CUSTOM=true; break; }
        echo "Not a pool: a name of letters, digits, . _ or -, a host:port endpoint, a fee of 0 to 10000." ;;
      c|C)
        ask name "The pool's name, for the logs and the terms" ""
        ask url "Its SV2 mining endpoint, host:port" ""
        ask jds "Its Job Declarator Server, host:port" ""
        ask key "Its authority public key, base58check" ""
        ask fee "Its fee, in basis points (250 is 2.5%)" ""
        pool_ok "$name" "$url" "$jds" "$key" "$fee" && { UP_CUSTOM=true; break; }
        echo "Not a pool: a name of letters, digits, . _ or -, host:port endpoints, a base58 key, a fee of 0 to 10000." ;;
      *)
        if [[ "$pick" =~ ^[0-9]{1,3}$ ]] && [ $((10#$pick)) -ge 1 ] && [ $((10#$pick)) -le "$n" ]; then
          i=$((10#$pick - 1))
          name="${V_NAME[i]}"; url="${V_URL[i]}"; jds="${V_JDS[i]}"; key="${V_KEY[i]}"; fee="${V_FEE[i]}"
          proto="${V_PROTO[i]}"
          break
        fi
        echo "Not one of the choices: $pick" ;;
    esac
  done
  ask acct "Your account at $name (its user_identity)" "$2"
  add_pool "$name" "$url" "$jds" "$key" "$fee" "$acct" "$proto"
}

wizard() {
  echo "Setting up a HashBridge hub. Enter takes the value in brackets."
  echo
  local chains="signet or testnet4" mode peer relays answer k def acct i other
  [ -z "${HB_ALLOW_MAINNET:-}" ] || chains="signet, testnet4 or mainnet"
  ask CHAIN "Chain: $chains" "${CHAIN:-signet}"
  ask HOST "What miners connect to: this machine's DNS name or IP" "${HOST:-$(hostname 2>/dev/null)}"
  ask mode "Join a federation (j), start a new one (n), or mine standalone (s)" \
    "$( [ "$STANDALONE" = true ] && echo s || { [ "$FIRST" = true ] && echo n || echo j; } )"
  case "$mode" in
    s|S) STANDALONE=true; FIRST=false ;;
    n|N)
      FIRST=true; STANDALONE=false
      ask PARAMS "The new network's parameter file (scripts/new-network.sh writes one)" "$PARAMS" ;;
    *)
      FIRST=false; STANDALONE=false
      ask peer "A federation node to dial, as a multiaddr (Enter for the seeds in $(default_params "$CHAIN"))" ""
      [ -z "$peer" ] || PEERS+=("$peer") ;;
  esac
  # The pools in --pool's order are the defaults; each later one is a backup.
  load_pools
  UP_NAME=(); UP_URL=(); UP_JDS=(); UP_KEY=(); UP_FEE=(); UP_ACCT=(); UP_PROTO=(); UP_CUSTOM=false
  other="the federation"; [ "$STANDALONE" = false ] || other="solo blocks"
  echo
  echo "Mine for an FPPS pool upstream? Port 3333 then splits each worker's work by its password"
  echo "between the pool and $other, and the hub owes your miners FPPS for the pool's part."
  for ((k = 0; k < 9; k++)); do
    def=""; acct=""
    [ "$k" = 0 ] || acct="${UP_ACCT[k - 1]}"
    if [ "$k" -lt ${#POOL_ARGS[@]} ]; then
      acct="${POOL_ARGS[k]#*=}"
      def="$(vetted "${POOL_ARGS[k]%%=*}")" || die "no vetted pool ${POOL_ARGS[k]%%=*} in $POOLS_FILE"
      def=$((def + 1))
    fi
    [ "$k" = 0 ] || { echo; echo "Add a backup pool? The hub moves to it when the pools before it stop taking jobs."; }
    pick_pool "$def" "$acct" || break
  done
  POOL_ARGS=()
  if [ ${#UP_NAME[@]} -gt 0 ]; then
    [ "$CHAIN" = mainnet ] || MAX_UNSETTLED="${MAX_UNSETTLED:-0}"
    ask MAX_UNSETTLED "The most sats the hub may owe for upstream work not yet settled (it stops there; 0: no limit, not on mainnet)" "$MAX_UNSETTLED"
    [ "$MAX_UNSETTLED" != 0 ] || MAX_UNSETTLED=""
  fi
  echo
  echo "A private farm is a hub whose miners are all yours: nobody else needs a month of receipts"
  echo "to audit it, and fewer, larger shares cut the database to about a twentieth."
  if yes_to "Is this a private farm" "$([ "$PRIVATE" = true ] && echo y || echo n)"; then
    PRIVATE=true
  else
    PRIVATE=false
    ask SHARE_INTERVAL "Seconds between a worker's shares" "${SHARE_INTERVAL:-15}"
    ask RECEIPT_DAYS "Days your miners have to audit their receipts after a block pays them" "${RECEIPT_DAYS:-30}"
    # The usual values are the hub's defaults: written only if changed.
    [ "$SHARE_INTERVAL" != 15 ] || SHARE_INTERVAL=""
    [ "$RECEIPT_DAYS" != 30 ] || RECEIPT_DAYS=""
  fi
  ask PRUNE "Prune the Bitcoin node to this many MB (0 keeps the whole chain: over 700 GB on mainnet)" "${PRUNE:-0}"
  echo
  if yes_to "Pay miners from a wallet of the hub's own (BDK), not Bitcoin Core's" "$([ "$BDK" = true ] && echo y || echo n)"; then
    BDK=true
    ask COLD "An address to sweep what is not owed to (Enter for none)" "$COLD"
  else
    BDK=false; COLD=""
  fi
  ask PROJECT "The project's donation address (Enter for none: no donation is charged)" "$PROJECT"
  yes_to "Run a Nostr relay here too" "$([ "$OWN_RELAY" = true ] && echo y || echo n)" && OWN_RELAY=true || OWN_RELAY=false
  ask relays "Other relays to publish to, comma-separated (Enter for none)" "$(IFS=,; echo "${RELAYS[*]+"${RELAYS[*]}"}")"
  RELAYS=()
  IFS=',' read -r -a RELAYS <<< "${relays// /}"
  yes_to "TLS in front of the API (Caddy, on ports 80 and 443)" "$([ "$TLS" = true ] && echo y || echo n)" && TLS=true || TLS=false

  local cmd=(scripts/hub-up.sh --chain "$CHAIN" --host "$HOST")
  [ "$STANDALONE" = false ] || cmd+=(--standalone)
  [ "$FIRST" = false ] || cmd+=(--first-node)
  [ -z "$PARAMS" ] || cmd+=(--params "$PARAMS")
  for p in "${PEERS[@]+"${PEERS[@]}"}"; do cmd+=(--peer "$p"); done
  for d in "${DNS_SEEDS[@]+"${DNS_SEEDS[@]}"}"; do cmd+=(--dns-seed "$d"); done
  # A pool entered by hand has no flag: then the command leaves every pool out.
  if [ "$UP_CUSTOM" = false ] && [ ${#UP_NAME[@]} -gt 0 ]; then
    for ((i = 0; i < ${#UP_NAME[@]}; i++)); do cmd+=(--pool "${UP_NAME[i]}=${UP_ACCT[i]}"); done
    [ -z "$SPLIT_DEFAULT" ] || cmd+=(--split-default "$SPLIT_DEFAULT")
    [ -z "$MAX_UNSETTLED" ] || cmd+=(--max-unsettled-sats "$MAX_UNSETTLED")
  fi
  [ "$PRIVATE" = false ] || cmd+=(--private-farm)
  [ -z "$SHARE_INTERVAL" ] || cmd+=(--share-interval "$SHARE_INTERVAL")
  [ -z "$RECEIPT_DAYS" ] || cmd+=(--receipt-days "$RECEIPT_DAYS")
  [ -z "$PRUNE" ] || [ "$PRUNE" = 0 ] || cmd+=(--prune "$PRUNE")
  [ "$BDK" = false ] || cmd+=(--bdk-wallet)
  [ -z "$COLD" ] || cmd+=(--cold-address "$COLD")
  [ -z "$PROJECT" ] || cmd+=(--project-address "$PROJECT")
  [ "$OWN_RELAY" = false ] || cmd+=(--own-relay)
  for r in "${RELAYS[@]+"${RELAYS[@]}"}"; do [ -z "$r" ] || cmd+=(--relay "$r"); done
  [ "$TLS" = false ] || cmd+=(--tls)
  [ "$NO_NODE_API" = false ] || cmd+=(--no-node-api)
  [ "$MINT" = false ] || cmd+=(--mint)
  [ "$NODE_COMMIT_EXPLICIT" = false ] && [ "$NODE_COMMIT" = "$DEFAULT_NODE_COMMIT" ] || cmd+=(--node-commit "$NODE_COMMIT")
  SAME="$(printf '%q ' "${cmd[@]}")"
  echo
  echo "The same hub, without questions:"
  echo "  $SAME"
  [ "$UP_CUSTOM" = false ] || echo "  (without its pools: a pool entered by hand cannot be given as a flag; config/hub.toml keeps them)"
  echo
  ask answer "Write the configs and start (s), only write them (w), or quit (q)" "s"
  case "$answer" in
    s|S) START=true ;;
    w|W) START=false ;;
    *) echo "Nothing written."; exit 0 ;;
  esac
}
[ "$WIZARD" = false ] || wizard

# A private farm keeps what auditing it needs and no more; what was given still counts.
if [ "$PRIVATE" = true ]; then
  SHARE_INTERVAL="${SHARE_INTERVAL:-60}"
  RECEIPT_DAYS="${RECEIPT_DAYS:-3}"
fi
[ -z "$SHARE_INTERVAL" ] || { [[ "$SHARE_INTERVAL" =~ ^[1-9][0-9]{0,2}$ ]] && [ "$SHARE_INTERVAL" -le 600 ]; } ||
  die "--share-interval takes whole seconds, 1 to 600"
[ -z "$RECEIPT_DAYS" ] || [[ "$RECEIPT_DAYS" =~ ^[0-9]{1,5}$ ]] ||
  die "--receipt-days takes whole days, 0 or more"
for r in "${RELAYS[@]+"${RELAYS[@]}"}"; do
  { [[ "$r" =~ ^wss?://. ]] && plain "$r"; } || die "a relay is a ws:// or wss:// URL, not $r"
done
for p in "${PEERS[@]+"${PEERS[@]}"}"; do
  [[ "$p" =~ ^/[A-Za-z0-9./:_-]+$ ]] || die "a peer is a multiaddr such as /dns4/seed.example/tcp/6884, not $p"
done
for d in "${DNS_SEEDS[@]+"${DNS_SEEDS[@]}"}"; do
  dns_seed_ok "$d" || die "a dns seed is host:port (port 1..65535), not $d"
done
[ -z "$HOST" ] || [[ "$HOST" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ ]] ||
  die "--host is a DNS name or an IPv4 address, not $HOST"
for a in "$PROJECT" "$COLD"; do
  [ -z "$a" ] || [[ "$a" =~ ^[A-Za-z0-9]{14,90}$ ]] || die "not a bitcoin address: $a"
done
[ -z "$CHALLENGE" ] || [[ "$CHALLENGE" =~ ^[0-9a-fA-F]+$ ]] || die "--signet-challenge is hex"
for v in HB_STRATUM_PORT HB_API_PORT HB_NODE_P2P_PORT HB_GRAFANA_PORT HB_PROMETHEUS_PORT HB_RELAY_PORT HB_MINTD_PORT; do
  [ -z "${!v:-}" ] || { [[ "${!v}" =~ ^[0-9]{1,5}$ ]] && [ "${!v}" -ge 1 ] && [ "${!v}" -le 65535 ]; } ||
    die "$v is a port number, 1 to 65535, not ${!v}"
done
[ -z "${HB_API_BIND:-}" ] || [[ "$HB_API_BIND" =~ ^[0-9A-Fa-f.:]+$ ]] || die "HB_API_BIND is an address, not $HB_API_BIND"
if [ "$NODE_COMMIT" != "any" ]; then
  plain "$NODE_COMMIT" && [[ "$NODE_COMMIT" =~ ^[0-9a-fA-F]{7,40}$ ]] ||
    die "NODE_COMMIT must be a git commit SHA (at least 7 hex chars) or 'any', not $NODE_COMMIT"
fi
[ -z "$PRUNE" ] || [ "$PRUNE" = 0 ] || { [[ "$PRUNE" =~ ^[0-9]+$ ]] && [ "$PRUNE" -ge 550 ]; } ||
  die "--prune takes MB, 550 or more (Bitcoin Core's least), or 0 to keep the whole chain"
[ "$PRUNE" != 0 ] || PRUNE=""
[ "$PRIVATE" = true ] || [ -z "$RECEIPT_DAYS" ] || [ "$RECEIPT_DAYS" -ge 7 ] ||
  echo "Note: your miners will have $RECEIPT_DAYS days after a block pays them to audit their receipts." >&2
# The configs are written once: a choice here does not change one already written.
[ ! -f config/hub.toml ] || { [ -z "$SHARE_INTERVAL" ] && [ -z "$RECEIPT_DAYS" ]; } ||
  echo "config/hub.toml exists and is kept: set vardiff_target_secs under [[stratum]] and receipts_days_after_maturity under [storage] there, and restart the hub." >&2
[ ! -f config/bitcoin.conf ] || [ -z "$PRUNE" ] ||
  echo "config/bitcoin.conf exists and is kept: set prune=$PRUNE there, and restart bitcoind." >&2

case "$CHAIN" in
  signet) RPCPORT=38332; NET=signet ;;
  testnet4) RPCPORT=48332; NET=testnet4 ;;
  mainnet)
    [ "${HB_ALLOW_MAINNET:-}" = 1 ] || {
      echo "No release has been reviewed for real funds (phase plan 3.7, phase 4)." >&2
      echo "Set HB_ALLOW_MAINNET=1 if you mean it." >&2
      exit 1
    }
    RPCPORT=8332; NET=bitcoin ;;
  *) echo "--chain must be signet or testnet4" >&2; usage ;;
esac
# A hub that minted before mints still: .env says so.
[ "$(env_val HB_EXPERIMENTAL_EHASH || true)" != 1 ] || MINT=true
if [ "$MINT" = true ] && [ "$CHAIN" = mainnet ] && [ "${HB_ALLOW_MAINNET_EHASH:-}" != 1 ]; then
  echo "Mode B eHash is experimental: its mint holds miners' money as unbacked IOUs." >&2
  echo "Set HB_ALLOW_MAINNET_EHASH=1 (with HB_ALLOW_MAINNET=1) if you mean it on mainnet." >&2
  exit 1
fi
[ "$MINT" = false ] || [ -s scripts/bip39-english.txt ] ||
  die "--mint needs scripts/bip39-english.txt, the BIP-39 English word list"
[ -n "$HOST" ] || { echo "--host is required: what miners connect to" >&2; usage; }
[ -z "$COLD" ] || [ "$BDK" = true ] || { echo "--cold-address needs --bdk-wallet" >&2; exit 1; }
# The upstream pools: --pool's names in the chain's list, or what the wizard chose.
if [ ${#POOL_ARGS[@]} -gt 0 ]; then
  load_pools
  for a in "${POOL_ARGS[@]}"; do
    i="$(vetted "${a%%=*}")" || die "no vetted pool ${a%%=*} in $POOLS_FILE"
    add_pool "${V_NAME[i]}" "${V_URL[i]}" "${V_JDS[i]}" "${V_KEY[i]}" "${V_FEE[i]}" "${a#*=}" "${V_PROTO[i]}"
  done
fi
[ ${#UP_NAME[@]} -le 9 ] || die "a hub takes at most 8 backup pools"
SEEN=" "
for ((i = 0; i < ${#UP_NAME[@]}; i++)); do
  acct_ok "${UP_ACCT[i]}" || die "your account at ${UP_NAME[i]} is 1 to 255 bytes, without spaces or quotes"
  [[ "$SEEN" != *" ${UP_NAME[i]} "* && "$SEEN" != *" ${UP_URL[i]} "* ]] || die "a pool is given twice: ${UP_NAME[i]}"
  SEEN="$SEEN${UP_NAME[i]} ${UP_URL[i]} "
done
if [ ! -f config/hub.toml ] && [ ${#UP_NAME[@]} -gt 1 ]; then
  MAX_UP_FEE=$((10#${UP_FEE[0]}))
  for ((i = 1; i < ${#UP_NAME[@]}; i++)); do
    [ $((10#${UP_FEE[i]})) -le "$MAX_UP_FEE" ] || MAX_UP_FEE=$((10#${UP_FEE[i]}))
  done
  for ((i = 1; i < ${#UP_NAME[@]}; i++)); do
    if [ $((10#${UP_FEE[i]})) -gt $((10#${UP_FEE[0]})) ]; then
      echo "Note: backup ${UP_NAME[i]} charges $((10#${UP_FEE[i]})) bps, above primary ${UP_NAME[0]} ($((10#${UP_FEE[0]})) bps): while on ${UP_NAME[i]} the hub absorbs $(( 10#${UP_FEE[i]} - 10#${UP_FEE[0]} )) bps (set upstream.pool_fee_bps = $MAX_UP_FEE to carry zero failover spread)." >&2
    fi
  done
fi
# The hub pays its miners for a pool's work before the pool pays it: on mainnet, no further than
# a limit the operator names (amendment 62).
if [ -n "$MAX_UNSETTLED" ]; then
  [ ${#UP_NAME[@]} -gt 0 ] || die "--max-unsettled-sats needs an upstream pool (--pool)"
  [[ "$MAX_UNSETTLED" =~ ^[0-9]{1,16}$ ]] && [ $((10#$MAX_UNSETTLED)) -gt 0 ] ||
    die "--max-unsettled-sats takes a number of sats over 0"
  MAX_UNSETTLED=$((10#$MAX_UNSETTLED))
elif [ "$CHAIN" = mainnet ] && [ ${#UP_NAME[@]} -gt 0 ] && [ ! -f config/hub.toml ]; then
  die "with --pool the hub owes its miners FPPS before the pool pays it: on mainnet say how much it may owe, with --max-unsettled-sats N, and keep at least that in its wallet"
fi
# With a pool, port 3333 splits each worker's work by its password; [split] default is the
# split of one whose password names none. split=auto reads the node's share chain.
STRATUM_PATH=federation
if [ -n "$SPLIT_DEFAULT" ]; then
  [ ${#UP_NAME[@]} -gt 0 ] || die "--split-default needs an upstream pool (--pool)"
  [ "$SPLIT_DEFAULT" = auto ] || { [[ "$SPLIT_DEFAULT" =~ ^[0-9]{1,3}$ ]] && [ $((10#$SPLIT_DEFAULT)) -le 100 ]; } ||
    die "--split-default takes auto or an upstream percent, 0 to 100"
  [ "$SPLIT_DEFAULT" != auto ] || [ "$STANDALONE" = false ] ||
    die "--split-default auto needs the node's share chain: not with --standalone"
fi
if [ ${#UP_NAME[@]} -gt 0 ]; then
  STRATUM_PATH=split
  if [ -z "$SPLIT_DEFAULT" ]; then
    if [ "$STANDALONE" = true ]; then SPLIT_DEFAULT=100; else SPLIT_DEFAULT=auto; fi
  fi
  SPLIT_TOML='"auto"'
  [ "$SPLIT_DEFAULT" = auto ] || SPLIT_TOML=$((10#$SPLIT_DEFAULT))
  [ ! -f config/hub.toml ] ||
    echo "config/hub.toml exists and is kept: add [upstream] and [split] there (examples/hub.toml), and restart the hub." >&2
fi
# An install keeps the file it was made with, whatever the chain's file says by now.
if [ -z "$PARAMS" ]; then
  if [ "$STANDALONE" = false ] && [ -f config/network.toml ]; then PARAMS=config/network.toml; else PARAMS="$(default_params "$CHAIN")"; fi
fi
[ -f "$PARAMS" ] || { echo "no parameter file $PARAMS" >&2; exit 1; }
grep -q "^chain = \"$CHAIN\"" "$PARAMS" || { echo "$PARAMS is not for $CHAIN" >&2; exit 1; }
param() { sed -n "s/^$1 = \"\{0,1\}\([^\"]*\)\"\{0,1\}$/\1/p" "$PARAMS" | tr -d '\r'; }
# Checked before use: a value is used in arithmetic, which would run a command in it.
GENESIS_TIME="$(param genesis_time)"
FLOOR_BITS="$(param floor_bits)"
[[ "$GENESIS_TIME" =~ ^[0-9]{1,12}$ ]] || die "$PARAMS: genesis_time must be whole seconds, not $GENESIS_TIME"
[[ "$FLOOR_BITS" =~ ^[0-9a-f]{8}$ ]] || die "$PARAMS: floor_bits must be 8 lowercase hex digits, not $FLOOR_BITS"
# A file from before rulesets names none: that is ruleset 1, with its three uncles.
RULESET="$(param ruleset_version)"; RULESET="${RULESET:-1}"
MAX_PAYEES="$(param max_payees)"
MAX_UNCLES="$(param max_uncles)"; MAX_UNCLES="${MAX_UNCLES:-3}"
[[ "$RULESET" =~ ^[12]$ ]] || die "$PARAMS: ruleset_version must be 1 or 2, not $RULESET"
[[ "$MAX_PAYEES" =~ ^[1-9][0-9]{0,2}$ ]] || die "$PARAMS: max_payees must be 1 to 999, not $MAX_PAYEES"
[[ "$MAX_UNCLES" =~ ^[0-3]$ ]] || die "$PARAMS: max_uncles must be 0 to 3, not $MAX_UNCLES"
if [ "$STANDALONE" = false ]; then
  # A genesis hash commits no ruleset, so nodes of both rulesets would meet on one chain and
  # refuse each other's shares.
  LEGACY_GENESIS="$(PARAMS="$LEGACY_TESTNET4_V1"; param genesis_share_hash)"
  if [ "$RULESET" != 1 ] && [ "$(param genesis_share_hash)" = "$LEGACY_GENESIS" ]; then
    die "$PARAMS is ruleset $RULESET with the genesis of the legacy ruleset-1 Testnet4 chain, which keeps ruleset 1. Use $LEGACY_TESTNET4_V1 for that chain, or networks/testnet4.toml for the live ruleset-2 chain."
  fi
  # config/network.toml and .env are written once: another chain's file would reach neither
  # the hub nor the node's build.
  if [ -f config/network.toml ]; then
    for k in genesis_share_hash ruleset_version max_payees max_uncles; do
      [ "$(param "$k")" = "$(PARAMS=config/network.toml; param "$k")" ] ||
        die "config/network.toml is kept, and its $k is not $PARAMS's: this install is on another share chain. Set up a hub on that one in a fresh checkout."
    done
  fi
  if [ -f .env ]; then
    # docker-compose.yml builds ruleset 1 where .env names none, with that ruleset's limits.
    WAS="$(env_val HB_RULESET_VERSION || true)"; WAS="${WAS:-1}"
    WAS_PAYEES="$(env_val HB_MAX_PAYEES || true)"; WAS_UNCLES="$(env_val HB_MAX_UNCLES || true)"
    [ "$WAS ${WAS_PAYEES:-$MAX_PAYEES} ${WAS_UNCLES:-$MAX_UNCLES}" = "$RULESET $MAX_PAYEES $MAX_UNCLES" ] ||
      die ".env is kept, and builds the node with ruleset $WAS, where $PARAMS is ruleset $RULESET (max_payees $MAX_PAYEES, max_uncles $MAX_UNCLES): set HB_RULESET_VERSION, HB_MAX_PAYEES and HB_MAX_UNCLES there to the file's."
  fi
fi
if [ "$STANDALONE" = false ]; then
  while IFS= read -r s; do
    [ -n "$s" ] || continue
    plain "$s" && [[ "$s" =~ ^/[A-Za-z0-9./:_-]+$ ]] || die "$PARAMS: invalid seed multiaddr: $s"
    PEERS+=("$s")
  done < <(toml_string_array seeds "$PARAMS")
  while IFS= read -r d; do
    [ -n "$d" ] || continue
    dns_seed_ok "$d" || die "$PARAMS: invalid dns_seed host:port: $d"
    DNS_SEEDS+=("$d")
  done < <(toml_string_array dns_seeds "$PARAMS")
  DEDUP_PEERS=(); SEEN_P=" "
  for s in "${PEERS[@]+"${PEERS[@]}"}"; do
    [ -n "$s" ] || continue
    if [[ "$SEEN_P" != *" $s "* ]]; then DEDUP_PEERS+=("$s"); SEEN_P="$SEEN_P$s "; fi
  done
  PEERS=("${DEDUP_PEERS[@]+"${DEDUP_PEERS[@]}"}")
  DEDUP_DNS=(); SEEN_D=" "
  for d in "${DNS_SEEDS[@]+"${DNS_SEEDS[@]}"}"; do
    [ -n "$d" ] || continue
    if [[ "$SEEN_D" != *" $d "* ]]; then DEDUP_DNS+=("$d"); SEEN_D="$SEEN_D$d "; fi
  done
  DNS_SEEDS=("${DEDUP_DNS[@]+"${DEDUP_DNS[@]}"}")
fi
if [ "$STANDALONE" = false ] && [ "$FIRST" = false ] && [ ${#PEERS[@]} -eq 0 ] && [ ${#DNS_SEEDS[@]} -eq 0 ]; then
  echo "Name a federation node with --peer or --dns-seed, or use --first-node or --standalone." >&2
  exit 1
fi

# A chain started long after its genesis time stays at the floor until its height catches up.
if [ "$FIRST" = true ] && [ $(( $(date +%s) - 10#$GENESIS_TIME )) -gt 3600 ]; then
  if [ "$CHAIN" = mainnet ] && [ $(( $(date +%s) - 10#$GENESIS_TIME )) -gt 86400 ] && [ "${HB_ALLOW_OLD_GENESIS:-}" != 1 ]; then
    echo "Refusing --first-node on mainnet: $PARAMS has placeholder genesis_time=$GENESIS_TIME (>24h old)." >&2
    echo "Generate a fresh mainnet parameter file at launch with scripts/new-network.sh (or set HB_ALLOW_OLD_GENESIS=1 to override)." >&2
    exit 1
  fi
  echo "Warning: $PARAMS starts its chain at $GENESIS_TIME, long ago. To start a new one" >&2
  echo "now, run scripts/new-network.sh and pass its file with --params." >&2
fi

NODE_DIR="${NODE_SRC:-../hashbridge-node}"
if [ "$STANDALONE" = false ] && [ "$NODE_COMMIT" != "any" ] && [ -e "$NODE_DIR/.git" ] &&
   git -C "$NODE_DIR" rev-parse --git-dir >/dev/null 2>&1; then
  ACTUAL_HEAD="$(git -C "$NODE_DIR" rev-parse HEAD 2>/dev/null)" || die "could not read git HEAD in $NODE_DIR"
  WANT_COMMIT="$(printf '%s' "$NODE_COMMIT" | tr 'A-F' 'a-f')"
  GOT_HEAD="$(printf '%s' "$ACTUAL_HEAD" | tr 'A-F' 'a-f')"
  if [[ "$GOT_HEAD" != "$WANT_COMMIT"* ]]; then
    die "$NODE_DIR is at $ACTUAL_HEAD, expected $NODE_COMMIT. Update hashbridge-node (git -C \"$NODE_DIR\" fetch && git -C \"$NODE_DIR\" checkout $NODE_COMMIT) or pass NODE_COMMIT=any (or --node-commit any) to test a local node branch."
  fi
  if [ ${#WANT_COMMIT} -lt ${#GOT_HEAD} ]; then
    RESOLVED="$(git -C "$NODE_DIR" rev-parse --verify --quiet "${WANT_COMMIT}^{commit}" 2>/dev/null || true)"
    [ -n "$RESOLVED" ] || die "NODE_COMMIT prefix $NODE_COMMIT is ambiguous in $NODE_DIR (HEAD is $ACTUAL_HEAD); pass the full commit SHA or NODE_COMMIT=any."
  fi
fi

mkdir -p config && chmod 755 config
[ "$STANDALONE" = true ] || [ -f config/network.toml ] || write_atomic config/network.toml 644 < "$PARAMS"

if [ ! -f .env ]; then
  PASS="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  SALT="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  HMAC="$(printf '%s' "$PASS" | openssl dgst -sha256 -mac HMAC -macopt "key:$SALT" | awk '{print $NF}')"
  GRAFANA="$(head -c 18 /dev/urandom | base64 | tr -d '/+=')"
  {
    printf "RPCAUTH='hb:%s\$%s'\n" "$SALT" "$HMAC"
    printf "RPCPASS='%s'\n" "$PASS"
    if [ "$STANDALONE" = false ]; then
      NODE_PASS="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
      NODE_SALT="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
      NODE_HMAC="$(printf '%s' "$NODE_PASS" | openssl dgst -sha256 -mac HMAC -macopt "key:$NODE_SALT" | awk '{print $NF}')"
      printf "NODE_RPCAUTH='hbnode:%s\$%s'\n" "$NODE_SALT" "$NODE_HMAC"
      printf "NODE_RPCPASS='%s'\n" "$NODE_PASS"
    fi
    printf "GRAFANA_PASSWORD='%s'\n" "$GRAFANA"
    printf "HB_HOST='%s'\n" "$HOST"
    if [ -n "${NODE_SRC:-}" ]; then printf "NODE_SRC='%s'\n" "$NODE_SRC"; fi
    if [ "$NODE_COMMIT_EXPLICIT" = true ] || [ "$NODE_COMMIT" != "$DEFAULT_NODE_COMMIT" ]; then
      printf "NODE_COMMIT='%s'\n" "$NODE_COMMIT"
    fi
    # The node's build must match the file. The real floor is its default: setting it
    # would change the genesis target as well, which a test network's floor does.
    printf "HB_GENESIS_TIME='%s'\n" "$GENESIS_TIME"
    if [ "$FLOOR_BITS" != 1b384bd7 ]; then printf "HB_SHARE_FLOOR_BITS='%s'\n" "$FLOOR_BITS"; fi
    printf "HB_RULESET_VERSION='%s'\nHB_MAX_PAYEES='%s'\nHB_MAX_UNCLES='%s'\n" "$RULESET" "$MAX_PAYEES" "$MAX_UNCLES"
    if [ -n "${HB_STRATUM_PORT:-}" ]; then printf "HB_STRATUM_PORT='%s'\n" "$HB_STRATUM_PORT"; fi
    if [ -n "${HB_API_PORT:-}" ]; then printf "HB_API_PORT='%s'\n" "$HB_API_PORT"; fi
    if [ -n "${HB_API_BIND:-}" ] && [ "$TLS" = false ]; then printf "HB_API_BIND='%s'\n" "$HB_API_BIND"; fi
    if [ -n "${HB_NODE_P2P_PORT:-}" ]; then printf "HB_NODE_P2P_PORT='%s'\n" "$HB_NODE_P2P_PORT"; fi
    if [ -n "${HB_GRAFANA_PORT:-}" ]; then printf "HB_GRAFANA_PORT='%s'\n" "$HB_GRAFANA_PORT"; fi
    if [ -n "${HB_PROMETHEUS_PORT:-}" ]; then printf "HB_PROMETHEUS_PORT='%s'\n" "$HB_PROMETHEUS_PORT"; fi
    if [ -n "${HB_RELAY_PORT:-}" ]; then printf "HB_RELAY_PORT='%s'\n" "$HB_RELAY_PORT"; fi
  } | write_atomic .env 600
fi
RPCPASS="$(env_val RPCPASS || true)"
export HB_NODE_API=false
if [ "$STANDALONE" = false ] && [ "$TLS" = true ] && [ "$NO_NODE_API" = false ]; then
  export HB_NODE_API=true
fi
env_set HB_NODE_API "$HB_NODE_API"
NODE_RPCAUTH="$(env_val NODE_RPCAUTH || true)"
NODE_RPCPASS="$(env_val NODE_RPCPASS || true)"
# The hub's container runs as you (compose's user:), so the files holding its key, its
# wallet and the RPC password can be yours alone. Run as root, it is the image's user,
# 10001, which then owns them. Under rootless Docker your files are root's in a container
# (root there is you), and any other user there is one of your subordinate ids, which
# cannot read them: the hub runs as root in its container. A .env from before this has no
# HB_UID: it gains one here, and the files below are tightened.
# Docker lists rootless in its security options, Podman answers .Host.Security.Rootless;
# HB_ROOTLESS=1 says so where neither does.
ROOTLESS=false
case "$(docker info --format '{{.SecurityOptions}}' 2>/dev/null || true)" in
  *rootless*) ROOTLESS=true ;;
esac
[ "$(docker info --format '{{.Host.Security.Rootless}}' 2>/dev/null || true)" != true ] || ROOTLESS=true
[ "${HB_ROOTLESS:-}" != 1 ] || ROOTLESS=true
if ! env_val HB_UID >/dev/null; then
  if [ "$ROOTLESS" = true ]; then
    env_set HB_UID 0; env_set HB_GID 0
  elif [ "$(id -u)" = 0 ]; then
    env_set HB_UID 10001; env_set HB_GID 10001
  else
    env_set HB_UID "$(id -u)"; env_set HB_GID "$(id -g)"
  fi
fi
HB_UID="$(env_val HB_UID || true)"
HB_GID="$(env_val HB_GID || true)"
if [ "$ROOTLESS" = true ] && [ "$HB_UID" != 0 ]; then
  echo "Note: Docker is rootless here, and .env runs the hub as $HB_UID, which cannot read" >&2
  echo "your files in config/: set HB_UID='0' and HB_GID='0' in .env (docs/operator.md)." >&2
fi
# A one-off container that writes into config/ runs as you: root, under rootless Docker.
WRITER="$(id -u):$(id -g)"
[ "$ROOTLESS" = false ] || WRITER=0:0
secret() { [ ! -f "$1" ] || { chmod 600 "$1"; [ "$(id -u)" != 0 ] || chown "$HB_UID:$HB_GID" "$1"; }; }

# 12 BIP-39 English words from 128 random bits and their 4-bit SHA-256 checksum.
mnemonic() {
  local ent sum hex bits="" d i j words=()
  ent="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  sum="$(printf "$(printf '%s' "$ent" | sed 's/../\\x&/g')" | openssl dgst -sha256 | awk '{print $NF}')"
  hex="$ent${sum:0:1}"
  for ((j = 0; j < ${#hex}; j++)); do
    d=$((16#${hex:j:1}))
    bits+="$(((d >> 3) & 1))$(((d >> 2) & 1))$(((d >> 1) & 1))$((d & 1))"
  done
  mapfile -t words < <(tr -d '\r' < scripts/bip39-english.txt)
  [ ${#words[@]} = 2048 ] || die "scripts/bip39-english.txt is not the 2048-word list"
  for ((i = 0; i < 12; i++)); do
    printf '%s' "${words[$((2#${bits:i*11:11}))]}"
    [ "$i" = 11 ] || printf ' '
  done
}

if [ "$CHAIN" = mainnet ] && ! env_val HB_ALLOW_MAINNET >/dev/null; then
  env_set HB_ALLOW_MAINNET 1
fi
if [ "$OWN_RELAY" = true ] && [ "$TLS" = false ] && ! env_val HB_RELAY_BIND >/dev/null; then
  env_set HB_RELAY_BIND 0.0.0.0
  echo "Note: --own-relay without --tls set HB_RELAY_BIND='0.0.0.0' in .env so miners can reach ws://$HOST:${HB_RELAY_PORT:-7777}." >&2
fi
if [ "$MINT" = true ]; then
  env_val HB_EXPERIMENTAL_EHASH >/dev/null || env_set HB_EXPERIMENTAL_EHASH 1
  if [ "$CHAIN" = mainnet ] && ! env_val HB_ALLOW_MAINNET_EHASH >/dev/null; then
    env_set HB_ALLOW_MAINNET_EHASH 1
  fi
  if [ -n "${HB_MINTD_PORT:-}" ] && ! env_val HB_MINTD_PORT >/dev/null; then
    env_set HB_MINTD_PORT "$HB_MINTD_PORT"
  fi
  if [ ! -f config/ehash.seed ]; then
    { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; echo; } | write_atomic config/ehash.seed 600
    echo "Wrote the mint's seed to config/ehash.seed. Back it up with config/hub.nsec (docs/operator.md)."
  fi
  secret config/ehash.seed
  if [ ! -f config/mintd.env ]; then
    M1="$(mnemonic)"; M2="$(mnemonic)"
    while [ "$M2" = "$M1" ]; do M2="$(mnemonic)"; done
    {
      echo "# Written by scripts/hub-up.sh --mint: mintd's secrets. Back them up; never share them."
      echo "CDK_MINTD_MNEMONIC=$M1"
      echo "CDK_MINTD_BDK_MNEMONIC=$M2"
      echo "HB_RPC_PASSWORD=$RPCPASS"
    } | write_atomic config/mintd.env 600
    unset M1 M2
  fi
  secret config/mintd.env
  if [ ! -f config/mintd.toml ]; then
    case "$CHAIN" in mainnet) BDK_NET=bitcoin ;; *) BDK_NET="$CHAIN" ;; esac
    write_atomic config/mintd.toml 644 <<CONF
# Written by scripts/hub-up.sh --mint: a Cashu mint (cdk-mintd) beside the hub, in the
# mint profile. Its secrets are in config/mintd.env (env: below). Experimental
# (amendment 54): docs/operator.md.
payment_backend = []

[info]
url = "http://$HOST:${HB_MINTD_PORT:-8085}/"
listen_host = "0.0.0.0"
listen_port = 8085
mnemonic = "env:CDK_MINTD_MNEMONIC"

[mint_info]
name = "HashBridge hub mint ($HOST)"
description = "Experimental eHash mint of a HashBridge hub (mode B)"

[onchain]
onchain_backend = "bdk"
min_mint = 1000
max_mint = 10000000
min_melt = 1000
max_melt = 10000000

[bdk]
mnemonic = "env:CDK_MINTD_BDK_MNEMONIC"
network = "$BDK_NET"
chain_source_type = "bitcoind_rpc"
bitcoind_rpc_host = "bitcoind"
bitcoind_rpc_port = $RPCPORT
bitcoind_rpc_user = "hb"
bitcoind_rpc_password = "env:HB_RPC_PASSWORD"

[database]
engine = "sqlite"
CONF
  fi
fi

if [ ! -f config/bitcoin.conf ]; then
  {
    echo "# Written by scripts/hub-up.sh."
    case "$CHAIN" in
      signet) echo "signet=1"; [ -z "$CHALLENGE" ] || echo "signetchallenge=$CHALLENGE" ;;
      testnet4) echo "testnet4=1" ;;
    esac
    cat <<CONF
server=1
txindex=0
fallbackfee=0.0001
listen=1
# Leave ~100k WU of headroom for up to 500 P2TR federation coinbase payout outputs.
blockmaxweight=3900000
$( if [ "$STANDALONE" = false ] && [ -n "${NODE_RPCAUTH:-}" ]; then printf '# Dedicated wallet-less RPC user for hashbridge-node (E2: no wallet/spend RPCs).\nrpcwhitelistdefault=0\nrpcauth=%s\nrpcwhitelist=hbnode:getblocktemplate,submitblock,getblockchaininfo,getblockcount,getblockhash,getblockheader,getblock,getrawtransaction,getnetworkinfo,estimatesmartfee,getmempoolinfo,getdifficulty\n' "$NODE_RPCAUTH"; fi )
CONF
    [ -z "$PRUNE" ] || echo "prune=$PRUNE"
    [ "$CHAIN" = mainnet ] || echo "[$CHAIN]"
    cat <<CONF
rpcbind=0.0.0.0
rpcport=$RPCPORT
rpcallowip=0.0.0.0/0
zmqpubhashblock=tcp://0.0.0.0:28332
CONF
  } | write_atomic config/bitcoin.conf 644
fi

if [ ! -f config/hub.nsec ]; then
  head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' | write_atomic config/hub.nsec 600
  echo "Wrote the hub's key to config/hub.nsec. Back it up with the database (docs/operator.md)."
fi
secret config/hub.nsec

if [ "$STANDALONE" = false ] && [ ! -s config/hub-ipc-token ]; then
  head -c 24 /dev/urandom | base64 | tr -d '/+=' | write_atomic config/hub-ipc-token 600
fi
if [ "$STANDALONE" = false ] && [ ! -s config/node-api-password ]; then
  head -c 24 /dev/urandom | base64 | tr -d '/+=' | write_atomic config/node-api-password 600
fi
if [ "$STANDALONE" = false ] && [ ! -s config/node-api-token ]; then
  NODE_API_PASS="$(cat config/node-api-password)"
  NODE_API_SALT="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  NODE_API_HMAC="$(printf '%s' "$NODE_API_PASS" | openssl dgst -sha256 -hmac "$NODE_API_SALT" | awk '{print $NF}')"
  printf '%s$%s\n' "$NODE_API_SALT" "$NODE_API_HMAC" | write_atomic config/node-api-token 600
  unset NODE_API_PASS NODE_API_SALT NODE_API_HMAC
fi

compose() {
  local args=(--profile hub)
  [ "$STANDALONE" = true ] || args+=(--profile federation)
  [ "$OWN_RELAY" = false ] || args+=(--profile relay)
  [ "$TLS" = false ] || args+=(--profile tls)
  [ "$MINT" = false ] || args+=(--profile mint)
  docker compose "${args[@]}" "$@"
}
# The password goes in on stdin: on the command line every process list would show it.
cli() {
  printf '%s\n' "$RPCPASS" |
    docker compose --profile hub exec -T bitcoind bitcoin-cli -conf=/etc/bitcoin/bitcoin.conf -rpcuser=hb -stdinrpcpass "$@" |
    tr -d '\r'
}

if [ ! -f config/hub.toml ]; then
  docker compose --profile hub up -d bitcoind
  for _ in $(seq 1 90); do cli getblockcount >/dev/null 2>&1 && break; sleep 1; done
  cli -named createwallet wallet_name=hub load_on_startup=true >/dev/null 2>&1 || cli loadwallet hub >/dev/null 2>&1 || true
  if [ "$BDK" = true ]; then
    # Written as you, readable by you alone (and so by the hub, which runs as you).
    [ -f config/wallet.desc ] || docker compose --profile hub run --rm --no-deps -v "$PWD/config:/out" \
      --user "$WRITER" hub hb-hub new-wallet --chain "$CHAIN" --out /out/wallet.desc > config/.wallet.out
    secret config/wallet.desc
    ADDR="$(awk '/^First address/ {print $3}' config/.wallet.out)"
    [ -n "$ADDR" ] || { echo "no address from new-wallet; see config/.wallet.out" >&2; exit 1; }
    rm -f config/.wallet.out
    echo "Wrote the hub's wallet to config/wallet.desc. Back it up with the database (docs/operator.md)."
  else
    ADDR="$(cli -rpcwallet=hub getnewaddress hub bech32)"
    echo "Created Bitcoin Core wallet 'hub' inside bitcoind. Back it up with bitcoin-cli -rpcwallet=hub backupwallet (docs/operator.md)."
  fi
  API_URL="http://$HOST:${HB_API_PORT:-8080}"
  [ "$TLS" = false ] || API_URL="https://$HOST"
  ALL_RELAYS=("${RELAYS[@]+"${RELAYS[@]}"}")
  if [ "$OWN_RELAY" = true ]; then
    if [ "$TLS" = true ]; then
      ALL_RELAYS+=("wss://$HOST/relay")
    else
      ALL_RELAYS+=("ws://$HOST:${HB_RELAY_PORT:-7777}")
    fi
  fi
  {
    cat <<CONF
# Written by scripts/hub-up.sh. Every key: examples/hub.toml.
[network]
chain = "$CHAIN"
$( [ "$STANDALONE" = true ] || echo 'params_file = "/etc/hashbridge/network.toml"' )

[bitcoind]
rpc_url = "http://bitcoind:$RPCPORT"
rpc_user = "hb"
rpc_password = "$RPCPASS"
wallet = "hub"

[identity]
hub_nsec_file = "/etc/hashbridge/hub.nsec"
payout_address = "$ADDR"
CONF
    [ -z "$PROJECT" ] || echo "project_address = \"$PROJECT\""
    [ -z "$PROJECT" ] && echo "donation_bps = 0"
    if [ ${#ALL_RELAYS[@]} -gt 0 ]; then
      LIST="$(printf '"%s", ' "${ALL_RELAYS[@]}")"
      echo "relays = [${LIST%, }]"
    fi
    cat <<CONF

[[stratum]]
path = "$STRATUM_PATH"
listen = "0.0.0.0:3333"
$( [ "$CHAIN" != mainnet ] || echo 'min_difficulty = 1024.0' )
$( [ -z "$SHARE_INTERVAL" ] || echo "vardiff_target_secs = $SHARE_INTERVAL" )

[wallet]
coinbase_maturity = 100
$( [ "$BDK" = false ] || printf 'descriptor_file = "/etc/hashbridge/wallet.desc"\nstate_file = "/data/hub/wallet.db"\n' )
$( [ -z "$COLD" ] || echo "cold_sweep_address = \"$COLD\"" )

[api]
listen = "0.0.0.0:8080"
public_base_url = "$API_URL"
$( [ "$TLS" = false ] || echo '# Caddy in front: the client is who it says it heard from, for the rate limit.' )
$( [ "$TLS" = false ] || echo 'trusted_proxies = ["caddy"]' )

[storage]
db_path = "/data/hub/hub.sqlite"
$( [ -z "$RECEIPT_DAYS" ] || echo "receipts_days_after_maturity = $RECEIPT_DAYS" )
$( [ "$PRIVATE" = false ] || echo "# A private farm (hub-up.sh --private-farm): every miner here is the operator's." )
CONF
    if [ "$STANDALONE" = false ]; then
      cat <<CONF

# The HashBridge node, on the compose network only.
[sidecar]
node_url = "node:7070"
node_token = "$(cat config/hub-ipc-token)"
api_url = "node:46884"
api_user = "hb"
api_password = "$(cat config/node-api-password)"
CONF
    fi
    if [ ${#UP_NAME[@]} -gt 0 ]; then
      UP_KIND="SV2 pools"
      [[ " ${UP_PROTO[*]} " != *" sv1 "* ]] || UP_KIND="pools (SV2, or Stratum V1 where protocol = \"sv1\")"
      cat <<CONF

# Port 3333 splits each worker's work by its password (split=0..100, split=auto); x
# takes this default.
[split]
default = $SPLIT_TOML

# The $UP_KIND the upstream path mines for, backups tried in order; each pays the hub's
# payout_address. The hub owes its miners FPPS for this work (TDR 06b, pools/README.md).
[upstream]
CONF
      # Its limit on what it owes (amendment 62): past it, or its wallet, this work stops.
      [ -z "$MAX_UNSETTLED" ] ||
        printf 'allow_operator_fpps = true\nmax_unsettled_sats = %s\n' "$MAX_UNSETTLED"
      for ((i = 0; i < ${#UP_NAME[@]}; i++)); do
        [ "$i" = 0 ] || printf '\n[[upstream.backup]]\n'
        if [ "${UP_PROTO[i]:-sv2}" = sv1 ]; then
          # A Stratum V1 pool mines its own jobs (amendment 50); its mining.authorize
          # password is "x" unless set here (password = "..."), and never published.
          printf 'name = "%s"\npool = "%s"\nprotocol = "sv1"\nuser_identity = "%s"\nscheme = "fpps"\npool_fee_bps = %s\n' \
            "${UP_NAME[i]}" "${UP_URL[i]}" "${UP_ACCT[i]}" "$((10#${UP_FEE[i]}))"
        else
          printf 'name = "%s"\npool = "%s"\njds = "%s"\nauthority_pubkey = "%s"\nuser_identity = "%s"\nscheme = "fpps"\npool_fee_bps = %s\n' \
            "${UP_NAME[i]}" "${UP_URL[i]}" "${UP_JDS[i]}" "${UP_KEY[i]}" "${UP_ACCT[i]}" "$((10#${UP_FEE[i]}))"
        fi
      done
    fi
  } | write_atomic config/hub.toml 600
fi
# Mode B (--mint): an [ehash] section, in a new hub.toml or one written before.
if [ "$MINT" = true ] && [ -f config/hub.toml ] && ! grep -q '^\[ehash\]' config/hub.toml; then
  {
    cat config/hub.toml
    cat <<CONF

# Experimental mode B (amendment 54): the hub mints eHash for miners bound mode B. It runs
# only with HB_EXPERIMENTAL_EHASH=1 in its environment (.env); see docs/operator.md.
[ehash]
enabled = true
seed_file = "/etc/hashbridge/ehash.seed"
CONF
  } | write_atomic config/hub.toml 600
fi

if [ "$STANDALONE" = false ] && [ ! -f config/node.toml ]; then
  DIAL=""
  for p in "${PEERS[@]+"${PEERS[@]}"}"; do DIAL="$DIAL\"$p\", "; done
  DIAL="${DIAL%, }"
  DNS_DIAL=""
  for d in "${DNS_SEEDS[@]+"${DNS_SEEDS[@]}"}"; do DNS_DIAL="$DNS_DIAL\"$d\", "; done
  DNS_DIAL="${DNS_DIAL%, }"
  SYNC=true; [ "$FIRST" = false ] || SYNC=false
  write_atomic config/node.toml 600 <<CONF
# Written by scripts/hub-up.sh: this hub's HashBridge node.
[network]
listen_address = "/ip4/0.0.0.0/tcp/6884"
dial_peers = [$DIAL]
dns_seeds = [$DNS_DIAL]
node_key_file = "/p2poolv2/data/node_key"
max_pending_incoming = 10
max_pending_outgoing = 10
max_established_incoming = 50
max_established_outgoing = 50
max_established_per_peer = 2
max_workbase_per_second = 10
max_userworkbase_per_second = 10
max_miningshare_per_second = 100
max_inventory_per_second = 100
max_transaction_per_second = 100
max_requests_per_second = 100
dial_timeout_secs = 30

[store]
path = "/p2poolv2/data/store.db"

[stratum]
zmqpubhashblock = "tcp://bitcoind:28332"
network = "$NET"
version_mask = "1fffffe0"
# 36 bytes: for a hub on the IPC link the node pushes "HBR1" || root in its place.
pool_signature = "HashBridge-node/36-bytes/HBR1+root.."

[bitcoinrpc]
url = "http://bitcoind:$RPCPORT"
username = "$( [ -n "${NODE_RPCPASS:-}" ] && echo hbnode || echo hb )"
password = "${NODE_RPCPASS:-$RPCPASS}"

[logging]
file = "/p2poolv2/logs/p2pool.log"
console = true
level = "info"

[api]
hostname = "0.0.0.0"
port = 46884
trusted_proxies = $(if [ "$HB_NODE_API" = true ]; then echo '["10.233.248.2/32"]'; else echo '[]'; fi)
auth_user = "hb"
auth_token = "$(cat config/node-api-token)"

[hub_ipc]
listen = "tcp://0.0.0.0:7070"
token = "$(cat config/hub-ipc-token)"
wait_for_chain_sync = $SYNC
CONF
fi
if [ "$STANDALONE" = false ] && [ -f config/node.toml ] && ! grep -q '^auth_token[[:space:]]*=' config/node.toml; then
  echo "Note: existing config/node.toml has no [api] auth_token (admin routes open on the compose network)." >&2
  echo "Secure admin routes before starting the node. Keep credentials private." >&2
fi
if [ "$HB_NODE_API" = true ] && ! grep -qxF 'trusted_proxies = ["10.233.248.2/32"]' config/node.toml; then
  echo 'Check [api] in existing config/node.toml. Set trusted_proxies = ["10.233.248.2/32"] for per-client audit limits behind Caddy.' >&2
fi
# The RPC password and the node's token are in these: yours alone (both the hub and node
# run as HB_UID), on a first run as on an older install's.
[ ! -f .env ] || chmod 600 .env
for f in config/hub.toml config/node.toml config/wallet.desc config/hub-ipc-token config/node-api-password config/node-api-token config/ehash.seed config/mintd.env; do secret "$f"; done

if [ "$START" = false ]; then
  if [ -n "${SAME:-}" ]; then
    echo "Configs written in config/. Start the hub with: $SAME"
  else
    echo "Configs written in config/. Start with the same command, without --no-start."
  fi
  exit 0
fi
# The hub and node run as HB_UID, and their database volumes must be that user's: the images
# made them 10001's. A root one-off does it, so you need no sudo.
docker compose --profile hub run --rm --no-deps --user 0:0 --entrypoint chown hub -R "$HB_UID:$HB_GID" /data/hub
if [ "$STANDALONE" = false ]; then
  docker compose --profile federation run --rm --no-deps --user 0:0 --entrypoint chown node -R "$HB_UID:$HB_GID" /p2poolv2
fi
UP_ARGS=()
case "$BUILD_MODE" in
  build) UP_ARGS+=(--build) ;;
  no-build) UP_ARGS+=(--no-build) ;;
  pull)
    compose pull --ignore-buildable
    [ -z "${HB_IMAGE:-}" ] || compose pull hub
    [ "$STANDALONE" = true ] || [ -z "${HB_NODE_IMAGE:-}" ] || compose pull node
    UP_ARGS+=(--no-build)
    ;;
  auto)
    BUILD_SERVICES=(bitcoind)
    [ -n "${HB_IMAGE:-}" ] || BUILD_SERVICES+=(hub)
    if [ "$STANDALONE" = false ] && [ -z "${HB_NODE_IMAGE:-}" ]; then
      BUILD_SERVICES+=(node)
    fi
    if [ -z "${HB_IMAGE:-}" ] && { [ "$STANDALONE" = true ] || [ -z "${HB_NODE_IMAGE:-}" ]; }; then
      UP_ARGS+=(--build)
    else
      compose build "${BUILD_SERVICES[@]}"
      UP_ARGS+=(--no-build)
    fi
    ;;
esac
compose up -d "${UP_ARGS[@]+"${UP_ARGS[@]}"}"

API_PORT="${HB_API_PORT:-8080}"
HEALTH_WAIT="${HB_HEALTH_WAIT_SECS:-60}"
HEALTH_OK=false
for _ in $(seq 1 "$HEALTH_WAIT"); do
  if curl -sf "http://127.0.0.1:$API_PORT/health" >/dev/null 2>&1; then
    HEALTH_OK=true
    break
  fi
  sleep 1
done
if [ "$HEALTH_OK" = false ]; then
  echo "Error: hub did not become healthy on http://127.0.0.1:$API_PORT/health within ${HEALTH_WAIT}s. Check: docker compose ps && docker compose logs hub" >&2
  compose ps >&2 || true
  exit 1
fi
NPUB="$(curl -s "http://127.0.0.1:$API_PORT/hub" | python3 -c 'import json,sys; print(json.load(sys.stdin)["body"]["npub"])' 2>/dev/null || echo "(not up yet)")"
cat <<MSG

The hub is starting on $CHAIN. Bitcoin Core has to sync first; docker compose logs -f shows it.
  Hub npub:   $NPUB
  Stratum:    stratum+tcp://$HOST:${HB_STRATUM_PORT:-3333}
  Web UI:     http://127.0.0.1:$API_PORT/ui/
  Grafana:    http://127.0.0.1:${HB_GRAFANA_PORT:-3000}/ (admin, password in .env)
Tell your miners: docs/miner-guide.md. Back up config/hub.nsec, the wallet (config/wallet.desc or bitcoind 'hub' wallet), and the database: docs/operator.md.
MSG
