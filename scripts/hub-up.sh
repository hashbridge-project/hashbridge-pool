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
#   --first-node          start a new federation: there is no share chain to wait for
#   --params FILE         the network's parameter file, from scripts/new-network.sh;
#                         networks/CHAIN.toml by default, and its seeds are dialled too
#   --standalone          no federation: the hub mines solo for its miners
#   --relay URL           a NIP-01 relay to publish to; repeat for more (the policy is two)
#   --own-relay           also run a relay here, in the relay profile
#   --project-address A   where the project donation goes; without it none is charged
#   --bdk-wallet          pay from a wallet of the hub's own, config/wallet.desc, not Core's
#   --cold-address A      with --bdk-wallet: sweep what is not owed to miners to this address
#   --tls                 Caddy in front of the API, on ports 80 and 443
#   --share-interval S    seconds between a worker's shares (vardiff), 15 by default; the
#                         database grows with the share rate (docs/operator.md, Sizing)
#   --receipt-days N      days receipts are kept after the block paying them matures, 30 by
#                         default: how long your miners have to audit them
#   --private-farm        every miner on this hub is yours: --share-interval 60 and
#                         --receipt-days 3 unless given, for about a twentieth of the disk
#   --prune MB            prune the Bitcoin node to MB of blocks (550 or more; 0 keeps the
#                         whole chain, the default, over 700 GB on mainnet)
#   --no-start            write the configs and stop
#
# Environment: HB_STRATUM_PORT, HB_API_PORT, HB_API_BIND, HB_NODE_P2P_PORT, HB_GRAFANA_PORT,
# HB_PROMETHEUS_PORT, HB_RELAY_PORT, NODE_SRC (the node's source, ../hashbridge-node),
# HB_ROOTLESS=1 (a rootless container engine the script does not detect).
set -euo pipefail
cd "$(dirname "$0")/.."

CHAIN=""; CHALLENGE=""; HOST=""; PEERS=(); FIRST=false; STANDALONE=false; RELAYS=(); PARAMS=""
OWN_RELAY=false; PROJECT=""; TLS=false; START=true; BDK=false; COLD=""
SHARE_INTERVAL=""; RECEIPT_DAYS=""; PRIVATE=false; PRUNE=""; WIZARD=false; SAME=""
usage() { sed -n '/^#   scripts/,/^# HB_ROOTLESS/p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-1}"; }
die() { echo "$*" >&2; exit 1; }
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
    --first-node) FIRST=true; shift ;;
    --params) PARAMS="$2"; shift 2 ;;
    --standalone) STANDALONE=true; shift ;;
    --relay) RELAYS+=("$2"); shift 2 ;;
    --own-relay) OWN_RELAY=true; shift ;;
    --project-address) PROJECT="$2"; shift 2 ;;
    --bdk-wallet) BDK=true; shift ;;
    --cold-address) COLD="$2"; shift 2 ;;
    --tls) TLS=true; shift ;;
    --no-start) START=false; shift ;;
    -h|--help) usage 0 ;;
    *) echo "unknown option $1" >&2; usage ;;
  esac
done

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
wizard() {
  echo "Setting up a HashBridge hub. Enter takes the value in brackets."
  echo
  local chains="signet or testnet4" mode peer relays answer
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
      ask peer "A federation node to dial, as a multiaddr (Enter for the seeds in networks/$CHAIN.toml)" ""
      [ -z "$peer" ] || PEERS+=("$peer") ;;
  esac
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
  SAME="$(printf '%q ' "${cmd[@]}")"
  echo
  echo "The same hub, without questions:"
  echo "  $SAME"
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
# What follows goes into TOML strings, .env and URLs: no spaces, quotes or backslashes.
plain() { [[ "$1" =~ ^[^[:space:][:cntrl:]]+$ ]] && [[ "$1" != *[\"\'\\]* ]]; }
for r in "${RELAYS[@]+"${RELAYS[@]}"}"; do
  { [[ "$r" =~ ^wss?://. ]] && plain "$r"; } || die "a relay is a ws:// or wss:// URL, not $r"
done
for p in "${PEERS[@]+"${PEERS[@]}"}"; do
  [[ "$p" =~ ^/[A-Za-z0-9./:_-]+$ ]] || die "a peer is a multiaddr such as /dns4/seed.example/tcp/6884, not $p"
done
[ -z "$HOST" ] || [[ "$HOST" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ ]] ||
  die "--host is a DNS name or an IPv4 address, not $HOST"
for a in "$PROJECT" "$COLD"; do
  [ -z "$a" ] || [[ "$a" =~ ^[A-Za-z0-9]{14,90}$ ]] || die "not a bitcoin address: $a"
done
[ -z "$CHALLENGE" ] || [[ "$CHALLENGE" =~ ^[0-9a-fA-F]+$ ]] || die "--signet-challenge is hex"
for v in HB_STRATUM_PORT HB_API_PORT HB_NODE_P2P_PORT HB_GRAFANA_PORT HB_PROMETHEUS_PORT HB_RELAY_PORT; do
  [ -z "${!v:-}" ] || [[ "${!v}" =~ ^[0-9]{1,5}$ ]] || die "$v is a port number, not ${!v}"
done
[ -z "${HB_API_BIND:-}" ] || [[ "$HB_API_BIND" =~ ^[0-9A-Fa-f.:]+$ ]] || die "HB_API_BIND is an address, not $HB_API_BIND"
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
    [ -n "${HB_ALLOW_MAINNET:-}" ] || {
      echo "No release has been reviewed for real funds (phase plan 3.7, phase 4)." >&2
      echo "Set HB_ALLOW_MAINNET=1 if you mean it." >&2
      exit 1
    }
    RPCPORT=8332; NET=bitcoin ;;
  *) echo "--chain must be signet or testnet4" >&2; usage ;;
esac
[ -n "$HOST" ] || { echo "--host is required: what miners connect to" >&2; usage; }
[ -z "$COLD" ] || [ "$BDK" = true ] || { echo "--cold-address needs --bdk-wallet" >&2; exit 1; }
[ -n "$PARAMS" ] || PARAMS="networks/$CHAIN.toml"
[ -f "$PARAMS" ] || { echo "no parameter file $PARAMS" >&2; exit 1; }
grep -q "^chain = \"$CHAIN\"" "$PARAMS" || { echo "$PARAMS is not for $CHAIN" >&2; exit 1; }
param() { sed -n "s/^$1 = \"\{0,1\}\([^\"]*\)\"\{0,1\}$/\1/p" "$PARAMS" | tr -d '\r'; }
# Checked before use: a value is used in arithmetic, which would run a command in it.
GENESIS_TIME="$(param genesis_time)"
FLOOR_BITS="$(param floor_bits)"
[[ "$GENESIS_TIME" =~ ^[0-9]{1,12}$ ]] || die "$PARAMS: genesis_time must be whole seconds, not $GENESIS_TIME"
[[ "$FLOOR_BITS" =~ ^[0-9a-f]{8}$ ]] || die "$PARAMS: floor_bits must be 8 lowercase hex digits, not $FLOOR_BITS"
if [ "$STANDALONE" = false ]; then
  # The seeds are one quoted multiaddr after another on one line.
  while read -r s; do [ -z "$s" ] || PEERS+=("$s"); done \
    < <(sed -n 's/^seeds = \[\(.*\)\]/\1/p' "$PARAMS" | tr -d '\r" ' | tr ',' '\n')
fi
if [ "$STANDALONE" = false ] && [ "$FIRST" = false ] && [ ${#PEERS[@]} -eq 0 ]; then
  echo "Name a federation node with --peer, or use --first-node or --standalone." >&2
  exit 1
fi

# A chain started long after its genesis time stays at the floor until its height catches up.
if [ "$FIRST" = true ] && [ $(( $(date +%s) - 10#$GENESIS_TIME )) -gt 3600 ]; then
  echo "Warning: $PARAMS starts its chain at $GENESIS_TIME, long ago. To start a new one" >&2
  echo "now, run scripts/new-network.sh and pass its file with --params." >&2
fi

mkdir -p config && chmod 755 config
[ "$STANDALONE" = true ] || [ -f config/network.toml ] || { cp "$PARAMS" config/network.toml; chmod 644 config/network.toml; }

if [ ! -f .env ]; then
  PASS="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  SALT="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  HMAC="$(printf '%s' "$PASS" | openssl dgst -sha256 -mac HMAC -macopt "key:$SALT" | awk '{print $NF}')"
  GRAFANA="$(head -c 18 /dev/urandom | base64 | tr -d '/+=')"
  {
    printf "RPCAUTH='hb:%s\$%s'\n" "$SALT" "$HMAC"
    printf "RPCPASS='%s'\n" "$PASS"
    printf "GRAFANA_PASSWORD='%s'\n" "$GRAFANA"
    printf "HB_HOST='%s'\n" "$HOST"
    if [ -n "${NODE_SRC:-}" ]; then printf "NODE_SRC='%s'\n" "$NODE_SRC"; fi
    # The node's build must match the file. The real floor is its default: setting it
    # would change the genesis target as well, which a test network's floor does.
    printf "HB_GENESIS_TIME='%s'\n" "$GENESIS_TIME"
    if [ "$FLOOR_BITS" != 1b384bd7 ]; then printf "HB_SHARE_FLOOR_BITS='%s'\n" "$FLOOR_BITS"; fi
    if [ -n "${HB_STRATUM_PORT:-}" ]; then printf "HB_STRATUM_PORT='%s'\n" "$HB_STRATUM_PORT"; fi
    if [ -n "${HB_API_PORT:-}" ]; then printf "HB_API_PORT='%s'\n" "$HB_API_PORT"; fi
    if [ -n "${HB_API_BIND:-}" ] && [ "$TLS" = false ]; then printf "HB_API_BIND='%s'\n" "$HB_API_BIND"; fi
    if [ -n "${HB_NODE_P2P_PORT:-}" ]; then printf "HB_NODE_P2P_PORT='%s'\n" "$HB_NODE_P2P_PORT"; fi
    if [ -n "${HB_GRAFANA_PORT:-}" ]; then printf "HB_GRAFANA_PORT='%s'\n" "$HB_GRAFANA_PORT"; fi
    if [ -n "${HB_PROMETHEUS_PORT:-}" ]; then printf "HB_PROMETHEUS_PORT='%s'\n" "$HB_PROMETHEUS_PORT"; fi
    if [ -n "${HB_RELAY_PORT:-}" ]; then printf "HB_RELAY_PORT='%s'\n" "$HB_RELAY_PORT"; fi
  } > .env
  chmod 600 .env
fi
RPCPASS="$(grep '^RPCPASS=' .env | cut -d"'" -f2)"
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
if ! grep -q '^HB_UID=' .env; then
  if [ "$ROOTLESS" = true ]; then
    printf "HB_UID='0'\nHB_GID='0'\n" >> .env
  elif [ "$(id -u)" = 0 ]; then
    printf "HB_UID='10001'\nHB_GID='10001'\n" >> .env
  else
    printf "HB_UID='%s'\nHB_GID='%s'\n" "$(id -u)" "$(id -g)" >> .env
  fi
fi
HB_UID="$(grep '^HB_UID=' .env | cut -d"'" -f2)"
HB_GID="$(grep '^HB_GID=' .env | cut -d"'" -f2)"
if [ "$ROOTLESS" = true ] && [ "$HB_UID" != 0 ]; then
  echo "Note: Docker is rootless here, and .env runs the hub as $HB_UID, which cannot read" >&2
  echo "your files in config/: set HB_UID='0' and HB_GID='0' in .env (docs/operator.md)." >&2
fi
# A one-off container that writes into config/ runs as you: root, under rootless Docker.
WRITER="$(id -u):$(id -g)"
[ "$ROOTLESS" = false ] || WRITER=0:0
secret() { [ ! -f "$1" ] || { chmod 600 "$1"; [ "$(id -u)" != 0 ] || chown "$HB_UID:$HB_GID" "$1"; }; }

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
CONF
    [ -z "$PRUNE" ] || echo "prune=$PRUNE"
    [ "$CHAIN" = mainnet ] || echo "[$CHAIN]"
    cat <<CONF
rpcbind=0.0.0.0
rpcport=$RPCPORT
rpcallowip=0.0.0.0/0
zmqpubhashblock=tcp://0.0.0.0:28332
CONF
  } > config/bitcoin.conf
  chmod 644 config/bitcoin.conf
fi

if [ ! -f config/hub.nsec ]; then
  (umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > config/hub.nsec)
  echo "Wrote the hub's key to config/hub.nsec. Back it up with the database (docs/operator.md)."
fi
secret config/hub.nsec

if [ "$STANDALONE" = false ] && [ ! -s config/hub-ipc-token ]; then
  (umask 077; head -c 24 /dev/urandom | base64 | tr -d '/+=' > config/hub-ipc-token)
fi

compose() {
  local args=(--profile hub)
  [ "$STANDALONE" = true ] || args+=(--profile federation)
  [ "$OWN_RELAY" = false ] || args+=(--profile relay)
  [ "$TLS" = false ] || args+=(--profile tls)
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
  fi
  API_URL="http://$HOST:${HB_API_PORT:-8080}"
  [ "$TLS" = false ] || API_URL="https://$HOST"
  ALL_RELAYS=("${RELAYS[@]+"${RELAYS[@]}"}")
  [ "$OWN_RELAY" = false ] || ALL_RELAYS+=("ws://relay:8080")
  (umask 077; : > config/hub.toml)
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
path = "federation"
listen = "0.0.0.0:3333"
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
CONF
    fi
  } > config/hub.toml
fi

if [ "$STANDALONE" = false ] && [ ! -f config/node.toml ]; then
  DIAL=""
  for p in "${PEERS[@]+"${PEERS[@]}"}"; do DIAL="$DIAL\"$p\", "; done
  DIAL="${DIAL%, }"
  SYNC=true; [ "$FIRST" = false ] || SYNC=false
  (umask 077; : > config/node.toml)
  cat > config/node.toml <<CONF
# Written by scripts/hub-up.sh: this hub's HashBridge node.
[network]
listen_address = "/ip4/0.0.0.0/tcp/6884"
dial_peers = [$DIAL]
dns_seed = false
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
username = "hb"
password = "$RPCPASS"

[logging]
file = "/p2poolv2/logs/p2pool.log"
console = true
level = "info"

[api]
hostname = "0.0.0.0"
port = 46884

[hub_ipc]
listen = "tcp://0.0.0.0:7070"
token = "$(cat config/hub-ipc-token)"
wait_for_chain_sync = $SYNC
CONF
fi
# The RPC password and the node's token are in these: yours alone (the node runs as root
# in its container), on a first run as on an older install's.
for f in config/hub.toml config/node.toml config/wallet.desc config/hub-ipc-token; do secret "$f"; done

if [ "$START" = false ]; then
  if [ -n "${SAME:-}" ]; then
    echo "Configs written in config/. Start the hub with: $SAME"
  else
    echo "Configs written in config/. Start with the same command, without --no-start."
  fi
  exit 0
fi
# The hub runs as HB_UID, and its database volume must be that user's: the image made it
# 10001's. A root one-off does it, so you need no sudo.
docker compose --profile hub run --rm --no-deps --user 0:0 --entrypoint chown hub -R "$HB_UID:$HB_GID" /data/hub
compose up -d

API_PORT="${HB_API_PORT:-8080}"
for _ in $(seq 1 60); do curl -sf "http://127.0.0.1:$API_PORT/health" >/dev/null 2>&1 && break; sleep 1; done
NPUB="$(curl -s "http://127.0.0.1:$API_PORT/hub" | python3 -c 'import json,sys; print(json.load(sys.stdin)["body"]["npub"])' 2>/dev/null || echo "(not up yet)")"
cat <<MSG

The hub is starting on $CHAIN. Bitcoin Core has to sync first; docker compose logs -f shows it.
  Hub npub:   $NPUB
  Stratum:    stratum+tcp://$HOST:${HB_STRATUM_PORT:-3333}
  Web UI:     http://127.0.0.1:$API_PORT/ui/
  Grafana:    http://127.0.0.1:${HB_GRAFANA_PORT:-3000}/ (admin, password in .env)
Tell your miners: docs/miner-guide.md. Back up config/hub.nsec and the database: docs/operator.md.
MSG
