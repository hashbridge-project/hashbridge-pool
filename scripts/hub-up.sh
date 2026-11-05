#!/usr/bin/env bash
# One command to a running hub (phase plan 3.1's join script, in Compose). It writes
# the configs and secrets on the first run, keeps them after that, and starts the
# profiles. See docs/operator.md.
#
#   scripts/hub-up.sh --chain signet --host hub.example --peer /dns4/seed.example/tcp/6884
#   scripts/hub-up.sh --chain testnet4 --host hub.example --standalone
#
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
#   --no-start            write the configs and stop
#
# Environment: HB_STRATUM_PORT, HB_API_PORT, HB_API_BIND, HB_NODE_P2P_PORT, HB_GRAFANA_PORT,
# HB_PROMETHEUS_PORT, HB_RELAY_PORT, NODE_SRC (the node's source, ../hashbridge-node).
set -euo pipefail
cd "$(dirname "$0")/.."

CHAIN=""; CHALLENGE=""; HOST=""; PEERS=(); FIRST=false; STANDALONE=false; RELAYS=(); PARAMS=""
OWN_RELAY=false; PROJECT=""; TLS=false; START=true; BDK=false; COLD=""
usage() { sed -n '/^#   scripts/,/^# HB_PROMETHEUS/p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-1}"; }
while [ $# -gt 0 ]; do
  case "$1" in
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
if [ "$FIRST" = true ] && [ $(( $(date +%s) - $(param genesis_time) )) -gt 3600 ]; then
  echo "Warning: $PARAMS starts its chain at $(param genesis_time), long ago. To start a new one" >&2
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
    if [ "$TLS" = true ]; then printf "HB_API_BIND='0.0.0.0'\n"; fi
    if [ -n "${NODE_SRC:-}" ]; then printf "NODE_SRC='%s'\n" "$NODE_SRC"; fi
    # The node's build must match the file. The real floor is its default: setting it
    # would change the genesis target as well, which a test network's floor does.
    printf "HB_GENESIS_TIME='%s'\n" "$(param genesis_time)"
    if [ "$(param floor_bits)" != 1b384bd7 ]; then printf "HB_SHARE_FLOOR_BITS='%s'\n" "$(param floor_bits)"; fi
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
  (umask 022; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > config/hub.nsec)
  chmod 644 config/hub.nsec   # read by the container's user; the host is the hub's boundary
  echo "Wrote the hub's key to config/hub.nsec. Back it up with the database (docs/operator.md)."
fi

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
cli() { docker compose --profile hub exec -T bitcoind bitcoin-cli -conf=/etc/bitcoin/bitcoin.conf -rpcuser=hb -rpcpassword="$RPCPASS" "$@" | tr -d '\r'; }

if [ ! -f config/hub.toml ]; then
  docker compose --profile hub up -d bitcoind
  for _ in $(seq 1 90); do cli getblockcount >/dev/null 2>&1 && break; sleep 1; done
  cli -named createwallet wallet_name=hub load_on_startup=true >/dev/null 2>&1 || cli loadwallet hub >/dev/null 2>&1 || true
  if [ "$BDK" = true ]; then
    # The image's user reads the file, as it does the hub's key: the host is the boundary.
    [ -f config/wallet.desc ] || docker compose --profile hub run --rm --no-deps -v "$PWD/config:/out" \
      --user "$(id -u)" hub hb-hub new-wallet --chain "$CHAIN" --out /out/wallet.desc > config/.wallet.out
    chmod 644 config/wallet.desc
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

[wallet]
coinbase_maturity = 100
$( [ "$BDK" = false ] || printf 'descriptor_file = "/etc/hashbridge/wallet.desc"\nstate_file = "/data/hub/wallet.db"\n' )
$( [ -z "$COLD" ] || echo "cold_sweep_address = \"$COLD\"" )

[api]
listen = "0.0.0.0:8080"
public_base_url = "$API_URL"

[storage]
db_path = "/data/hub/hub.sqlite"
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
  chmod 644 config/hub.toml
fi

if [ "$STANDALONE" = false ] && [ ! -f config/node.toml ]; then
  DIAL=""
  for p in "${PEERS[@]+"${PEERS[@]}"}"; do DIAL="$DIAL\"$p\", "; done
  DIAL="${DIAL%, }"
  SYNC=true; [ "$FIRST" = false ] || SYNC=false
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
  chmod 644 config/node.toml
fi

[ "$START" = true ] || { echo "Configs written in config/. Start with the same command, without --no-start."; exit 0; }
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
