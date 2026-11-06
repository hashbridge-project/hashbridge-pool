#!/usr/bin/env bash
# Faults against the running two-hub federation (phase plan 2.6's list, at two hubs and
# in minutes rather than 72 hours). Each fault is followed by a check that the two sides
# have come back together. Then lab/two-hubs/audit.sh judges what happened to the money.
#   lab/two-hubs/chaos.sh              (SETTLE=<secs> after each fault, default 180)
set -uo pipefail
cd "$(dirname "$0")"
SETTLE="${SETTLE:-180}"
PARTITION="${PARTITION:-300}"
RPCPASS="$(grep '^RPCPASS=' .env | cut -d"'" -f2)"
NET=hashbridge-two_default
bad=0

cli() { local n="$1"; shift; docker compose exec -T "btc-$n" bitcoin-cli -conf=/etc/bitcoin/bitcoin.conf -rpcuser=hb -rpcpassword="$RPCPASS" "$@" | tr -d '\r'; }
metric() { curl -s "localhost:$1/metrics" | awk -v m="$2" '$1==m {print $2}'; }
chain_info() { docker run --rm --network "$NET" curlimages/curl:8.11.1 -s "http://node-$1:46884/chain_info" 2>/dev/null; }
tip() { chain_info "$1" | python3 -c 'import json,sys; c=json.load(sys.stdin); print(c["chain_tip_height"], c["chain_tip_blockhash"])' 2>/dev/null; }
now() { date -u +%H:%M:%S; }

state() {
  printf '  %s  bitcoin %s/%s  shares %s / %s\n' "$(now)" "$(cli a getblockcount)" "$(cli b getblockcount)" "$(tip a | cut -c1-24)" "$(tip b | cut -c1-24)"
  for p in "a 8081" "b 8082"; do
    set -- $p
    printf '  hub-%s accepted %s receipts %s hub-shares %s refused %s window payouts %s standalone %s\n' "$1" \
      "$(metric "$2" hb_shares_accepted_total)" "$(metric "$2" hb_receipts_issued_total)" \
      "$(metric "$2" hb_hub_shares_sent_total)" "$(metric "$2" hb_hub_shares_rejected_total)" \
      "$(metric "$2" hb_node_window_payouts_total)" "$(metric "$2" hb_standalone_fallback)"
  done
}

# Both sides have come together: shared tips within a few shares of each other, both
# hubs back on the federation's work. Tips move, so compare a share both must hold.
converged() {
  local i a b ha hb
  for i in $(seq 1 60); do
    a="$(tip a)"; b="$(tip b)"; ha="${a%% *}"; hb="${b%% *}"
    if [ -n "$ha" ] && [ -n "$hb" ] && [ $((ha > hb ? ha - hb : hb - ha)) -le 4 ] \
      && [ "$(metric 8081 hb_standalone_fallback)" = 0 ] && [ "$(metric 8082 hb_standalone_fallback)" = 0 ]; then
      echo "  converged at $(now): $ha / $hb"
      return 0
    fi
    sleep 10
  done
  echo "  NOT CONVERGED after 10 minutes"
  bad=1
  return 1
}

ip_of() { docker inspect -f "{{with index .NetworkSettings.Networks \"$NET\"}}{{.IPAddress}}{{end}}" "$1"; }
# The fault tools, in an image built once: lifting a fault must not depend on reaching a
# package mirror. A failed `apk add` once left hub-b blocked from its node for 45 minutes.
TOOLS=hashbridge-chaos-tools
docker build -q -t "$TOOLS" - >/dev/null <<'DOCKERFILE' || { echo "could not build $TOOLS"; exit 1; }
FROM alpine:3.20
RUN apk add --no-cache iptables iproute2-tc
DOCKERFILE
tools() { local c="$1"; shift; docker run --rm --net "container:$c" --cap-add NET_ADMIN "$TOOLS" sh -c "$*"; }
# Drop traffic between a container and an address; -A to start, -D to stop. A block that
# would not lift fails the run, since everything after it would be measuring the block.
block_from() {
  tools "$1" "iptables $3 INPUT -s $2 -j DROP && iptables $3 OUTPUT -d $2 -j DROP"
  if [ "$3" = -D ] && tools "$1" "iptables -S" | grep -q -- "$2/32"; then
    echo "  BLOCK NOT LIFTED: $1 still drops $2"
    bad=1
  fi
}

fault() { echo; echo "== $(now) $*"; }
settle() { sleep "$SETTLE"; state; converged; }

echo "== $(now) before"; state

fault "node-b killed, restarted"
docker compose kill node-b >/dev/null 2>&1; sleep 30; docker compose up -d node-b >/dev/null 2>&1
settle

fault "hub-a killed without a clean shutdown, restarted"
docker compose kill hub-a >/dev/null 2>&1; sleep 10; docker compose up -d hub-a >/dev/null 2>&1
settle

fault "btc-b killed, restarted"
docker compose kill btc-b >/dev/null 2>&1; sleep 30; docker compose up -d btc-b >/dev/null 2>&1
settle

fault "node-b partitioned from node-a for ${PARTITION}s (both keep mining)"
block_from hashbridge-two-node-b-1 "$(ip_of hashbridge-two-node-a-1)" -A
sleep "$PARTITION"
state
block_from hashbridge-two-node-b-1 "$(ip_of hashbridge-two-node-a-1)" -D
settle

# The link says nothing to either end: packets vanish and no connection closes.
fault "hub-b's link to node-b silently dropped for ${PARTITION}s"
block_from hashbridge-two-hub-b-1 "$(ip_of hashbridge-two-node-b-1)" -A
sleep "$PARTITION"
state
gone="$(metric 8082 hb_standalone_fallback)"
if [ "$gone" = 1 ]; then echo "  hub-b gave up on the silent node and mined standalone"; else echo "  HUB-B DID NOT NOTICE"; bad=1; fi
block_from hashbridge-two-hub-b-1 "$(ip_of hashbridge-two-node-b-1)" -D
settle

fault "100 ms +- 50 ms latency and 0.5% loss on node-a for ${PARTITION}s"
tools hashbridge-two-node-a-1 'tc qdisc add dev eth0 root netem delay 100ms 50ms loss 0.5% && echo "  netem on"'
sleep "$PARTITION"
state
tools hashbridge-two-node-a-1 'tc qdisc del dev eth0 root && echo "  netem off"'
if tools hashbridge-two-node-a-1 'tc qdisc show dev eth0' | grep -q netem; then
  echo "  NETEM NOT LIFTED on node-a"
  bad=1
fi
settle

echo; echo "== $(now) after"; state
[ "$bad" = 0 ] || { echo "FAILED: the two sides did not come back together"; exit 2; }
echo "Both sides came back after every fault. Now run lab/two-hubs/audit.sh."
