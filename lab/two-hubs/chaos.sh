#!/usr/bin/env bash
# Faults against the running three-hub federation (phase plan 2.6's list, in minutes rather
# than 72 hours). Each fault is followed by a check that the three sides have come back
# together. Then lab/two-hubs/audit.sh judges what happened to the money.
#   lab/two-hubs/chaos.sh              (SETTLE=<secs> after each fault, default 180;
#                                       PARTITION=<secs> each partition, default 300;
#                                       SIGNER_PAUSE=<secs> hub-c's signer held, default 30)
set -uo pipefail
cd "$(dirname "$0")"
SETTLE="${SETTLE:-180}"
PARTITION="${PARTITION:-300}"
SIGNER_PAUSE="${SIGNER_PAUSE:-30}"
HUBS="a b c"
RPCPASS="$(grep '^RPCPASS=' .env | cut -d"'" -f2)"
NET=hashbridge-two_default
bad=0

cli() { local n="$1"; shift; docker compose exec -T "btc-$n" bitcoin-cli -conf=/etc/bitcoin/bitcoin.conf -rpcuser=hb -rpcpassword="$RPCPASS" "$@" | tr -d '\r'; }
metric() { curl -s "localhost:$1/metrics" | awk -v m="$2" '$1==m {print $2}'; }
chain_info() { docker run --rm --network "$NET" curlimages/curl:8.11.1 -s "http://node-$1:46884/chain_info" 2>/dev/null; }
tip() { chain_info "$1" | python3 -c 'import json,sys; c=json.load(sys.stdin); print(c["chain_tip_height"], c["chain_tip_blockhash"])' 2>/dev/null; }
now() { date -u +%H:%M:%S; }
port() { case "$1" in a) echo 8081 ;; b) echo 8082 ;; c) echo 8083 ;; esac; }
# The largest gap between the heights given (blank ones skipped), or nothing with under two.
spread() { printf '%s\n' "$@" | awk 'NF {n++; if (n == 1 || $1 < lo) lo = $1; if (n == 1 || $1 > hi) hi = $1} END {if (n >= 2) print hi - lo}'; }

state() {
  printf '  %s  bitcoin %s/%s/%s  shares %s / %s / %s\n' "$(now)" \
    "$(cli a getblockcount)" "$(cli b getblockcount)" "$(cli c getblockcount)" \
    "$(tip a | cut -c1-24)" "$(tip b | cut -c1-24)" "$(tip c | cut -c1-24)"
  for h in $HUBS; do
    p="$(port "$h")"
    printf '  hub-%s accepted %s receipts %s hub-shares %s refused %s window payouts %s standalone %s rbf %s\n' "$h" \
      "$(metric "$p" hb_shares_accepted_total)" "$(metric "$p" hb_receipts_issued_total)" \
      "$(metric "$p" hb_hub_shares_sent_total)" "$(metric "$p" hb_hub_shares_rejected_total)" \
      "$(metric "$p" hb_node_window_payouts_total)" "$(metric "$p" hb_standalone_fallback)" \
      "$(metric "$p" hb_rbf_bumps_total)"
  done
}

# The three sides have come together: the three Bitcoin nodes on one tip, the three share
# chain tips within a few shares of each other, every hub back on the federation's work.
# Tips move, so compare heights a few apart rather than hashes.
converged() {
  local i ta tb tc ha hb hc s ba bb bc bs
  for i in $(seq 1 60); do
    ta="$(tip a)"; tb="$(tip b)"; tc="$(tip c)"; ha="${ta%% *}"; hb="${tb%% *}"; hc="${tc%% *}"
    ba="$(cli a getblockcount)"; bb="$(cli b getblockcount)"; bc="$(cli c getblockcount)"
    s=""; [ -z "$ha" ] || [ -z "$hb" ] || [ -z "$hc" ] || s="$(spread "$ha" "$hb" "$hc")"
    bs=""; [ -z "$ba" ] || [ -z "$bb" ] || [ -z "$bc" ] || bs="$(spread "$ba" "$bb" "$bc")"
    if [ -n "$s" ] && [ "$s" -le 4 ] && [ -n "$bs" ] && [ "$bs" -le 1 ] \
      && [ "$(metric 8081 hb_standalone_fallback)" = 0 ] && [ "$(metric 8082 hb_standalone_fallback)" = 0 ] \
      && [ "$(metric 8083 hb_standalone_fallback)" = 0 ]; then
      echo "  converged at $(now): shares $ha / $hb / $hc, bitcoin $ba / $bb / $bc"
      return 0
    fi
    sleep 10
  done
  echo "  NOT CONVERGED after 10 minutes: shares ${ha:-?} / ${hb:-?} / ${hc:-?}, bitcoin ${ba:-?} / ${bb:-?} / ${bc:-?}"
  bad=1
  return 1
}

# hub-c's PSBTs not yet answered: <kind>-<txid>.psbt with no .signed.psbt or .raw beside it.
unsigned_psbts() {
  local f n=0
  for f in run/psbt-c/*.psbt; do
    [ -f "$f" ] || continue
    case "$f" in *.signed.psbt) continue ;; esac
    [ -e "${f%.psbt}.signed.psbt" ] || [ -e "${f%.psbt}.raw" ] || n=$((n + 1))
  done
  echo "$n"
}
rejected_psbts() { find run/psbt-c -maxdepth 1 -name '*.rejected' | wc -l | tr -d ' '; }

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

# node-a is the one static peer node-b and node-c list. With it dead they must carry on as
# one share chain over the link PEX gave them, which no config names.
fault "node-a, the bootstrap seed, killed for ${PARTITION}s (node-b and node-c keep mining over PEX)"
docker compose kill node-a >/dev/null 2>&1
start_b="$(tip b)"; start_c="$(tip c)"; start_b="${start_b%% *}"; start_c="${start_c%% *}"
apart=0 samples=0
for _ in $(seq 1 $((PARTITION / 30))); do
  sleep 30
  b="$(tip b)"; c="$(tip c)"; b="${b%% *}"; c="${c%% *}"
  s=""; [ -z "$b" ] || [ -z "$c" ] || s="$(spread "$b" "$c")"
  samples=$((samples + 1))
  if [ -z "$s" ] || [ "$s" -gt 4 ]; then apart=$((apart + 1)); fi
  echo "  $(now) node-b ${b:-?} node-c ${c:-?}"
done
state
b="$(tip b)"; c="$(tip c)"; b="${b%% *}"; c="${c%% *}"
s=""; [ -z "$b" ] || [ -z "$c" ] || s="$(spread "$b" "$c")"
if [ -z "$s" ] || [ "$s" -gt 4 ]; then
  echo "  NODE-B AND NODE-C SPLIT without node-a: ${b:-?} / ${c:-?}"; bad=1
elif [ -z "$start_b" ] || [ -z "$start_c" ] || [ "$b" -le "$start_b" ] || [ "$c" -le "$start_c" ]; then
  echo "  NODE-B AND NODE-C STOPPED without node-a: ${start_b:-?} -> $b, ${start_c:-?} -> $c"; bad=1
else
  echo "  node-b and node-c went on together without node-a: $start_b -> $b / $start_c -> $c ($apart of $samples samples apart)"
fi
docker compose up -d node-a >/dev/null 2>&1
settle

# The signer is a person or another machine: it can be slow. hub-c must hold what it built
# (recorded before the PSBT is written) and send it once signed, and refuse nothing.
fault "hub-c's external signer held for ${SIGNER_PAUSE}s (run/psbt-c/PAUSE)"
rejected_before="$(rejected_psbts)"
touch run/psbt-c/PAUSE
sleep "$SIGNER_PAUSE"
queued="$(unsigned_psbts)"
echo "  $(now) $queued PSBT(s) wait for the signer; hub-c rbf $(metric 8083 hb_rbf_bumps_total)"
rm -f run/psbt-c/PAUSE
left="$queued"
for _ in $(seq 1 24); do
  left="$(unsigned_psbts)"
  [ "$left" = 0 ] && break
  sleep 5
done
if [ "$left" != 0 ]; then
  echo "  SIGNER DID NOT CATCH UP: $left PSBT(s) still unsigned 2 minutes after the pause"; bad=1
elif [ "$(rejected_psbts)" != "$rejected_before" ]; then
  echo "  HUB-C REFUSED A SIGNED PSBT: see run/psbt-c/*.rejected and hub-c's alerts"; bad=1
else
  echo "  the signer answered all $queued queued PSBT(s) after the pause; hub-c refused none"
fi
docker compose logs --since "$((SIGNER_PAUSE + 150))s" psbt-signer-c 2>/dev/null | grep -E 'paused|resumed|signed|could not' | tail -8 | sed 's/^/  /'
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
[ "$bad" = 0 ] || { echo "FAILED: the three sides did not come back together"; exit 2; }
echo "All three sides came back after every fault. Now run lab/two-hubs/audit.sh."
