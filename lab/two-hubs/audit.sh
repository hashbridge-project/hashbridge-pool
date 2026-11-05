#!/usr/bin/env bash
# Is it one federation, and does every miner on each hub pass its audit?
#   lab/two-hubs/audit.sh              (FROM_HEIGHT=<h> skips older blocks)
#   ESPLORA=1 lab/two-hubs/audit.sh    (read the chain through Esplora's API, no node)
#   KNOWN_A=<npub> lab/two-hubs/audit.sh   (hub A's miners anchor on this key, to audit
#                                           across a key rotation; default what it serves)
# Each miner is audited against its own hub, its hub's Bitcoin node and its hub's
# HashBridge node, PARALLEL (4) at a time. Exit code 2 when a rule fails for any miner
# or the sides disagree.
set -uo pipefail
cd "$(dirname "$0")"
RPCPASS="$(grep '^RPCPASS=' .env | cut -d"'" -f2)"
HUB_IMAGE="$(grep '^HUB_IMAGE=' .env | cut -d"'" -f2)"
FROM="${FROM_HEIGHT:-0}"
PARALLEL="${PARALLEL:-4}"
bad=0
cli() { local n="$1"; shift; docker compose exec -T "btc-$n" bitcoin-cli -conf=/etc/bitcoin/bitcoin.conf -rpcuser=hb -rpcpassword="$RPCPASS" "$@" | tr -d '\r'; }
port() { [ "$1" = a ] && echo 8081 || echo 8082; }

echo "== Bitcoin"
ha="$(cli a getblockcount)"; hb="$(cli b getblockcount)"
ta="$(cli a getbestblockhash)"; tb="$(cli b getbestblockhash)"
echo "btc-a $ha $ta"; echo "btc-b $hb $tb"
# Tips move while we look: the two must agree a few blocks back.
common=$(( (ha < hb ? ha : hb) - 6 ))
if [ "$common" -gt 0 ] && [ "$(cli a getblockhash "$common")" != "$(cli b getblockhash "$common")" ]; then
  echo "the Bitcoin nodes are on different chains"; bad=1
fi

echo "== Hubs"
for h in a b; do
  m="$(curl -s "localhost:$(port "$h")/metrics")"
  val() { echo "$m" | awk -v k="$1" '$1==k {print $2}'; }
  echo "hub-$h shares $(val hb_shares_accepted_total) receipts $(val hb_receipts_issued_total) blocks $(val hb_blocks_found_total) window_payouts $(val hb_node_window_payouts_total) unattributed $(val hb_node_unattributed_sats_total)"
done

audit_one() { # name hub addr
  local name="$1" hub="$2" addr="$3" cfg="run/audit/$1.toml" log="run/audit/$1.log" npub chain_source
  npub="$(curl -s "localhost:$(port "$hub")/hub" | python3 -c 'import json,sys; print(json.load(sys.stdin)["body"]["npub"])')"
  [ "$hub" != a ] || [ -z "${KNOWN_A:-}" ] || npub="$KNOWN_A"
  if [ -n "${ESPLORA:-}" ]; then
    chain_source='[sources.esplora]
url = "http://esplora:3002"'
  else
    chain_source="[sources.bitcoind]
rpc_url = \"http://btc-$hub:38332\"
rpc_user = \"hb\"
rpc_password = \"$RPCPASS\""
  fi
  cat > "$cfg" <<CFG
[miner]
payout_address = "$addr"
chain = "signet"
[hub]
api_base = "http://hub-$hub:8080"
hub_npub = "$npub"
[sources]
relays = ["ws://relay:8080"]
$chain_source
p2pool_api = "http://node-$hub:46884"
from_height = $FROM
[rules]
grace_blocks = 6
network_file = "/etc/network.toml"
CFG
  chmod 644 "$cfg"
  timeout 7200 docker run --rm --network hashbridge-two_default -v "$PWD/$cfg:/etc/auditor.toml:ro" -v "$PWD/run/network.toml:/etc/network.toml:ro" \
    "$HUB_IMAGE" auditor --config /etc/auditor.toml run > "$log" 2>&1
  local code=$? clean rc bl due got rules rel un
  clean="$(sed 's/\x1b\[[0-9;]*m//g' "$log")"
  rc="$(echo "$clean" | awk '/^receipts /{print $2}')"
  bl="$(echo "$clean" | awk '/^receipts /{print $6}')"
  due="$(echo "$clean" | awk '/^due /{print $2}')"
  got="$(echo "$clean" | awk '/^due /{for(i=1;i<=NF;i++) if($i=="received") print $(i+1)}')"
  rules="$(echo "$clean" | awk '/^rule [0-9]+:/{r=$2; sub(":","",r); s=$3; printf "%s%s ", r, (s=="pass"?"+":(s=="n/a"?"-":"X"))}')"
  rel="$(echo "$clean" | awk '/^relay headers compared/{print $4}')"
  un="$(echo "$clean" | awk '/^unexplained blocks/{print $3}')"
  printf '%-4s %-5s %-9s %-7s %-14s %-14s %-7s %-6s %s\n' "$name" "$code" "$rc" "$bl" "$due" "$got" "${rel:-0}" "${un:-0}" "$rules" > "run/audit/$name.row"
}

echo "== Miners (rule n: + pass, - n/a, X fail)"
printf '%-4s %-5s %-9s %-7s %-14s %-14s %-7s %-6s %s\n' miner exit receipts blocks due received relay unexpl rules
rm -f run/audit/*.row
while read -r name hub addr; do
  audit_one "$name" "$hub" "$addr" &
  while [ "$(jobs -rp | wc -l)" -ge "$PARALLEL" ]; do wait -n; done
done < run/miners.txt
wait
while read -r name _ _; do
  cat "run/audit/$name.row"
  [ "$(awk '{print $2}' "run/audit/$name.row")" = 0 ] || bad=1
done < run/miners.txt
[ "$bad" = 0 ] || exit 2
