#!/usr/bin/env bash
# CPU test miner for the lab: binds a payout address from a `testminer` wallet on the
# lab node, mines on the CPU port for N seconds, then prints what the hub recorded.
#   lab/test-miner.sh [seconds] [threads]
set -euo pipefail
cd "$(dirname "$0")"
SECS="${1:-60}"; THREADS="${2:-4}"
P="$(grep '^RPCPASS=' .env | cut -d"'" -f2)"
cli() { docker compose exec -T bitcoind bitcoin-cli -conf=/etc/bitcoin/bitcoin.conf -rpcuser=hb -rpcpassword="$P" "$@"; }
cli -named createwallet wallet_name=testminer load_on_startup=true >/dev/null 2>&1 || cli loadwallet testminer >/dev/null 2>&1 || true
mkdir -p testminer && chmod 777 testminer

if [ ! -f testminer/miner.nsec ]; then
  ADDR="$(cli -rpcwallet=testminer getnewaddress m bech32)"
  docker run --rm --network host -v "$PWD/testminer:/m" hashbridge:0.1 \
    hb-miner init --hub-api http://127.0.0.1:8080 --payout-address "$ADDR" \
    --alias cpu-test --donation-bps 0 --key-file /m/miner.nsec --worker cpu0 | sed -n '1,4p'
fi

H0="$(cli getblockcount)"
docker rm -f hb-testminer >/dev/null 2>&1 || true
docker run -d --name hb-testminer --network host hashbridge:0.1 \
  hb-miner mine --url 127.0.0.1:3334 --user cpu-test.cpu0 --threads "$THREADS" >/dev/null
echo "mining for ${SECS}s on ${THREADS} threads..."
sleep "$SECS"
docker logs hb-testminer 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | tail -1
docker stop hb-testminer >/dev/null && docker rm hb-testminer >/dev/null

echo "blocks mined this run: $(( $(cli getblockcount) - H0 ))   chain height: $(cli getblockcount)"
curl -s localhost:8080/metrics | grep -E '^hb_(shares_accepted|receipts_issued|blocks_found)_total'
echo "testminer wallet received: $(cli -rpcwallet=testminer getreceivedbylabel m 0) sBTC (payouts start once the hub's coinbases are 100 blocks deep)"
