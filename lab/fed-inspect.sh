#!/usr/bin/env bash
# Decode the coinbases of recent blocks and check the ones the P2Poolv2 nodes built
# against TDR 01 (sections 2 and 4). Lab notes only.
#   lab/fed-inspect.sh [blocks]      (default: the last 20)
set -euo pipefail
cd "$(dirname "$0")"
N="${1:-20}"
RPCPASS="$(grep '^RPCPASS=' .env | cut -d"'" -f2)"
cli() { docker compose exec -T bitcoind bitcoin-cli -conf=/etc/bitcoin/bitcoin.conf -rpcuser=hb -rpcpassword="$RPCPASS" "$@"; }
TIP="$(cli getblockcount)"
for h in $(seq $((TIP - N + 1)) "$TIP"); do
  cli getblock "$(cli getblockhash "$h")" 2
done | python3 -I fed-inspect.py
