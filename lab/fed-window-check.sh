#!/usr/bin/env bash
# Rebuild the window of every federated block that paid the hub and compare the
# hub's split (ADR-005 step 3) with it. Lab notes only.
#   lab/fed-window-check.sh <from-height> [to-height]
set -euo pipefail
cd "$(dirname "$0")"
RPCPASS="$(grep '^RPCPASS=' .env | cut -d"'" -f2)"
cli() { docker compose exec -T bitcoind bitcoin-cli -conf=/etc/bitcoin/bitcoin.conf -rpcuser=hb -rpcpassword="$RPCPASS" "$@"; }
HUB_ADDR="$(grep '^payout_address' config/hub.toml | cut -d'"' -f2)"
FROM="$1"
TO="${2:-$(cli getblockcount)}"
for h in $(seq "$FROM" "$TO"); do
  cli getblock "$(cli getblockhash "$h")" 2
done | python3 -I fed-window-check.py http://127.0.0.1:46884 http://127.0.0.1:8080 "$HUB_ADDR"
