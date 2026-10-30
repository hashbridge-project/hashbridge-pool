#!/usr/bin/env bash
# Audit the lab hub for one miner, from the chain and the hub's signed API only.
#   lab/audit.sh <npub|hex> <tb1 address|script hex> [donation_bps] [nsec file]  (one run)
#   WATCH=60 lab/audit.sh ...                                            (re-run every 60 s)
#   P2POOL_API=http://p2pool-a:46884 lab/audit.sh ...   (also audit the hub's P2Poolv2 blocks)
# The nsec is optional; with it the auditor also signs evidence events (kind 1381).
# Exit code 2 means a rule failed.
set -euo pipefail
cd "$(dirname "$0")"
NPUB="${1:?usage: lab/audit.sh <npub> <payout address> [donation_bps] [nsec file]}"
ADDR="${2:?payout address required}"
BPS="${3:-}"
NSEC="${4:-}"
P="$(grep '^RPCPASS=' .env | cut -d"'" -f2)"
HUB_NPUB="$(curl -s localhost:8080/hub | grep -o '"npub":"npub1[^"]*"' | head -1 | cut -d'"' -f4)"

mkdir -p audit && chmod 777 audit
CFG="audit/${NPUB:0:16}.toml"
{
  echo "[miner]"
  echo "npub = \"$NPUB\""
  [ -z "$NSEC" ] || echo "nsec_file = \"/m/miner.nsec\""
  if [[ "$ADDR" =~ ^[0-9a-f]+$ ]]; then echo "payout_script = \"$ADDR\""; else echo "payout_address = \"$ADDR\""; fi
  [ -z "$BPS" ] || echo "donation_bps = $BPS"
  echo "chain = \"signet\""
  echo "[hub]"
  echo "api_base = \"http://hub:8080\""
  echo "hub_npub = \"$HUB_NPUB\""
  echo "[sources.bitcoind]"
  echo "rpc_url = \"http://bitcoind:38332\""
  echo "rpc_user = \"hb\""
  echo "rpc_password = \"$P\""
  [ -z "${P2POOL_API:-}" ] || echo "p2pool_api = \"$P2POOL_API\""
  [ -z "${FROM_HEIGHT:-}" ] || echo "from_height = $FROM_HEIGHT"
  echo "[rules]"
  echo "grace_blocks = 6"
} > "$CFG"
chmod 644 "$CFG"

MOUNT=()
[ -z "$NSEC" ] || MOUNT=(-v "$(cd "$(dirname "$NSEC")" && pwd)/$(basename "$NSEC"):/m/miner.nsec:ro")
CMD=(run)
[ -z "${WATCH:-}" ] || CMD=(watch --interval "$WATCH")
exec docker run --rm --network hashbridge-lab_default -v "$PWD/$CFG:/etc/auditor.toml:ro" "${MOUNT[@]}" \
  hashbridge:0.1 auditor --config /etc/auditor.toml "${CMD[@]}"
