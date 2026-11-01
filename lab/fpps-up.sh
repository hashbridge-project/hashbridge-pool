#!/usr/bin/env bash
# The lab's FPPS pool (TDR 06 §6): compose service fpps-sim (profile sv2), after
# lab/sv2-up.sh. lab/fpps-sim.py's header documents the formula and statements.
#   lab/fpps-up.sh                  start the loop in the background
#   lab/fpps-up.sh --once [flags]   settle one period in the foreground, then exit
#   lab/fpps-up.sh --self-test      the simulator's tests, in its container
# Payout addresses: sv2/fpps-accounts.json, {"<account>": "<tb1 address>"}, where
# <account> is the pool user_identity up to its first "." (created empty here).
# Environment: FPPS_PERIOD_SECS (default 86400, UTC days; 300 for a test),
# FPPS_POOL_FEE_BPS (200), FPPS_INCLUDE_UNSAFE=1 (spend unconfirmed funding while
# the signet has no blocks). Statements go to sv2/statements/, state to sv2/fpps-state/.
set -euo pipefail
cd "$(dirname "$0")"
[ -f .env ] || { echo "no lab/.env: run lab/up.sh first" >&2; exit 1; }
[ -f sv2/pool.toml ] || { echo "no sv2/pool.toml: run lab/sv2-up.sh first" >&2; exit 1; }
# Created here, owned by this user, so the container (run as this user) can write them.
mkdir -p sv2/statements sv2/fpps-state
[ -f sv2/fpps-accounts.json ] || ( umask 077; echo '{}' > sv2/fpps-accounts.json )
export FPPS_UID="$(id -u)" FPPS_GID="$(id -g)"
dc() { docker compose --profile sv2 "$@"; }
if [ $# -gt 0 ]; then
  exec docker compose --profile sv2 run --rm -T --no-deps fpps-sim "$@"
fi
dc up -d --no-deps fpps-sim
sleep 3
dc logs --no-log-prefix --tail 5 fpps-sim
