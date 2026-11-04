#!/usr/bin/env bash
# Stop the two-hub lab. `--wipe` also deletes its chains, databases and configs.
set -euo pipefail
cd "$(dirname "$0")"
docker ps -aq --filter name=two-miner- | xargs -r docker rm -f >/dev/null
if [ "${1:-}" = "--wipe" ]; then
  docker compose down -v
  rm -rf run .env
else
  docker compose down
fi
