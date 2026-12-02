#!/usr/bin/env bash
# Stop the three-hub lab (every hub's miners too, two-miner-a*, -b*, -c*). `--wipe` also
# deletes its chains, databases, wallets, PSBTs and configs: all of compose's volumes and run/.
set -euo pipefail
cd "$(dirname "$0")"
docker ps -aq --filter name=two-miner- | xargs -r docker rm -f >/dev/null
if [ "${1:-}" = "--wipe" ]; then
  # Stopped first, so no hub or signer still reads or writes run/ while it goes.
  docker compose down -v --remove-orphans
  # Some files in run/ are 10001's (the wallet keys, hub-c's PSBTs): hand them back,
  # so rm needs no sudo. Best effort: without the image, rm says what it could not remove.
  IMAGE="$(grep '^HUB_IMAGE=' .env 2>/dev/null | cut -d"'" -f2 || true)"
  if [ -d run ]; then
    docker run --rm --user 0:0 --entrypoint chown -v "$PWD/run:/r" "${IMAGE:-hashbridge:0.1}" \
      -R "$(id -u):$(id -g)" /r >/dev/null 2>&1 || true
  fi
  rm -rf run .env
else
  docker compose down --remove-orphans
fi
