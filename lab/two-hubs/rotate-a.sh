#!/usr/bin/env bash
# Rotate hub A's key the way docs/operator.md says, then check the old key is locked out.
# Prints the old npub: KNOWN_A=<it> lab/two-hubs/audit.sh audits across the rotation.
set -uo pipefail
cd "$(dirname "$0")"
old="$(curl -s localhost:8081/hub | python3 -c 'import json,sys; print(json.load(sys.stdin)["body"]["npub"])')"
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > run/hub-a/hub-2.nsec && chmod 644 run/hub-a/hub-2.nsec
docker compose stop hub-a 2>&1 | tail -1
echo "-- straight away it must refuse:"
docker compose run --rm hub-a hb-hub --config /etc/hashbridge/hub.toml rotate-key --new-key-file /etc/hashbridge/hub-2.nsec 2>&1 | grep -E "^Error" | cut -c1-120
sleep 100
docker compose run --rm hub-a hb-hub --config /etc/hashbridge/hub.toml rotate-key --new-key-file /etc/hashbridge/hub-2.nsec 2>&1 | grep -vE "Container|Volume|Network" | sed 's/\x1b\[[0-9;]*m//g' | cut -c1-130
sed -i 's#^hub_nsec_file = .*#hub_nsec_file = "/etc/hashbridge/hub-2.nsec"#' run/hub-a/hub.toml
docker compose up -d hub-a 2>&1 | tail -1
for _ in $(seq 1 60); do curl -sf localhost:8081/health >/dev/null 2>&1 && break; sleep 2; done
new="$(curl -s localhost:8081/hub | python3 -c 'import json,sys; print(json.load(sys.stdin)["body"]["npub"])')"
echo "old $old"
echo "new $new"
[ "$old" != "$new" ] || { echo "the key did not change"; exit 2; }
