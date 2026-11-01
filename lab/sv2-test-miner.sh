#!/usr/bin/env bash
# Smoke test for the SV2 pool (after lab/sv2-up.sh). Starts SRI's translator,
# and in the JD modes SRI's JD client, as throwaway containers on the compose
# network, mines through them with hb-miner on the CPU, prints what the pool's
# monitoring API recorded, then removes the test containers.
#   lab/sv2-test-miner.sh [seconds] [threads] [mode]
#   mode  pool           hb-miner -> translator -> sv2-pool:33333 (default)
#         coinbase-only  hb-miner -> translator -> JDC -> sv2-pool:33333 + JDS :33334
#         full-template  the same, with the JDC declaring the full template
# In the JD modes the JDC takes templates from pool-bitcoind's IPC socket.
set -euo pipefail
cd "$(dirname "$0")"
SECS="${1:-120}"; THREADS="${2:-2}"; MODE="${3:-pool}"
NET=hashbridge-lab_default
TPROXY_IMAGE=stratumv2/translator_sv2:v0.8.0@sha256:a6b7380999fb6048caa269766afc64541880849cec6c34594e48133ca4d454ef
JDC_IMAGE=stratumv2/jd_client_sv2:v0.8.0@sha256:95bfe11b224c1985f25188a0efc58c1e798458fe838b053d4d10ed86dba3a715
RPCPASS="$(grep '^RPCPASS=' .env | cut -d"'" -f2)"
dc() { docker compose --profile sv2 "$@"; }
pcli() { dc exec -T pool-bitcoind bitcoin-cli -conf=/etc/bitcoin/bitcoin.conf -rpcuser=hb -rpcpassword="$RPCPASS" "$@"; }
api() { dc exec -T pool-bitcoind curl -sf "http://sv2-pool:9090$1"; }
cleanup() { docker rm -f hb-sv2-miner hb-sv2-tproxy hb-sv2-jdc >/dev/null 2>&1 || true; }
[ -f sv2/authority.pub ] || { echo "run lab/sv2-up.sh first" >&2; exit 1; }
cleanup
trap cleanup EXIT
START="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
IDENTITY="hb-lab-$MODE"

case "$MODE" in
  pool) UP=sv2-pool; UP_PORT=33333; UP_PUB="$(cat sv2/authority.pub)" ;;
  coinbase-only|full-template)
    [ "$MODE" = coinbase-only ] && JMODE=COINBASEONLY || JMODE=FULLTEMPLATE
    python3 -I sv2-key.py sv2 jdc-test   # the JDC's own Noise key for its downstream
    SOLO="$(pcli -rpcwallet=pool getnewaddress jdc-solo bech32)"
    ( umask 077; cat > sv2/jdc.toml <<EOF
# Written by lab/sv2-test-miner.sh: SRI jd_client_sv2 v0.8.0, test only.
listening_address = "0.0.0.0:34265"
max_supported_version = 2
min_supported_version = 2
authority_public_key = "$(cat sv2/jdc-test.pub)"
authority_secret_key = "$(cat sv2/jdc-test.key)"
cert_validity_sec = 3600
shares_per_minute = 6.0
share_batch_size = 10
mode = "$JMODE"
jdc_signature = "HashBridge lab JDC"
# Paid only if the JDC falls back to solo mining.
coinbase_reward_script = "addr($SOLO)"
supported_extensions = [0x0002]
monitoring_address = "0.0.0.0:9091"
monitoring_cache_refresh_secs = 15

[[upstreams]]
authority_pubkey = "$(cat sv2/authority.pub)"
pool_address = "sv2-pool"
pool_port = 33333
jds_address = "sv2-pool"
jds_port = 33334
user_identity = "$IDENTITY"

[template_provider_type.BitcoinCoreIpc]
version = 31
network = "signet"
data_dir = "/bitcoin"
fee_threshold = 100
min_interval = 5
EOF
    )
    docker run -d --name hb-sv2-jdc --network "$NET" --stop-signal SIGINT \
      -v "$PWD/sv2/jdc.toml:/etc/sv2/jdc.toml:ro" -v hashbridge-lab_sv2-ipc:/bitcoin/signet \
      --entrypoint /app/jd_client_sv2 "$JDC_IMAGE" --config /etc/sv2/jdc.toml >/dev/null
    sleep 5
    UP=hb-sv2-jdc; UP_PORT=34265; UP_PUB="$(cat sv2/jdc-test.pub)" ;;
  *) echo "mode: pool, coinbase-only or full-template" >&2; exit 2 ;;
esac

cat > sv2/tproxy.toml <<EOF
# Written by lab/sv2-test-miner.sh: SRI translator_sv2 v0.8.0, test only.
downstream_address = "0.0.0.0"
downstream_port = 34255
max_supported_version = 2
min_supported_version = 2
downstream_extranonce2_size = 4   # hb-miner rolls a 4-byte extranonce2
verify_payout = false
aggregate_channels = true
supported_extensions = [0x0002]
monitoring_address = "0.0.0.0:9092"
monitoring_cache_refresh_secs = 15

[downstream_difficulty_config]
min_individual_miner_hashrate = 1_000_000.0   # hb-miner does ~0.6 MH/s per thread
shares_per_minute = 12.0
enable_vardiff = true
job_keepalive_interval_secs = 60

[[upstreams]]
address = "$UP"
port = $UP_PORT
authority_pubkey = "$UP_PUB"
user_identity = "$IDENTITY"
EOF
chmod 644 sv2/tproxy.toml
docker run -d --name hb-sv2-tproxy --network "$NET" --stop-signal SIGINT \
  -v "$PWD/sv2/tproxy.toml:/etc/sv2/tproxy.toml:ro" \
  --entrypoint /app/translator_sv2 "$TPROXY_IMAGE" --config /etc/sv2/tproxy.toml >/dev/null
sleep 5
docker run -d --name hb-sv2-miner --network "$NET" hashbridge:0.1 \
  hb-miner mine --url hb-sv2-tproxy:34255 --user sv2-test.cpu0 --threads "$THREADS" >/dev/null
echo "mode $MODE: mining for ${SECS}s on ${THREADS} threads as $IDENTITY..."
sleep "$SECS"

echo "--- hb-miner"
docker logs hb-sv2-miner 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | tail -1
echo "--- translator (last lines)"
docker logs hb-sv2-tproxy 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | tail -5
if [ "$MODE" != pool ]; then
  echo "--- JDC (job declaration lines)"
  docker logs hb-sv2-jdc 2>&1 | sed 's/\x1b\[[0-9;]*m//g' \
    | grep -i -E "token|declar|custom|missing|fallback|solo|error|warn" | tail -15 || true
fi
echo "--- sv2-pool monitoring: /api/v1/global"
api /api/v1/global; echo
for id in $(api /api/v1/clients | grep -o '"client_id":[0-9]*' | cut -d: -f2); do
  echo "--- /api/v1/clients/$id/channels"
  api "/api/v1/clients/$id/channels"; echo
done
echo "--- sv2-pool /metrics (shares)"
api /metrics | grep -E '^sv2_client_(shares|blocks)' || true
echo "--- sv2-pool log since $START (shares, jobs, declarations)"
dc logs --no-log-prefix --since "$START" sv2-pool 2>&1 | sed 's/\x1b\[[0-9;]*m//g' \
  | grep -i -E "share|custom|token|declar|channel|error|warn" | tail -20 || true
