#!/usr/bin/env bash
# Standalone hub against a real Bitcoin Core regtest node:
#   bitcoind (regtest) -> hb-hub -> hb-miner init + mine -> blocks accepted by Core
#   -> 100 blocks to maturity -> mode A distribution via the hub's bitcoind wallet.
#
# Downloads Bitcoin Core from bitcoincore.org and checks it against SHA256SUMS.
# Intended for the project server or the dev container:
#   docker run --rm -v "$PWD":/work -v hb-target:/target -w /work hashbridge-dev:1.88 \
#     bash -c 'cargo build --bins && scripts/regtest-smoke.sh'
# With CHEAT=<flag> EXPECT_RULE=<n> (e.g. CHEAT=underpay EXPECT_RULE=5) the hub runs
# that harness cheat and the run passes only if the auditor catches it by rule n.
set -euo pipefail
VER="${BITCOIN_VERSION:-28.1}"
BIN="${BIN:-/target/debug}"
ARCH="$(uname -m)"; [ "$ARCH" = "aarch64" ] || ARCH="x86_64"
WORK="$(mktemp -d)"
D="$WORK/btc"; mkdir -p "$D"
trap 'kill $(jobs -p) 2>/dev/null || true; [ -x "$CLI" ] && $CLI stop >/dev/null 2>&1 || true' EXIT

if [ -z "${BITCOIN_BIN:-}" ]; then
  cd "$WORK"
  TARBALL="bitcoin-$VER-$ARCH-linux-gnu.tar.gz"
  curl -fsSLO "https://bitcoincore.org/bin/bitcoin-core-$VER/$TARBALL"
  curl -fsSLO "https://bitcoincore.org/bin/bitcoin-core-$VER/SHA256SUMS"
  grep " $TARBALL\$" SHA256SUMS | sha256sum -c -
  tar xzf "$TARBALL"
  BITCOIN_BIN="$WORK/bitcoin-$VER/bin"
  cd - >/dev/null
fi
CLI="$BITCOIN_BIN/bitcoin-cli -regtest -datadir=$D -rpcuser=hb -rpcpassword=hb"

"$BITCOIN_BIN/bitcoind" -regtest -daemon -datadir="$D" -rpcuser=hb -rpcpassword=hb -fallbackfee=0.0001 -txindex=0
for _ in $(seq 1 300); do $CLI getblockcount >/dev/null 2>&1 && break; sleep 0.2; done
$CLI getblockcount >/dev/null || { echo "bitcoind did not start" >&2; exit 1; }
$CLI createwallet hub >/dev/null
$CLI createwallet miner >/dev/null
HUB_ADDR=$($CLI -rpcwallet=hub getnewaddress "" bech32)
MINER_ADDR=$($CLI -rpcwallet=miner getnewaddress "" bech32)
$CLI generatetoaddress 101 "$($CLI -rpcwallet=miner getnewaddress)" >/dev/null   # leave IBD
START=$($CLI getblockcount)

head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$WORK/hub.nsec"
cat > "$WORK/hub.toml" <<EOF
[network]
chain = "regtest"
[bitcoind]
rpc_url = "http://127.0.0.1:18443"
rpc_user = "hb"
rpc_password = "hb"
wallet = "hub"
template_refresh_secs = 5
tip_poll_ms = 250
[identity]
hub_nsec_file = "$WORK/hub.nsec"
payout_address = "$HUB_ADDR"
fee_bps = 100
donation_bps = 0
[[stratum]]
listen = "127.0.0.1:3333"
start_difficulty = 0.0000152587890625
min_difficulty = 0.0000152587890625
max_difficulty = 0.0000152587890625
[wallet]
distribution_interval_days = 0.0
distribution_min_sats = 1000
coinbase_maturity = 100
[api]
listen = "127.0.0.1:8080"
rate_limit_rps = 0
[storage]
db_path = "$WORK/hub.sqlite"
EOF
[ -z "${CHEAT:-}" ] || printf '[cheats]\n%s = true\n' "$CHEAT" >> "$WORK/hub.toml"
"$BIN/hb-hub" --config "$WORK/hub.toml" config-check | tail -2
"$BIN/hb-hub" --config "$WORK/hub.toml" run > "$WORK/hub.log" 2>&1 &
for _ in $(seq 1 50); do curl -sf http://127.0.0.1:8080/health >/dev/null 2>&1 && break; sleep 0.2; done

"$BIN/hb-miner" init --hub-api http://127.0.0.1:8080 --payout-address "$MINER_ADDR" \
  --donation-bps 0 --key-file "$WORK/miner.nsec" --worker cpu0 | tee "$WORK/init.txt" | sed -n '1,8p'
NPUB=$(grep '^Your npub' "$WORK/init.txt" | awk '{print $3}')
timeout 20 "$BIN/hb-miner" mine --url 127.0.0.1:3333 --user "$NPUB.cpu0" --threads 1 > "$WORK/miner.log" 2>&1 || true

FOUND=$(( $($CLI getblockcount) - START ))
echo "blocks found by the hub and accepted by Bitcoin Core: $FOUND"
[ "$FOUND" -gt 0 ] || { tail -30 "$WORK/hub.log"; exit 1; }
TIP=$($CLI getbestblockhash)
$CLI getblock "$TIP" 2 | grep -q '6a2448425231' && echo "coinbase carries the HBR1 ledger commitment"

$CLI generatetoaddress 101 "$($CLI -rpcwallet=miner getnewaddress)" >/dev/null   # mature the hub's coinbases
for _ in $(seq 1 60); do
  R=$($CLI -rpcwallet=miner getreceivedbyaddress "$MINER_ADDR" 0)
  [ "$R" != "0.00000000" ] && break; sleep 1
done
echo "miner received (unconfirmed ok): $R BTC"
[ "$R" != "0.00000000" ] || [ -n "${CHEAT:-}" ] || { grep -iE "distribution|alert|warn" "$WORK/hub.log" | tail -20; exit 1; }
curl -s http://127.0.0.1:8080/health
echo

# Audit the hub from the chain alone: its coinbase commitments and the payouts.
sleep 3
$CLI generatetoaddress 1 "$($CLI -rpcwallet=miner getnewaddress)" >/dev/null   # confirm the distributions
HUB_NPUB=$(curl -s http://127.0.0.1:8080/hub | grep -o '"npub":"npub1[^"]*"' | head -1 | cut -d'"' -f4)
cat > "$WORK/auditor.toml" <<EOF
[miner]
npub = "$NPUB"
nsec_file = "$WORK/miner.nsec"
payout_address = "$MINER_ADDR"
donation_bps = 0
chain = "regtest"
[hub]
api_base = "http://127.0.0.1:8080"
hub_npub = "$HUB_NPUB"
[sources.bitcoind]
rpc_url = "http://127.0.0.1:18443"
rpc_user = "hb"
rpc_password = "hb"
from_height = $START
[rules]
grace_blocks = 0
EOF
set +e
"$BIN/auditor" --config "$WORK/auditor.toml" run > "$WORK/audit.txt"
RC=$?
set -e
cat "$WORK/audit.txt"
if [ -n "${CHEAT:-}" ]; then
  [ "$RC" -eq 2 ] && grep -q "rule ${EXPECT_RULE:?}: fail" "$WORK/audit.txt" \
    || { echo "cheat $CHEAT was not caught by rule $EXPECT_RULE"; exit 1; }
  echo "REGTEST CHEAT $CHEAT CAUGHT BY RULE $EXPECT_RULE"
  exit 0
fi
[ "$RC" -eq 0 ] || exit 1
grep -q "rule 3: pass" "$WORK/audit.txt" && grep -q "rule 5: pass" "$WORK/audit.txt" \
  || { echo "audit did not check rules 3 and 5"; exit 1; }
echo "REGTEST SMOKE OK"
