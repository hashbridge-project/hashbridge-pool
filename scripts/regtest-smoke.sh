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
# With BDK=1 the hub pays from a BDK wallet of its own instead of Core's, and sweeps
# what it is not owing to a cold address, which the run checks.
# With FRAGMENTED=1 the hub's coinbases pay a wallet of their own, and Core's hub wallet
# holds 2,000 small coins instead, about 1,990 of which the distribution needs: more than
# one transaction spends (amendment 45). The run checks the hub merges them and then pays.
set -euo pipefail
VER="${BITCOIN_VERSION:-28.1}"
BIN="${BIN:-/target/debug}"
ARCH="$(uname -m)"; [ "$ARCH" = "aarch64" ] || ARCH="x86_64"
WORK="$(mktemp -d)"
D="$WORK/btc"; mkdir -p "$D"
cleanup() {
  kill $(jobs -p) 2>/dev/null || true
  [ -n "${CLI:-}" ] || return 0
  $CLI stop >/dev/null 2>&1 || true
  for _ in $(seq 1 100); do $CLI getblockcount >/dev/null 2>&1 || break; sleep 0.2; done
}
trap cleanup EXIT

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
if [ -n "${BDK:-}" ]; then
  "$BIN/hb-hub" new-wallet --chain regtest --out "$WORK/wallet.desc" | tee "$WORK/wallet.txt"
  HUB_ADDR=$(awk '/^First address/ {print $3}' "$WORK/wallet.txt")
  COLD_ADDR=$($CLI -rpcwallet=miner getnewaddress "" bech32)
elif [ -n "${FRAGMENTED:-}" ]; then
  $CLI createwallet fees >/dev/null
  HUB_ADDR=$($CLI -rpcwallet=fees getnewaddress "" bech32)
else
  HUB_ADDR=$($CLI -rpcwallet=hub getnewaddress "" bech32)
fi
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
if [ -n "${BDK:-}" ]; then
  # Into its [wallet] table. The sweep keeps little, so a small coinbase reaches it.
  sed -i "/^\[wallet\]/a descriptor_file = \"$WORK/wallet.desc\"\nstate_file = \"$WORK/wallet.db\"\nbirth_height = $START\nfallback_fee_sat_vb = 2.0\ncold_sweep_address = \"$COLD_ADDR\"\ncold_sweep_min_sats = 100000\ncold_keep_sats = 100000" "$WORK/hub.toml"
fi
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
if [ -n "${FRAGMENTED:-}" ]; then
  # 99.5% of the hub's coinbases, in 2,000 coins to as many addresses of its wallet: the
  # ledger owes 99% of them, about 1,990 coins, and a transaction spends about 1,465.
  python3 - <<'PY'
import base64, json, sys, urllib.request
def rpc(body, wallet):
    req = urllib.request.Request(
        f"http://127.0.0.1:18443/wallet/{wallet}", data=json.dumps(body).encode(),
        headers={"Authorization": "Basic " + base64.b64encode(b"hb:hb").decode()})
    return json.load(urllib.request.urlopen(req))
def call(method, params, wallet):
    r = rpc({"jsonrpc": "1.0", "id": 0, "method": method, "params": params}, wallet)
    if r.get("error"):
        sys.exit(f"{method}: {r['error']}")
    return r["result"]
mined = call("getbalances", [], "fees")["mine"]["trusted"]
n = 2000
batch = [{"jsonrpc": "1.0", "id": i, "method": "getnewaddress", "params": ["", "bech32"]} for i in range(n)]
addresses = [r["result"] for r in rpc(batch, "hub")]
each = int(mined * 0.995 / n * 1e8) / 1e8
call("sendmany", ["", {a: each for a in addresses}], "fees")
print(f"hub wallet funded with {n} coins of {each:.8f} BTC, from {mined:.8f} BTC of hub coinbases")
PY
  $CLI generatetoaddress 1 "$($CLI -rpcwallet=miner getnewaddress)" >/dev/null   # confirm them
  # At that block Core refuses the distribution as too heavy, and the hub merges coins.
  for _ in $(seq 1 60); do
    MERGES=$(curl -s http://127.0.0.1:8080/metrics | awk '/^hb_consolidations_total/ {print $2}')
    [ "${MERGES:-0}" -gt 0 ] && break; sleep 1
  done
  echo "coin merges sent: ${MERGES:-0}"
  [ "${MERGES:-0}" -gt 0 ] || { grep -iE "distribution|merg|alert|warn" "$WORK/hub.log" | tail -20; echo "no merge"; exit 1; }
  curl -s http://127.0.0.1:8080/health | python3 -c 'import json, sys; print("held up:", json.load(sys.stdin)["distribution"])'
  $CLI getrawmempool | python3 -c 'import json, sys; sys.exit(len(json.load(sys.stdin)) == 0)' \
    || { echo "no merge in the mempool"; exit 1; }
  $CLI generatetoaddress 1 "$($CLI -rpcwallet=miner getnewaddress)" >/dev/null   # confirm the merges
fi
for _ in $(seq 1 60); do
  R=$($CLI -rpcwallet=miner getreceivedbyaddress "$MINER_ADDR" 0)
  [ "$R" != "0.00000000" ] && break; sleep 1
done
echo "miner received (unconfirmed ok): $R BTC"
if [ -n "${BDK:-}" ]; then
  # The wallet looks every 30 seconds. Its sweep follows its distribution.
  for _ in $(seq 1 90); do
    C=$($CLI -rpcwallet=miner getreceivedbyaddress "$COLD_ADDR" 0)
    [ "$C" != "0.00000000" ] && break; sleep 1
  done
  echo "cold address received (unconfirmed ok): $C BTC"
  [ "$C" != "0.00000000" ] || { grep -iE "wallet|sweep|distribution|alert|warn" "$WORK/hub.log" | tail -20; echo "no sweep"; exit 1; }
  W=$($CLI -rpcwallet=hub getbalance 2>/dev/null || echo 0)
  [ "$W" = "0.00000000" ] || { echo "Core's hub wallet moved: $W"; exit 1; }
fi
[ "$R" != "0.00000000" ] || [ -n "${CHEAT:-}" ] || { grep -iE "distribution|alert|warn" "$WORK/hub.log" | tail -20; exit 1; }
curl -s http://127.0.0.1:8080/health
echo

# Audit the hub from the chain alone: its coinbase commitments and the payouts.
sleep 3
$CLI generatetoaddress 1 "$($CLI -rpcwallet=miner getnewaddress)" >/dev/null   # confirm the distributions
if [ -z "${BDK:-}" ]; then
  # Signed by Core's wallet and sent by the hub, each distribution is that wallet's own.
  TXIDS=$($CLI -rpcwallet=miner listreceivedbyaddress 0 false false "$MINER_ADDR" \
    | python3 -c 'import json, sys; print(*[t for a in json.load(sys.stdin) for t in a["txids"]])')
  [ -n "$TXIDS" ] || { echo "the miner received no distribution"; exit 1; }
  for T in $TXIDS; do
    $CLI -rpcwallet=hub gettransaction "$T" \
      | python3 -c 'import json, sys; t = json.load(sys.stdin); sys.exit(t["amount"] >= 0 or t["confirmations"] < 1)' \
      || { echo "distribution $T is not a confirmed send of Core's hub wallet"; exit 1; }
    echo "distribution $T: a confirmed send of Core's hub wallet"
    if [ -n "${FRAGMENTED:-}" ]; then
      $CLI -rpcwallet=hub gettransaction "$T" false true \
        | python3 -c 'import json, sys; print("  spending", len(json.load(sys.stdin)["decoded"]["vin"]), "coins")'
    fi
  done
fi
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
