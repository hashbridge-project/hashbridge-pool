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
# With RBF=1 (alone or with BDK=1) the hub bumps a payment one block has left out
# (rbf_after_blocks = 1, amendment 47): the run holds its distribution out of the next block
# (prioritisetransaction, as a fee spike would), checks the hub replaces it (BIP-125,
# hb_rbf_bumps_total) and a block takes the replacement, and the audit still passes. Only a
# leaf is replaced (a payment spending another's change is bumped in its place), so the run
# holds the leaves alone, and with BDK=1 it sets no cold sweep, which would spend the
# distribution's change; BDK=1 without RBF=1 checks the sweep.
# With MINT=1 the hub mints eHash (mode B, amendment 54, HB_EXPERIMENTAL_EHASH=1): the
# miner binds mode B, mints its whole balance into a wallet once the blocks mature, redeems
# it to another address of its own, which the hub's next distribution pays, and the audit
# passes rules 5 and 12 with the wallet file.
set -euo pipefail
VER="${BITCOIN_VERSION:-31.2}"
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
# Where the distributions land: the miner's address, or with MINT=1 its redemption's.
PAY_ADDR="$MINER_ADDR"
[ -z "${MINT:-}" ] || PAY_ADDR=$($CLI -rpcwallet=miner getnewaddress "" bech32)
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
  sed -i "/^\[wallet\]/a descriptor_file = \"$WORK/wallet.desc\"\nstate_file = \"$WORK/wallet.db\"\nbirth_height = $START\nfallback_fee_sat_vb = 2.0" "$WORK/hub.toml"
  [ -n "${RBF:-}" ] || sed -i "/^fallback_fee_sat_vb/a cold_sweep_address = \"$COLD_ADDR\"\ncold_sweep_min_sats = 100000\ncold_keep_sats = 100000" "$WORK/hub.toml"
fi
[ -z "${RBF:-}" ] || sed -i "/^\[wallet\]/a rbf_after_blocks = 1" "$WORK/hub.toml"
MODE=a
if [ -n "${MINT:-}" ]; then
  MODE=b
  (umask 077; { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; echo; } > "$WORK/ehash.seed")
  # A regtest block pays 50 BTC: no cap short of all the money.
  printf '[ehash]\nenabled = true\nseed_file = "%s"\nhold_days = 7.0\nmax_outstanding_sats = 2100000000000000\n' \
    "$WORK/ehash.seed" >> "$WORK/hub.toml"
  sed -i '/^\[api\]/a public_base_url = "http://127.0.0.1:8080"' "$WORK/hub.toml"
  export HB_EXPERIMENTAL_EHASH=1
fi
"$BIN/hb-hub" --config "$WORK/hub.toml" config-check | tail -2
"$BIN/hb-hub" --config "$WORK/hub.toml" run > "$WORK/hub.log" 2>&1 &
for _ in $(seq 1 50); do curl -sf http://127.0.0.1:8080/health >/dev/null 2>&1 && break; sleep 0.2; done

# The hub pays nothing before its wallet's payment anchor is six blocks deep (B9, amendment 62).
# It makes that from the first coin the wallet has: a small one, sent it before anything is owed.
FUND_ADDR="$HUB_ADDR"
[ -z "${FRAGMENTED:-}" ] || FUND_ADDR=$($CLI -rpcwallet=hub getnewaddress "" bech32)
$CLI -rpcwallet=miner sendtoaddress "$FUND_ADDR" 0.001 >/dev/null
$CLI generatetoaddress 1 "$($CLI -rpcwallet=miner getnewaddress)" >/dev/null
ANCHOR=None
for i in $(seq 1 240); do
  ANCHOR=$(curl -s http://127.0.0.1:8080/health | python3 -c 'import json, sys; print(json.load(sys.stdin)["payments"]["anchor"])' 2>/dev/null || echo None)
  [ "$ANCHOR" = None ] || break
  if [ "$($CLI getrawmempool | python3 -c 'import json, sys; print(len(json.load(sys.stdin)))')" -gt 0 ]; then
    $CLI generatetoaddress 6 "$($CLI -rpcwallet=miner getnewaddress)" >/dev/null
  elif [ $((i % 35)) = 0 ]; then
    # The BDK wallet looks every 30 seconds, and only at a new block.
    $CLI generatetoaddress 1 "$($CLI -rpcwallet=miner getnewaddress)" >/dev/null
  fi
  sleep 1
done
[ "$ANCHOR" != None ] || { curl -s http://127.0.0.1:8080/health; tail -20 "$WORK/hub.log"; echo "no payment anchor"; exit 1; }
echo "payment anchor: $ANCHOR"
MINED_FROM=$($CLI getblockcount)

"$BIN/hb-miner" init --hub-api http://127.0.0.1:8080 --payout-address "$MINER_ADDR" \
  --donation-bps 0 --key-file "$WORK/miner.nsec" --worker cpu0 --mode "$MODE" | tee "$WORK/init.txt" | sed -n '1,8p'
NPUB=$(grep '^Your npub' "$WORK/init.txt" | awk '{print $3}')
timeout 20 "$BIN/hb-miner" mine --url 127.0.0.1:3333 --user "$NPUB.cpu0" --threads 1 > "$WORK/miner.log" 2>&1 || true

FOUND=$(( $($CLI getblockcount) - MINED_FROM ))
echo "blocks found by the hub and accepted by Bitcoin Core: $FOUND"
[ "$FOUND" -gt 0 ] || { tail -30 "$WORK/hub.log"; exit 1; }
TIP=$($CLI getbestblockhash)
$CLI getblock "$TIP" 2 | grep -q '6a2448425231' && echo "coinbase carries the HBR1 ledger commitment"

if [ -n "${RBF:-}" ]; then
  # Mature the hub's coinbases, the last two blocks empty: whatever the hub pays as the last
  # of them matures waits in the mempool for the RBF check, not taken by the next block.
  $CLI generatetoaddress 99 "$($CLI -rpcwallet=miner getnewaddress)" >/dev/null
  for _ in 1 2; do $CLI generateblock "$($CLI -rpcwallet=miner getnewaddress)" '[]' >/dev/null; done
else
  $CLI generatetoaddress 101 "$($CLI -rpcwallet=miner getnewaddress)" >/dev/null   # mature the hub's coinbases
fi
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
  # At that block Core refuses the distribution as too heavy, and the hub merges coins. Its
  # wallet first writes 2,000 coins twice, unconfirmed and confirmed, and answers nothing until
  # then: on a slow disk about 30 s on Bitcoin Core 28.1 and 70 s on 31.2.
  for _ in $(seq 1 240); do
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
if [ -n "${MINT:-}" ]; then
  WANT_H=$($CLI getblockcount)
  for _ in $(seq 1 80); do
    GOT_H=$(curl -s http://127.0.0.1:8080/health | python3 -c 'import json,sys; print(json.load(sys.stdin)["bitcoind"]["height"])' 2>/dev/null || echo 0)
    [ "$GOT_H" -ge "$WANT_H" ] && break
    sleep 0.25
  done
  # The balance is the miner's to mint (the hub holds it seven days): all of it, once the
  # hub has read the matured blocks, then redeemed on chain.
  EW="$WORK/ehash.json"
  for _ in $(seq 1 60); do
    "$BIN/hb-miner" ehash-mint --hub-api http://127.0.0.1:8080 --key-file "$WORK/miner.nsec" \
      --wallet "$EW" --all > "$WORK/mint.txt" 2>&1 && break
    sleep 1
  done
  cat "$WORK/mint.txt"
  "$BIN/hb-miner" ehash-balance --wallet "$EW" --offline | tail -3
  "$BIN/hb-miner" ehash-redeem --wallet "$EW" --address "$PAY_ADDR" | tee "$WORK/redeem.txt"
fi
for _ in $(seq 1 60); do
  R=$($CLI -rpcwallet=miner getreceivedbyaddress "$PAY_ADDR" 0)
  [ "$R" != "0.00000000" ] && break; sleep 1
done
echo "miner received (unconfirmed ok): $R BTC"
if [ -n "${BDK:-}" ] && [ -z "${RBF:-}" ]; then
  # Confirm the distribution so its change is spendable by the sweep (`wallet::cycle`
  # holds sweeps while `unconfirmed_wallet_txs` is non-empty).
  $CLI generatetoaddress 1 "$($CLI -rpcwallet=miner getnewaddress)" >/dev/null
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
if [ -n "${RBF:-}" ]; then
  # Coinbases matured block by block above, and the hub pays (and, a block having passed,
  # bumps) as it reads them: let it finish before choosing what to hold back. The mempool's
  # txids unchanged for 35 seconds, longer than the BDK wallet's 30-second look.
  last="" still=0
  for _ in $(seq 1 180); do
    n=$($CLI getrawmempool | python3 -c 'import json, sys; print(",".join(sorted(json.load(sys.stdin))))')
    if [ "$n" = "$last" ]; then still=$((still + 1)); else still=0; last=$n; fi
    [ "$still" -ge 35 ] && break
    sleep 1
  done
  # The distributions to the miner in the mempool that nothing there spends: the hub
  # replaces only a leaf (one paying from another's change is bumped instead, lifting both).
  # Core's block template leaves out a transaction it is told to treat as paying 1 BTC less:
  # one block passes them by, and takes their parents.
  leaves() {
    local t
    for t in $($CLI -rpcwallet=miner listreceivedbyaddress 0 false false "$MINER_ADDR" \
      | python3 -c 'import json, sys; print(*sorted({t for a in json.load(sys.stdin) for t in a["txids"]}))'); do
      $CLI getmempoolentry "$t" 2>/dev/null \
        | python3 -c 'import json, sys; sys.exit(json.load(sys.stdin)["descendantcount"] != 1)' 2>/dev/null \
        && echo "$t"
    done
    return 0
  }
  rbf_bumps() { curl -s http://127.0.0.1:8080/metrics | awk '/^hb_rbf_bumps_total/ {print $2}'; }
  STALLED=$(leaves)
  if [ -z "$STALLED" ]; then
    echo "no distribution to the miner is a leaf in the mempool to hold back:"
    for T in $($CLI -rpcwallet=miner listreceivedbyaddress 0 false false "$MINER_ADDR" \
      | python3 -c 'import json, sys; print(*sorted({t for a in json.load(sys.stdin) for t in a["txids"]}))'); do
      echo "  $T: $($CLI getmempoolentry "$T" 2>/dev/null | python3 -c 'import json, sys; e = json.load(sys.stdin); print("descendants", e["descendantcount"], "ancestors", e["ancestorcount"])' 2>/dev/null || echo "not in the mempool")"
    done
    grep -iE "distribution|bump|sweep" "$WORK/hub.log" | tail -15
    exit 1
  fi
  for T in $STALLED; do $CLI prioritisetransaction "$T" 0 -100000000 >/dev/null; done
  BUMPS0=$(rbf_bumps)
  $CLI generatetoaddress 1 "$($CLI -rpcwallet=miner getnewaddress)" >/dev/null
  for T in $STALLED; do
    $CLI getmempoolentry "$T" >/dev/null 2>&1 || { echo "distribution $T was not held back"; exit 1; }
  done
  echo "held $(echo $STALLED | wc -w) distribution(s) out of block $($CLI getblockcount)"
  # Core's wallet path bumps at the next tip it reads, the BDK wallet when it next looks
  # (every 30 seconds). Each held one leaves the mempool, replaced.
  for _ in $(seq 1 120); do
    B=$(rbf_bumps); LEFT=""
    for T in $STALLED; do if $CLI getmempoolentry "$T" >/dev/null 2>&1; then LEFT="$LEFT $T"; fi; done
    [ "${B:-0}" -gt "${BUMPS0:-0}" ] && [ -z "$LEFT" ] && break
    sleep 1
  done
  echo "fee bumps: ${BUMPS0:-0} -> ${B:-0}"
  [ "${B:-0}" -gt "${BUMPS0:-0}" ] && [ -z "$LEFT" ] \
    || { grep -iE "bump|replac|distribution|alert|warn" "$WORK/hub.log" | tail -20; echo "not replaced:$LEFT"; exit 1; }
  $CLI generatetoaddress 1 "$($CLI -rpcwallet=miner getnewaddress)" >/dev/null   # takes the bumps
  for T in $STALLED; do
    C=$($CLI -rpcwallet=miner gettransaction "$T" | python3 -c 'import json, sys; print(json.load(sys.stdin)["confirmations"])')
    [ "$C" -lt 0 ] || { echo "the held distribution $T has $C confirmations, not replaced"; exit 1; }
    echo "distribution $T: replaced by its fee bump, which a block took"
  done
  R=$($CLI -rpcwallet=miner getreceivedbyaddress "$MINER_ADDR" 1)
  [ "$R" != "0.00000000" ] || { echo "the miner holds no confirmed payment after the bump"; exit 1; }
  echo "replaced by a fee bump and confirmed: the miner received $R BTC"
fi
curl -s http://127.0.0.1:8080/health
echo

# Audit the hub from the chain alone: its coinbase commitments and the payouts.
# Under single-round-in-flight (amendment 47), coinbases that matured while an
# earlier round was in the mempool are signed only after a block confirms that
# round (next tip poll on Core; <=30s wallet sync on BDK). Drain rounds until
# no new transaction enters the mempool after confirmation.
WAIT_ROUND=3
[ -z "${BDK:-}" ] || WAIT_ROUND=35
for _ in $(seq 1 10); do
  sleep "$WAIT_ROUND"
  if [ "$($CLI getrawmempool | python3 -c 'import json, sys; print(len(json.load(sys.stdin)))')" -eq 0 ]; then
    break
  fi
  $CLI generatetoaddress 1 "$($CLI -rpcwallet=miner getnewaddress)" >/dev/null
done
$CLI generatetoaddress 1 "$($CLI -rpcwallet=miner getnewaddress)" >/dev/null   # confirm any race-edge send
if [ -z "${BDK:-}" ]; then
  # Signed by Core's wallet and sent by the hub, each distribution is that wallet's own.
  TXIDS=$($CLI -rpcwallet=miner listreceivedbyaddress 0 false false "$PAY_ADDR" \
    | python3 -c 'import json, sys; print(*[t for a in json.load(sys.stdin) for t in a["txids"]])')
  [ -n "$TXIDS" ] || { echo "the miner received no distribution"; exit 1; }
  for T in $TXIDS; do
    if [ -n "${RBF:-}" ] && [ "$($CLI -rpcwallet=hub gettransaction "$T" | python3 -c 'import json, sys; print(json.load(sys.stdin)["confirmations"])')" -lt 0 ]; then
      echo "distribution $T: replaced by its fee bump"
      continue
    fi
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
if [ -n "${MINT:-}" ]; then
  # The redemption's txid, from the hub; rule 12(d) reads the wallet, and rule 5 counts
  # the minted eHash at once rather than after the hold.
  "$BIN/hb-miner" ehash-restore --wallet "$EW" | tail -3
  python3 -c 'import json, sys; w = json.load(open(sys.argv[1])); sys.exit(not all(r.get("txid") for r in w["redemptions"]) or not w["redemptions"])' "$EW" \
    || { echo "the redemption has no txid after ehash-restore"; exit 1; }
  sed -i "/^chain = \"regtest\"/a ehash_wallet_file = \"$EW\"" "$WORK/auditor.toml"
  echo "max_ehash_hold_days = 0.0" >> "$WORK/auditor.toml"
fi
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
[ -z "${RBF:-}" ] || echo "REGTEST RBF OK: a held distribution was bumped, confirmed and audited"
if [ -n "${MINT:-}" ]; then
  grep -q "rule 12: pass" "$WORK/audit.txt" || { echo "audit did not pass rule 12"; exit 1; }
  echo "REGTEST MINT OK: minted, redeemed on chain and audited by rule 12"
fi
echo "REGTEST SMOKE OK"
