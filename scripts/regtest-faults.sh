#!/usr/bin/env bash
# E5: Real Bitcoin Core 31.2 regtest fault matrix for HashBridge Hub.
#
# Runs these fault scenarios against a real `bitcoind` (regtest), `hb-hub`,
# `hb-miner`, and `auditor`:
#   1. Reorg of a paying block (`invalidateblock`, with `-walletbroadcast=0`)
#   2. Replaced payment (external non-paying double-spend conflicting a pending distribution; B10/Q2):
#      payments freeze (B9), and are opened by `hb-hub reconcile`
#   3. Mempool eviction (restart bitcoind with `-persistmempool=0 -walletbroadcast=0` while tx unconfirmed)
#   4. Restore from SQLite backup (`.backup` -> wipe -> restore -> continue & audit)
#   5. External operator `bumpfee` (paying replacement: frozen, adopted, no double-pay; Q2)
#   6. B9's matrix, for each of Bitcoin Core's wallet, the hub's own (BDK) and a watch-only one
#      whose PSBTs are signed apart (`psbt_dir`): the database restored from before a payment
#      that is in the mempool; from before one evicted from it, the wallet's state lost too; from
#      before one whose signed copy another holds and mines; from before a fee bump; and a
#      one-block reorg of a payment. The miner is paid what it is due once, or payments freeze.
#
# SCENARIOS picks some: "reorg replaced eviction restore bumpfee core bdk psbt" (default all).
#
# Usage (inside hashbridge-dev:1.88 after `cargo build --bins`):
#   BITCOIN_BIN=/path/to/bitcoin/bin scripts/regtest-faults.sh
#
# What cannot be run here without a production FPPS pool:
#   - Live third-party FPPS pool statement/payout settlement and real SV2/SV1 pool
#     outage/failback behavior under real upstream pool operators.
#   - Real Bitcoin mainnet/testnet4 mempool fee-market competition.
set -euo pipefail

BIN="${BIN:-/target/debug}"
[ -x "$BIN/hb-hub" ] || { echo "missing $BIN/hb-hub (run cargo build --bins first)" >&2; exit 1; }
[ -x "$BIN/hb-miner" ] || { echo "missing $BIN/hb-miner" >&2; exit 1; }
[ -x "$BIN/auditor" ] || { echo "missing $BIN/auditor" >&2; exit 1; }

if [ -z "${BITCOIN_BIN:-}" ]; then
  if command -v bitcoind >/dev/null 2>&1; then
    BITCOIN_BIN="$(dirname "$(command -v bitcoind)")"
  else
    echo "set BITCOIN_BIN to a directory containing bitcoind and bitcoin-cli" >&2
    exit 1
  fi
fi

SCENARIOS="${SCENARIOS:-reorg replaced eviction restore bumpfee core bdk psbt}"
wanted() { case " $SCENARIOS " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }

ROOT="$(mktemp -d)"
ACTIVE_CLI=""
ACTIVE_HUB_PID=""

stop_env() {
  if [ -n "$ACTIVE_HUB_PID" ]; then
    kill "$ACTIVE_HUB_PID" 2>/dev/null || true
    wait "$ACTIVE_HUB_PID" 2>/dev/null || true
    ACTIVE_HUB_PID=""
  fi
  if [ -n "$ACTIVE_CLI" ]; then
    $ACTIVE_CLI stop >/dev/null 2>&1 || true
    for _ in $(seq 1 100); do $ACTIVE_CLI getblockcount >/dev/null 2>&1 || break; sleep 0.2; done
    ACTIVE_CLI=""
  fi
}
# What the hub said, if the run fails.
failed() { [ "$1" -eq 0 ] || [ ! -e "${W:-}/hub.log" ] || tail -${HUB_LOG_LINES:-60} "$W/hub.log"; }
trap 'failed $?; stop_env; rm -rf "$ROOT" 2>/dev/null || true' EXIT

start_env() {
  local name="$1"
  local extra_btc_args="${2:-}"
  # core, bdk or psbt: which wallet the hub pays from.
  WALLET="${3:-core}"
  stop_env
  W="$ROOT/$name"
  D="$W/btc"
  # $D names a payment further down.
  D_DIR="$D"
  mkdir -p "$D"
  CLI="$BITCOIN_BIN/bitcoin-cli -regtest -datadir=$D -rpcuser=hb -rpcpassword=hb"
  ACTIVE_CLI="$CLI"
  # shellcheck disable=SC2086
  "$BITCOIN_BIN/bitcoind" -regtest -daemon -datadir="$D" -rpcuser=hb -rpcpassword=hb \
    -fallbackfee=0.0001 -txindex=0 $extra_btc_args
  for _ in $(seq 1 300); do $CLI getblockcount >/dev/null 2>&1 && break; sleep 0.2; done
  $CLI getblockcount >/dev/null || { echo "[$name] bitcoind did not start" >&2; exit 1; }
  $CLI createwallet hub >/dev/null
  $CLI createwallet miner >/dev/null
  if [ "$WALLET" = core ]; then
    HUB_ADDR=$($CLI -rpcwallet=hub getnewaddress "" bech32)
  else
    "$BIN/hb-hub" new-wallet --chain regtest --out "$W/wallet.desc" \
      --watch-only-out "$W/wallet.pub" > "$W/wallet.txt"
    HUB_ADDR=$(awk '/^First address/ {print $3}' "$W/wallet.txt")
  fi
  MINER_ADDR=$($CLI -rpcwallet=miner getnewaddress "" bech32)
  OTHER_ADDR=$($CLI -rpcwallet=miner getnewaddress "" bech32)
  # A whole coinbase of the hub's own: a payment made twice would find the coins for it.
  $CLI generatetoaddress 1 "$HUB_ADDR" >/dev/null
  $CLI generatetoaddress 101 "$OTHER_ADDR" >/dev/null
  START_HEIGHT=$($CLI getblockcount)

  head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$W/hub.nsec"
  cat > "$W/hub.toml" <<EOF
[network]
chain = "regtest"
[bitcoind]
rpc_url = "http://127.0.0.1:18443"
rpc_user = "hb"
rpc_password = "hb"
wallet = "hub"
template_refresh_secs = 2
tip_poll_ms = 200
[identity]
hub_nsec_file = "$W/hub.nsec"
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
rbf_after_blocks = 0
[api]
listen = "127.0.0.1:8080"
rate_limit_rps = 0
[storage]
db_path = "$W/hub.sqlite"
EOF
  case "$WALLET" in
    bdk) wallet_keys "descriptor_file = \"$W/wallet.desc\"" ;;
    psbt)
      mkdir -p "$W/psbt"
      wallet_keys "descriptor_file = \"$W/wallet.pub\"\npsbt_dir = \"$W/psbt\"" ;;
  esac
  start_hub
  bootstrap_anchor

  "$BIN/hb-miner" init --hub-api http://127.0.0.1:8080 --payout-address "$MINER_ADDR" \
    --donation-bps 0 --key-file "$W/miner.nsec" --worker cpu0 --mode a > "$W/init.txt"
  NPUB=$(grep '^Your npub' "$W/init.txt" | awk '{print $3}')
  HUB_NPUB=$(curl -sf http://127.0.0.1:8080/hub | grep -o '"npub":"npub1[^"]*"' | head -1 | cut -d'"' -f4)

  cat > "$W/auditor.toml" <<EOF
[miner]
npub = "$NPUB"
nsec_file = "$W/miner.nsec"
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
from_height = $START_HEIGHT
[rules]
grace_blocks = 0
EOF
}

# The `[wallet]` keys of a wallet of the hub's own.
wallet_keys() {
  sed -i "/^\[wallet\]/a $1\nstate_file = \"$W/wallet.db\"\nbirth_height = 0\nfallback_fee_sat_vb = 2.0" "$W/hub.toml"
}

start_hub() {
  "$BIN/hb-hub" --config "$W/hub.toml" run >> "$W/hub.log" 2>&1 &
  ACTIVE_HUB_PID=$!
  for _ in $(seq 1 150); do curl -sf http://127.0.0.1:8080/health >/dev/null 2>&1 && return 0; sleep 0.2; done
  fail "the hub did not start"
}

stop_hub() {
  kill "$ACTIVE_HUB_PID" 2>/dev/null || true
  wait "$ACTIVE_HUB_PID" 2>/dev/null || true
  ACTIVE_HUB_PID=""
}

fail() {
  echo "FAIL: $1" >&2
  curl -s http://127.0.0.1:8080/health >&2 || true
  echo >&2
  exit 1
}

# A field of /health's "payments": anchor, payments_frozen, ...
payments() {
  curl -s http://127.0.0.1:8080/health \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["payments"][sys.argv[1]])' "$1" 2>/dev/null || echo unknown
}

mempool() { $CLI getrawmempool | python3 -c 'import json,sys; print(*json.load(sys.stdin))'; }

# The external signer of a watch-only hub: whatever waits in psbt_dir, signed.
sign_waiting() {
  [ "$WALLET" = psbt ] || return 0
  local f
  for f in "$W"/psbt/*.psbt; do
    case "$f" in *.signed.psbt | *'*'*) continue ;; esac
    [ -e "${f%.psbt}.signed.psbt" ] || [ ! -e "$f" ] \
      || "$BIN/hb-hub" sign-psbt --wallet "$W/wallet.desc" --in "$f" --out "${f%.psbt}.signed.psbt" >/dev/null 2>&1 || true
  done
}

# The hub pays nothing before its wallet's payment anchor is six blocks deep.
bootstrap_anchor() {
  local i
  for i in $(seq 1 300); do
    sign_waiting
    case "$(payments anchor)" in None | unknown) ;; *) return 0 ;; esac
    if [ -n "$(mempool)" ]; then
      $CLI generatetoaddress 6 "$OTHER_ADDR" >/dev/null
    elif [ $((i % 35)) = 0 ]; then
      # A wallet of the hub's own looks every 30 seconds, and only at a new block.
      $CLI generatetoaddress 1 "$OTHER_ADDR" >/dev/null
    fi
    sleep 1
  done
  fail "no payment anchor"
}

mine_hub_block() {
  local before
  before=$($CLI getblockcount)
  "$BIN/hb-miner" mine --url 127.0.0.1:3333 --user "$NPUB.cpu0" --threads 1 > "$W/miner.log" 2>&1 &
  local mpid=$!
  for _ in $(seq 1 120); do
    local cur
    cur=$($CLI getblockcount)
    if [ "$cur" -ge "$((before + 3))" ]; then
      break
    fi
    sleep 0.2
  done
  kill "$mpid" 2>/dev/null || true
  wait "$mpid" 2>/dev/null || true
  local after
  after=$($CLI getblockcount)
  [ "$after" -gt "$before" ] || { echo "no block found by hub"; tail -30 "$W/hub.log"; exit 1; }
  echo "  mined $((after - before)) hub block(s) (height $before -> $after)"
}

wait_mempool_tx() {
  local txid=""
  for _ in $(seq 1 100); do
    txid=$($CLI getrawmempool | python3 -c 'import json,sys; m=json.load(sys.stdin); print(m[0] if m else "")')
    [ -n "$txid" ] && break
    sleep 0.25
  done
  [ -n "$txid" ] || { echo "no distribution tx appeared in mempool" >&2; tail -30 "$W/hub.log" >&2; exit 1; }
  # The hub's wallet records it a moment after the mempool takes it: bumpfee needs both.
  for _ in $(seq 1 120); do
    $CLI -rpcwallet=hub gettransaction "$txid" >/dev/null 2>&1 && { echo "$txid"; return 0; }
    sleep 0.25
  done
  echo "the hub's wallet did not record $txid" >&2
  exit 1
}

# Payments the hub's database holds that no block has.
unconfirmed() {
  python3 - "$W/hub.sqlite" <<'PY'
import sqlite3, sys
c = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True, timeout=10)
print(c.execute("SELECT COUNT(*) FROM distributions WHERE status IN ('built', 'psbt', 'broadcast')").fetchone()[0])
PY
}

# Wait until the hub has read Core's tip and paid what it owes (under its 1,000-sat payout
# minimum), with nothing left unconfirmed, mining a block while one waits: twice in
# a row. A wallet call waits for that wallet to have written every block, which on a slow disk
# takes Bitcoin Core 31.2 seconds after 100 blocks, so no fixed sleep is long enough. If it
# never settles the audit still runs, and says why.
settle() {
  local quiet=0 height owed pool out
  for _ in $(seq 1 300); do
    sleep 1
    sign_waiting
    $CLI -rpcwallet=hub getbalance >/dev/null
    height=$(curl -s http://127.0.0.1:8080/health | python3 -c 'import json,sys; print(json.load(sys.stdin)["bitcoind"]["height"])' 2>/dev/null || echo 0)
    owed=$(curl -s http://127.0.0.1:8080/metrics | awk '/^hb_owed_sats/ {print $2}')
    pool=$($CLI getrawmempool | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')
    # A payment to confirm, or a new anchor to bury.
    if [ "$pool" -gt 0 ] || [ "$(payments waiting)" != None ]; then
      $CLI generatetoaddress 1 "$OTHER_ADDR" >/dev/null
      quiet=0
    # One written down that no mempool has yet: a PSBT waits for its signature.
    elif out=$(unconfirmed) && [ "$out" != 0 ]; then
      quiet=0
    elif [ "$height" -ge "$($CLI getblockcount)" ] && [ "${owed:-1000}" -lt 1000 ]; then
      quiet=$((quiet + 1))
      [ "$quiet" -lt 2 ] || return 0
    else
      quiet=0
    fi
  done
  echo "  not settled after 300 looks: hub at height $height, owing ${owed:-?} sats, $pool transactions unconfirmed"
}

run_audit() {
  local label="$1"
  settle
  echo "  running auditor ($label)..."
  "$BIN/auditor" --config "$W/auditor.toml" run
  echo "  auditor ($label): PASS (exit 0)"
}

# The payments are frozen, as an unrecorded spend must leave them.
wait_frozen() {
  local why
  for _ in $(seq 1 180); do
    sign_waiting
    why=$(payments payments_frozen)
    case "$why" in None | unknown) sleep 1 ;; *) echo "  frozen: $why"; return 0 ;; esac
  done
  fail "payments are not frozen"
}

# `hb-hub reconcile` with the hub stopped, and the snapshot number an auditor would have.
reconcile() {
  local seq="${SEQ:-$(max_seq "$W/hub.sqlite")}" before
  stop_hub
  before=$(sha256sum "$W/hub.sqlite")
  "$BIN/hb-hub" --config "$W/hub.toml" reconcile --dry-run --snapshot-seq "$seq" "$@" > "$W/dry.txt" 2>&1 \
    || { cat "$W/dry.txt" >&2; fail "reconcile --dry-run"; }
  [ "$before" = "$(sha256sum "$W/hub.sqlite")" ] || fail "reconcile --dry-run wrote to the database"
  "$BIN/hb-hub" --config "$W/hub.toml" reconcile --snapshot-seq "$seq" "$@" > "$W/reconcile.txt" 2>&1 \
    || { cat "$W/reconcile.txt" >&2; fail "reconcile"; }
  sed 's/^/    /' "$W/reconcile.txt"
  SEQ=""
}

# A payment one block deep is not adopted: the hub stays frozen.
too_early() {
  local seq
  seq=$(max_seq "$W/hub.sqlite")
  stop_hub
  "$BIN/hb-hub" --config "$W/hub.toml" reconcile --adopt --snapshot-seq "$seq" > "$W/early.txt" 2>&1 || true
  grep -q "6 blocks deep" "$W/early.txt" || { cat "$W/early.txt" >&2; fail "adopted one block deep"; }
}

max_seq() {
  python3 -c 'import sqlite3,sys; print(sqlite3.connect(sys.argv[1]).execute("SELECT COALESCE(MAX(snapshot_seq), 0) FROM snapshots").fetchone()[0])' "$1"
}

backup_db() {
  python3 -c 'import sqlite3,sys
s, d = (sqlite3.connect(p) for p in sys.argv[1:3])
s.backup(d)' "$W/hub.sqlite" "$W/hub-backup.sqlite"
}

# The hub stopped, and its database as it was at backup_db. SEQ is what the lost one had signed.
restore_db() {
  stop_hub
  SEQ=$(max_seq "$W/hub.sqlite")
  rm -f "$W"/hub.sqlite*
  cp "$W/hub-backup.sqlite" "$W/hub.sqlite"
}

hub_at_tip() {
  local h
  for _ in $(seq 1 240); do
    $CLI -rpcwallet=hub getbalance >/dev/null
    h=$(curl -s http://127.0.0.1:8080/health | python3 -c 'import json,sys; print(json.load(sys.stdin)["bitcoind"]["height"])' 2>/dev/null || echo 0)
    [ "${h:-0}" != None ] && [ "${h:-0}" -ge "$($CLI getblockcount)" ] && return 0
    sleep 0.5
  done
  fail "the hub does not follow the chain"
}

# Blocks of the hub's, a few blocks short of the first one's maturity.
earn() {
  local from
  from=$($CLI getblockcount)
  mine_hub_block
  EARNED=$((from + 1))
  $CLI generatetoaddress $((EARNED + 95 - $($CLI getblockcount))) "$OTHER_ADDR" >/dev/null
  hub_at_tip
}

# Empty blocks until the first of them matures, and one more, at which the hub pays what the
# last one brought: that waits in the mempool.
release() {
  while [ "$($CLI getblockcount)" -lt $((EARNED + 101)) ]; do
    $CLI generateblock "$OTHER_ADDR" '[]' >/dev/null
    sleep 0.3
  done
}

# A transaction in the mempool paying the miner, other than $1.
wait_payment() {
  local t
  for _ in $(seq 1 240); do
    sign_waiting
    for t in $(mempool); do
      [ "$t" != "${1:-}" ] || continue
      if $CLI getrawtransaction "$t" 1 | grep -q "$MINER_ADDR"; then echo "$t"; return 0; fi
    done
    sleep 0.5
  done
  fail "no payment to the miner in the mempool"
}

wait_payment_or_freeze() {
  local t
  for _ in $(seq 1 240); do
    sign_waiting
    case "$(payments payments_frozen)" in None | unknown) ;; *) echo frozen; return 0 ;; esac
    for t in $(mempool); do
      if $CLI getrawtransaction "$t" 1 | grep -q "$MINER_ADDR"; then echo "$t"; return 0; fi
    done
    sleep 0.5
  done
  fail "neither a payment nor a freeze"
}

# The PSBT of a distribution, unsigned.
wait_psbt() {
  local f
  for _ in $(seq 1 240); do
    for f in "$W"/psbt/*.psbt; do
      case "$f" in *.signed.psbt | *'*'*) continue ;; esac
      [ -e "${f%.psbt}.signed.psbt" ] || { echo "$f"; return 0; }
    done
    sleep 0.5
  done
  fail "no PSBT to sign"
}

# Bitcoin Core restarted with nothing in its mempool, and its wallet sending nothing.
evict_mempool() {
  $CLI stop >/dev/null
  for _ in $(seq 1 150); do [ ! -f "$D_DIR/regtest/bitcoind.pid" ] && break; sleep 0.2; done
  sleep 0.5
  rm -f "$D_DIR/regtest/mempool.dat"
  "$BITCOIN_BIN/bitcoind" -regtest -daemon -datadir="$D_DIR" -rpcuser=hb -rpcpassword=hb \
    -fallbackfee=0.0001 -txindex=0 -persistmempool=0 -walletbroadcast=0 >/dev/null
  for _ in $(seq 1 300); do $CLI getblockcount >/dev/null 2>&1 && break; sleep 0.2; done
  $CLI loadwallet hub >/dev/null
  $CLI loadwallet miner >/dev/null
  [ -z "$(mempool)" ] || fail "the mempool is not empty"
}

# Six blocks, $1 in the first.
confirm_tx() {
  local raw
  raw=$($CLI getrawtransaction "$1")
  $CLI generateblock "$OTHER_ADDR" "[\"$raw\"]" >/dev/null
  [ -z "${2:-}" ] || "$2"
  $CLI generatetoaddress 6 "$OTHER_ADDR" >/dev/null
}

# Two payments with an input in common cannot both confirm.
same_anchor() {
  python3 -c 'import json,subprocess,sys
cli = sys.argv[1].split()
a, b = ({(i["txid"], i["vout"]) for i in json.loads(subprocess.check_output(cli + ["decoderawtransaction", r]))["vin"]} for r in sys.argv[2:4])
sys.exit(not a & b)' "$CLI" "$1" "$2" || fail "two payments share no input: both could confirm"
}

# Everything paid and confirmed: the miner has exactly what it is due, by the auditor's count.
paid_once() {
  settle
  local out due got
  out=$("$BIN/auditor" --config "$W/auditor.toml" run) || { echo "$out"; fail "auditor ($1)"; }
  due=$(echo "$out" | sed -n 's/^due \([0-9]*\) sats.*/\1/p')
  got=$(echo "$out" | sed -n 's/.*received \([0-9]*\) sats.*/\1/p')
  [ -n "$due" ] && [ "$due" -gt 0 ] && [ "$due" = "$got" ] || { echo "$out"; fail "$1: due $due sats, received $got"; }
  [ "$(payments payments_frozen)" = None ] || fail "$1: payments are still frozen"
  echo "  PASS ($1): due $due sats, received $got, each block paid once"
}

# Note on Scenario 1: Bitcoin Core's `invalidateblock` returns disconnected transactions
# to its own mempool automatically, so Scenario 1 exercises hub reorg-watch/ledger
# consistency and auditor verification across a paying-block reorg (while Scenario 3
# with `-persistmempool=0 -walletbroadcast=0` + deleted `mempool.dat` proves the hub's
# own `resend_payment` path when Core's mempool is genuinely empty).
if wanted reorg; then
echo "=== E5 Scenario 1: Reorg of a paying block (invalidateblock, -walletbroadcast=0) ==="
start_env "reorg" "-walletbroadcast=0"
mine_hub_block
# Mature the hub coinbase with 99 blocks + 2 empty blocks so the distribution lands in mempool.
$CLI generatetoaddress 99 "$OTHER_ADDR" >/dev/null
$CLI generateblock "$OTHER_ADDR" '[]' >/dev/null
$CLI generateblock "$OTHER_ADDR" '[]' >/dev/null
TX1=$(wait_mempool_tx)
echo "  distribution tx in mempool: $TX1"
# Mine TX1 into a paying block PAY_BLOCK.
PAY_BLOCK=$($CLI generatetoaddress 1 "$OTHER_ADDR" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0])')
echo "  mined paying block: $PAY_BLOCK"
sleep 1.5
# Invalidate the paying block and build a longer competing empty chain (2 blocks).
$CLI invalidateblock "$PAY_BLOCK"
$CLI generateblock "$OTHER_ADDR" '[]' >/dev/null
$CLI generateblock "$OTHER_ADDR" '[]' >/dev/null
echo "  invalidated paying block and mined 2 competing blocks"
# Hub watches payments, detects reorg, re-broadcasts TX1, and next block confirms it.
sleep 1.5
$CLI generatetoaddress 2 "$OTHER_ADDR" >/dev/null
sleep 1.5
CONF=$($CLI -rpcwallet=miner gettransaction "$TX1" | python3 -c 'import json,sys; print(json.load(sys.stdin)["confirmations"])')
echo "  distribution $TX1 confirmations on new branch: $CONF"
[ "$CONF" -ge 1 ] || { echo "distribution did not re-confirm after reorg"; exit 1; }
run_audit "reorg"
fi

if wanted replaced; then
echo "=== E5 Scenario 2: Replaced payment (external double-spend / B10) ==="
start_env "replaced"
# Fund hub wallet with an extra mature coinbase so it can repay after external double-spend.
$CLI generatetoaddress 1 "$HUB_ADDR" >/dev/null
$CLI generatetoaddress 100 "$OTHER_ADDR" >/dev/null
mine_hub_block
$CLI generatetoaddress 99 "$OTHER_ADDR" >/dev/null
$CLI generateblock "$OTHER_ADDR" '[]' >/dev/null
$CLI generateblock "$OTHER_ADDR" '[]' >/dev/null
TX_ORIG=$(wait_mempool_tx)
echo "  original distribution tx in mempool: $TX_ORIG"
# Build a conflicting transaction spending TX_ORIG's largest input to OTHER_ADDR,
# bypassing the miner, and mine it directly into a block so TX_ORIG is conflicted!
CONFLICT_HEX=$(python3 - "$CLI" "$TX_ORIG" "$OTHER_ADDR" <<'PY'
import json, subprocess, sys
cli, txid, dest = sys.argv[1].split(), sys.argv[2], sys.argv[3]
def rpc(*args):
    return subprocess.check_output(cli + list(args), text=True).strip()
tx = json.loads(rpc("-rpcwallet=hub", "gettransaction", txid, "false", "true"))["decoded"]
# Its largest coin, not the payment anchor. The previous transactions are the wallet's own.
def value(vin):
    prev = json.loads(rpc("-rpcwallet=hub", "gettransaction", vin["txid"], "false", "true"))
    return prev["decoded"]["vout"][vin["vout"]]["value"]
vin = max(tx["vin"], key=value)
val, prev_txid, prev_vout = value(vin), vin["txid"], vin["vout"]
send_val = round(val - 0.001, 8)
unsigned = rpc("-rpcwallet=hub", "createrawtransaction",
               json.dumps([{"txid": prev_txid, "vout": prev_vout}]),
               json.dumps({dest: send_val}))
signed = json.loads(rpc("-rpcwallet=hub", "signrawtransactionwithwallet", unsigned))
assert signed["complete"], signed
print(signed["hex"])
PY
)
$CLI generateblock "$OTHER_ADDR" "[\"$CONFLICT_HEX\"]" >/dev/null
echo "  mined external conflicting tx spending $TX_ORIG's input"
# A spend of the wallet's coins that the database has no record of: the hub must not guess
# whom it paid, and freezes (B9). Six blocks on, the operator says it was theirs, and that the
# distribution it replaced can never confirm: its miners are credited again, and paid.
wait_frozen
grep -q "re-credited" "$W/hub.log" && fail "the hub re-credited on its own a payment replaced by a stranger's"
$CLI generatetoaddress 6 "$OTHER_ADDR" >/dev/null
CONFLICT_TXID=$($CLI decoderawtransaction "$CONFLICT_HEX" | python3 -c 'import json,sys; print(json.load(sys.stdin)["txid"])')
reconcile --ignore-operator-spend "$CONFLICT_TXID" --void-conflicted "$TX_ORIG"
start_hub
echo "  reconciled: the operator's own spend, and the distribution it replaced credited again"
run_audit "replaced"
fi

if wanted eviction; then
echo "=== E5 Scenario 3: Mempool eviction (-persistmempool=0 restart) ==="
start_env "eviction"
mine_hub_block
$CLI generatetoaddress 99 "$OTHER_ADDR" >/dev/null
$CLI generateblock "$OTHER_ADDR" '[]' >/dev/null
$CLI generateblock "$OTHER_ADDR" '[]' >/dev/null
TX_EVICT=$(wait_mempool_tx)
echo "  distribution tx in mempool before eviction: $TX_EVICT"
# Restart bitcoind with -persistmempool=0 -walletbroadcast=0 and remove mempool.dat
# so TX_EVICT is genuinely evicted from the mempool and Core's wallet will NOT
# rebroadcast it on its own — only HashBridge Hub's `resend_payment` can restore it.
$CLI stop >/dev/null
for _ in $(seq 1 100); do [ ! -f "$D/regtest/bitcoind.pid" ] && break; sleep 0.2; done
sleep 0.5
rm -f "$D/regtest/mempool.dat"
"$BITCOIN_BIN/bitcoind" -regtest -daemon -datadir="$D" -rpcuser=hb -rpcpassword=hb \
  -fallbackfee=0.0001 -txindex=0 -persistmempool=0 -walletbroadcast=0
for _ in $(seq 1 300); do $CLI getblockcount >/dev/null 2>&1 && break; sleep 0.2; done
MP_AFTER=$($CLI getrawmempool | tr -d ' \n')
echo "  mempool immediately after eviction restart: $MP_AFTER"
[ "$MP_AFTER" = "[]" ] || { echo "expected empty mempool after eviction, got $MP_AFTER"; exit 1; }
$CLI loadwallet hub >/dev/null
$CLI loadwallet miner >/dev/null
# Mine an empty block so hub sees a new tip, re-broadcasts TX_EVICT, then confirm it
# (plus one more settle cycle in case a later hub block matured on the same blocks).
$CLI generateblock "$OTHER_ADDR" '[]' >/dev/null
sleep 1.5
$CLI generatetoaddress 2 "$OTHER_ADDR" >/dev/null
sleep 1.5
$CLI generatetoaddress 1 "$OTHER_ADDR" >/dev/null
sleep 1.5
CONF_EVICT=$($CLI -rpcwallet=miner gettransaction "$TX_EVICT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["confirmations"])')
echo "  evicted tx $TX_EVICT re-broadcast and confirmed (confirmations=$CONF_EVICT)"
[ "$CONF_EVICT" -ge 1 ] || { echo "evicted tx did not confirm"; tail -30 "$W/hub.log"; exit 1; }
run_audit "eviction"
fi

if wanted restore; then
echo "=== E5 Scenario 4: Restore from SQLite backup ==="
start_env "restore"
mine_hub_block
$CLI generatetoaddress 101 "$OTHER_ADDR" >/dev/null
sleep 2.0
$CLI generatetoaddress 2 "$OTHER_ADDR" >/dev/null
sleep 1.5
run_audit "restore-before-backup"
# Take online SQLite backup via Python sqlite3 backup API.
python3 - "$W/hub.sqlite" "$W/hub-backup.sqlite" <<'PY'
import sqlite3, sys
src = sqlite3.connect(sys.argv[1])
dst = sqlite3.connect(sys.argv[2])
src.backup(dst)
dst.close()
src.close()
PY
echo "  created online SQLite backup"
# Stop hub, wipe live DB, restore backup, restart hub.
kill "$ACTIVE_HUB_PID" 2>/dev/null || true
wait "$ACTIVE_HUB_PID" 2>/dev/null || true
ACTIVE_HUB_PID=""
rm -f "$W/hub.sqlite" "$W/hub.sqlite-wal" "$W/hub.sqlite-shm"
cp "$W/hub-backup.sqlite" "$W/hub.sqlite"
"$BIN/hb-hub" --config "$W/hub.toml" run >> "$W/hub.log" 2>&1 &
ACTIVE_HUB_PID=$!
for _ in $(seq 1 100); do curl -sf http://127.0.0.1:8080/health >/dev/null 2>&1 && break; sleep 0.2; done
echo "  restarted hub from restored SQLite backup"
# Mine a second block, mature and pay it, and verify no double-payment + full audit pass.
mine_hub_block
$CLI generatetoaddress 101 "$OTHER_ADDR" >/dev/null
sleep 2.0
$CLI generatetoaddress 2 "$OTHER_ADDR" >/dev/null
sleep 1.5
run_audit "restore-after-recovery"
fi

if wanted bumpfee; then
echo "=== E5 Scenario 5: External operator bumpfee (Q2 — no double-payment) ==="
start_env "bumpfee"
# Fund hub wallet with an extra mature coinbase so a bug that re-credits WOULD double-pay.
$CLI generatetoaddress 1 "$HUB_ADDR" >/dev/null
$CLI generatetoaddress 100 "$OTHER_ADDR" >/dev/null
mine_hub_block
$CLI generatetoaddress 99 "$OTHER_ADDR" >/dev/null
$CLI generateblock "$OTHER_ADDR" '[]' >/dev/null
$CLI generateblock "$OTHER_ADDR" '[]' >/dev/null
TX_ORIG_BF=$(wait_mempool_tx)
echo "  original distribution tx in mempool: $TX_ORIG_BF"
# Operator bumps fee externally using Bitcoin Core's bumpfee RPC.
BUMP_TX=$($CLI -rpcwallet=hub bumpfee "$TX_ORIG_BF" | python3 -c 'import json,sys; print(json.load(sys.stdin)["txid"])')
echo "  operator bumped fee -> replacement txid: $BUMP_TX"
# The bump spends the payment anchor and is not in the database: payments freeze (B9). Six blocks
# on, the operator adopts it, and gives up the distribution it replaced.
$CLI generatetoaddress 1 "$OTHER_ADDR" >/dev/null
$CLI generatetoaddress 6 "$OTHER_ADDR" >/dev/null
wait_frozen
if grep -q "re-credited" "$W/hub.log"; then
  echo "FAIL: hub re-credited after paying external bumpfee (double-pay bug)!"
  tail -40 "$W/hub.log"
  exit 1
fi
reconcile --adopt --void-conflicted "$TX_ORIG_BF"
start_hub
paid_once "bumpfee"
fi

for MODE in core bdk psbt; do
  wanted "$MODE" || continue
  echo "=== B9 matrix: $MODE wallet ==="
  start_env "b9-$MODE" "" "$MODE"

  echo "--- $MODE: restored from before a payment that is in the mempool"
  earn
  backup_db
  release
  D=$(wait_payment)
  echo "  paid by $D; the database goes back to before it"
  restore_db
  start_hub
  wait_frozen
  confirm_tx "$D" too_early
  reconcile --adopt
  start_hub
  paid_once "$MODE restore, broadcast"

  echo "--- $MODE: restored from before a payment evicted from the mempool"
  earn
  backup_db
  release
  D=$(wait_payment)
  RAW=$($CLI getrawtransaction "$D")
  restore_db
  evict_mempool
  # The hub's own wallet forgets it too. Core's keeps what it signed.
  rm -f "$W"/wallet.db*
  start_hub
  D2=$(wait_payment_or_freeze)
  if [ "$D2" = frozen ]; then
    echo "  frozen: the wallet remembers $D"
    $CLI sendrawtransaction "$RAW" >/dev/null 2>&1 || true
    confirm_tx "$D"
    reconcile --adopt
    start_hub
  elif [ "$D2" != "$D" ]; then
    # Neither the hub nor the network knew of the first one. Both spend the one anchor.
    same_anchor "$RAW" "$($CLI getrawtransaction "$D2")"
    if $CLI sendrawtransaction "$RAW" >/dev/null 2>&1; then
      fail "$D was taken beside $D2"
    fi
    echo "  paid by $D2: $D spends the same anchor and is refused"
  fi
  paid_once "$MODE restore, evicted"

  if [ "$MODE" != core ]; then
    echo "--- $MODE: a signed copy from before the restore is mined over the new payment"
    earn
    backup_db
    release
    if [ "$MODE" = psbt ]; then
      # Signed on another machine, and never handed to the hub.
      F=$(wait_psbt)
      "$BIN/hb-hub" sign-psbt --wallet "$W/wallet.desc" --in "$F" --out "$W/card.psbt" >/dev/null
      RAW=$($CLI finalizepsbt "$(base64 -w0 "$W/card.psbt")" | python3 -c 'import json,sys; print(json.load(sys.stdin)["hex"])')
      D=$($CLI decoderawtransaction "$RAW" | python3 -c 'import json,sys; print(json.load(sys.stdin)["txid"])')
    else
      D=$(wait_payment)
      RAW=$($CLI getrawtransaction "$D")
    fi
    restore_db
    rm -f "$W"/psbt/*
    evict_mempool
    rm -f "$W"/wallet.db*
    # Another block, so that the new payment is not the old one over again.
    $CLI generateblock "$OTHER_ADDR" '[]' >/dev/null
    start_hub
    D2=$(wait_payment)
    [ "$D2" != "$D" ] || fail "the same payment was built twice: nothing was tried"
    same_anchor "$RAW" "$($CLI getrawtransaction "$D2")"
    $CLI generateblock "$OTHER_ADDR" "[\"$RAW\"]" >/dev/null
    echo "  $D mined over $D2"
    wait_frozen
    if grep "$D2" "$W/hub.log" | grep -q "re-credited"; then
      fail "$D2 was re-credited though $D paid the miner"
    fi
    $CLI generatetoaddress 6 "$OTHER_ADDR" >/dev/null
    reconcile --adopt --void-conflicted "$D2"
    start_hub
    paid_once "$MODE competing payment"
  fi

  echo "--- $MODE: restored from before a fee bump"
  earn
  stop_hub
  sed -i "s/^rbf_after_blocks = 0$/rbf_after_blocks = 1/" "$W/hub.toml"
  start_hub
  release
  D=$(wait_payment)
  backup_db
  $CLI prioritisetransaction "$D" 0 -100000000 >/dev/null
  $CLI generatetoaddress 1 "$OTHER_ADDR" >/dev/null
  B=$(wait_payment "$D")
  echo "  $D bumped by $B; the database goes back to between them"
  restore_db
  sed -i "s/^rbf_after_blocks = 1$/rbf_after_blocks = 0/" "$W/hub.toml"
  start_hub
  wait_frozen
  confirm_tx "$B"
  reconcile --adopt --void-conflicted "$D"
  start_hub
  paid_once "$MODE restore, bumped"

  echo "--- $MODE: a one-block reorg of a payment"
  earn
  release
  D=$(wait_payment)
  P=$($CLI generatetoaddress 1 "$OTHER_ADDR" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0])')
  hub_at_tip
  $CLI invalidateblock "$P"
  $CLI generateblock "$OTHER_ADDR" '[]' >/dev/null
  $CLI generateblock "$OTHER_ADDR" '[]' >/dev/null
  hub_at_tip
  paid_once "$MODE reorg"
done

echo "=== THE REAL BITCOIN CORE REGTEST FAULT SCENARIOS PASSED: $SCENARIOS ==="
