#!/usr/bin/env bash
# Checks, on a real Bitcoin Core regtest, the RPC sequence the hub's bitcoind wallet uses to bump
# a stuck payment's fee (BitcoindRpc::bump_payment, amendment 47): the original's inputs, already
# spent in the mempool, preset in createrawtransaction, then fundrawtransaction (add_inputs,
# fee_rate, lockUnspents), signrawtransactionwithwallet and sendrawtransaction replacing it
# (BIP-125). Then the same for a coin merge, its fee taken from its one output. Then "minconf":1
# on a bump's added coins: a round's leaf, spending the unconfirmed change of the transaction
# before it, is bumped keeping that input, and a bump needing more coins never takes another
# payment's unconfirmed change (the live soak's hub-b). Needs the image
#   docker build -t hashbridge-bitcoind:31.2 -f docker/bitcoind.Dockerfile docker
# and python3 on the host to read the JSON.
set -euo pipefail
IMAGE="${HB_BITCOIND_IMAGE:-hashbridge-bitcoind:31.2}"
PY="${PYTHON:-$(command -v python3 || command -v python || echo python3)}"
NAME="hb-rbf-check-$$"
export MSYS_NO_PATHCONV=1
docker run -d --rm --name "$NAME" --entrypoint bitcoind "$IMAGE" -regtest -fallbackfee=0.0001 \
  -rpcuser=u -rpcpassword=p >/dev/null
trap 'docker rm -fv "$NAME" >/dev/null 2>&1 || true' EXIT
cli() { docker exec "$NAME" bitcoin-cli -regtest -rpcuser=u -rpcpassword=p "$@"; }
j() { "$PY" -c "import json,sys; d=json.load(sys.stdin); sys.stdout.write(str($1))"; }
for _ in $(seq 30); do cli getblockcount >/dev/null 2>&1 && break; sleep 1; done
cli getblockcount >/dev/null || { echo "FAIL: bitcoind did not start" >&2; exit 1; }
cli createwallet w >/dev/null
cli createwallet other >/dev/null
cli -rpcwallet=w generatetoaddress 110 "$(cli -rpcwallet=w getnewaddress)" >/dev/null
OUTS="{\"$(cli -rpcwallet=other getnewaddress)\":1.5,\"$(cli -rpcwallet=other getnewaddress)\":0.25}"

# A distribution at 1 sat/vB, then its bump at 3 from the same inputs.
RAW=$(cli -rpcwallet=w createrawtransaction '[]' "$OUTS" 0 true)
F1=$(cli -rpcwallet=w fundrawtransaction "$RAW" '{"lockUnspents":true,"replaceable":true,"fee_rate":1}')
S1=$(cli -rpcwallet=w signrawtransactionwithwallet "$(echo "$F1" | j 'd["hex"]')" | j 'd["hex"]')
TX1=$(cli sendrawtransaction "$S1")
VIN=$(cli decoderawtransaction "$S1" | j 'json.dumps([{"txid":i["txid"],"vout":i["vout"],"sequence":4294967293} for i in d["vin"]])')
RAW2=$(cli -rpcwallet=w createrawtransaction "$VIN" "$OUTS" 0 true)
F2=$(cli -rpcwallet=w fundrawtransaction "$RAW2" '{"add_inputs":true,"minconf":1,"lockUnspents":true,"replaceable":true,"fee_rate":3}')
S2=$(cli -rpcwallet=w signrawtransactionwithwallet "$(echo "$F2" | j 'd["hex"]')" | j 'd["hex"]')
TX2=$(cli sendrawtransaction "$S2")
[ "$(cli getrawmempool | j '",".join(d)')" = "$TX2" ] || { echo "FAIL: the bump did not replace $TX1"; exit 1; }
echo "distribution bump: $TX1 -> $TX2 (fees $(echo "$F1" | j 'd["fee"]') -> $(echo "$F2" | j 'd["fee"]') BTC)"

# A coin merge to a change address, its fee from its output, then its bump.
COINS=$(cli -rpcwallet=w listunspent 1 9999999 '[]' false | j 'json.dumps([{"txid":c["txid"],"vout":c["vout"]} for c in d if c["spendable"]][:3])')
SUM=$(cli -rpcwallet=w listunspent 1 9999999 '[]' false | j 'round(sum(c["amount"] for c in [c for c in d if c["spendable"]][:3]),8)')
CHG=$(cli -rpcwallet=w getrawchangeaddress)
M1R=$(cli -rpcwallet=w createrawtransaction "$COINS" "{\"$CHG\":$SUM}" 0 true)
M1=$(cli -rpcwallet=w fundrawtransaction "$M1R" '{"add_inputs":false,"subtractFeeFromOutputs":[0],"lockUnspents":true,"replaceable":true,"fee_rate":1}')
M1S=$(cli -rpcwallet=w signrawtransactionwithwallet "$(echo "$M1" | j 'd["hex"]')" | j 'd["hex"]')
MT1=$(cli sendrawtransaction "$M1S")
OUT=$(cli decoderawtransaction "$M1S" | j 'd["vout"][0]["value"]')
FEE=$(echo "$M1" | j 'd["fee"]')
ALL=$("$PY" -c "import sys; sys.stdout.write(str(round($OUT + $FEE, 8)))")
MVIN=$(cli decoderawtransaction "$M1S" | j 'json.dumps([{"txid":i["txid"],"vout":i["vout"],"sequence":4294967293} for i in d["vin"]])')
M2R=$(cli -rpcwallet=w createrawtransaction "$MVIN" "{\"$CHG\":$ALL}" 0 true)
M2=$(cli -rpcwallet=w fundrawtransaction "$M2R" '{"add_inputs":false,"subtractFeeFromOutputs":[0],"lockUnspents":true,"replaceable":true,"fee_rate":3}')
M2S=$(cli -rpcwallet=w signrawtransactionwithwallet "$(echo "$M2" | j 'd["hex"]')" | j 'd["hex"]')
MT2=$(cli sendrawtransaction "$M2S")
echo "coin merge bump: $MT1 -> $MT2"

# A block takes the bumps: Core calls the first transactions conflicted (confirmations -1).
cli -rpcwallet=w generatetoaddress 1 "$(cli -rpcwallet=w getnewaddress)" >/dev/null
C1=$(cli -rpcwallet=w gettransaction "$TX1" | j 'd["confirmations"]')
C2=$(cli -rpcwallet=w gettransaction "$TX2" | j 'd["confirmations"]')
[ "$C1" = "-1" ] && [ "$C2" = "1" ] || { echo "FAIL: confirmations $C1 / $C2"; exit 1; }
echo "both bumps confirmed"

# Wallets of their own: c with one coin, d with two.
cli createwallet c >/dev/null
cli createwallet d >/dev/null
cli -rpcwallet=w sendmany "" "{\"$(cli -rpcwallet=c getnewaddress)\":2,\"$(cli -rpcwallet=d getnewaddress)\":1,\"$(cli -rpcwallet=d getnewaddress)\":0.5}" >/dev/null
cli -rpcwallet=w generatetoaddress 1 "$(cli -rpcwallet=w getnewaddress)" >/dev/null
O1=$(cli -rpcwallet=other getnewaddress)
O2=$(cli -rpcwallet=other getnewaddress)
vin_of() { cli decoderawtransaction "$1" | j 'json.dumps([{"txid":i["txid"],"vout":i["vout"],"sequence":4294967293} for i in d["vin"]])'; }

# A round of two from c: the second spends the first's unconfirmed change, its only coin.
R=$(cli -rpcwallet=c createrawtransaction '[]' "{\"$O1\":0.5}" 0 true)
F=$(cli -rpcwallet=c fundrawtransaction "$R" '{"lockUnspents":true,"replaceable":true,"fee_rate":1}')
L1=$(cli -rpcwallet=c signrawtransactionwithwallet "$(echo "$F" | j 'd["hex"]')" | j 'd["hex"]')
LT1=$(cli sendrawtransaction "$L1")
R=$(cli -rpcwallet=c createrawtransaction '[]' "{\"$O2\":0.3}" 0 true)
F=$(cli -rpcwallet=c fundrawtransaction "$R" '{"lockUnspents":true,"replaceable":true,"fee_rate":1}')
L2=$(cli -rpcwallet=c signrawtransactionwithwallet "$(echo "$F" | j 'd["hex"]')" | j 'd["hex"]')
LT2=$(cli sendrawtransaction "$L2")
[ "$(cli decoderawtransaction "$L2" | j 'd["vin"][0]["txid"]')" = "$LT1" ] || { echo "FAIL: $LT2 does not spend $LT1's change"; exit 1; }
# The leaf's bump with "minconf":1 keeps its unconfirmed input.
R=$(cli -rpcwallet=c createrawtransaction "$(vin_of "$L2")" "{\"$O2\":0.3}" 0 true)
F=$(cli -rpcwallet=c fundrawtransaction "$R" '{"add_inputs":true,"minconf":1,"lockUnspents":true,"replaceable":true,"fee_rate":3}')
L2B=$(cli -rpcwallet=c signrawtransactionwithwallet "$(echo "$F" | j 'd["hex"]')" | j 'd["hex"]')
LT2B=$(cli sendrawtransaction "$L2B")
POOL=$(cli getrawmempool | j '",".join(sorted(d))')
WANT=$("$PY" -c "import sys; sys.stdout.write(','.join(sorted(sys.argv[1:])))" "$LT1" "$LT2B")
[ "$POOL" = "$WANT" ] || { echo "FAIL: mempool $POOL, not the round's first and the leaf's bump"; exit 1; }
echo "leaf bump with minconf 1, its input unconfirmed: $LT2 -> $LT2B"

# d: a payment from its 0.5 coin leaves unconfirmed change; one paying its 1.0 coin in full has
# no change. Bumping that one needs another coin, and the only one is that unconfirmed change.
A=$(cli -rpcwallet=d listunspent 1 | j 'json.dumps([{"txid":c["txid"],"vout":c["vout"]} for c in d if c["amount"] == 1][0])')
B=$(cli -rpcwallet=d listunspent 1 | j 'json.dumps([{"txid":c["txid"],"vout":c["vout"]} for c in d if c["amount"] == 0.5][0])')
R=$(cli -rpcwallet=d createrawtransaction "[$B]" "{\"$O1\":0.1}" 0 true)
F=$(cli -rpcwallet=d fundrawtransaction "$R" '{"add_inputs":false,"lockUnspents":true,"replaceable":true,"fee_rate":1}')
P4=$(cli -rpcwallet=d signrawtransactionwithwallet "$(echo "$F" | j 'd["hex"]')" | j 'd["hex"]')
PT4=$(cli sendrawtransaction "$P4")
R=$(cli -rpcwallet=d createrawtransaction "[$A]" "{\"$O2\":0.999998}" 0 true)
F=$(cli -rpcwallet=d fundrawtransaction "$R" '{"add_inputs":false,"lockUnspents":true,"replaceable":true,"fee_rate":1}')
P3=$(cli -rpcwallet=d signrawtransactionwithwallet "$(echo "$F" | j 'd["hex"]')" | j 'd["hex"]')
PT3=$(cli sendrawtransaction "$P3")
[ "$(cli decoderawtransaction "$P3" | j 'len(d["vout"])')" = "1" ] || { echo "FAIL: $PT3 has change"; exit 1; }
R=$(cli -rpcwallet=d createrawtransaction "$(vin_of "$P3")" "{\"$O2\":0.999998}" 0 true)
if F=$(cli -rpcwallet=d fundrawtransaction "$R" '{"add_inputs":true,"minconf":1,"lockUnspents":true,"replaceable":true,"fee_rate":10}' 2>&1); then
  echo "FAIL: a bump with minconf 1 was funded from unconfirmed change: $F"; exit 1
fi
echo "bump with minconf 1 refused the unconfirmed change of $PT4: $(echo "$F" | tail -n 1)"
# Without it, the same bump would have taken that change: what the hub's bump did.
F=$(cli -rpcwallet=d fundrawtransaction "$R" '{"add_inputs":true,"replaceable":true,"fee_rate":10}')
USED=$(cli decoderawtransaction "$(echo "$F" | j 'd["hex"]')" | j '",".join(i["txid"] for i in d["vin"])')
case ",$USED," in *",$PT4,"*) ;; *) echo "FAIL: minconf 0 did not take $PT4's change ($USED)"; exit 1 ;; esac
echo "without minconf the bump takes it: $USED"
echo "OK: Core $(cli getnetworkinfo | j 'd["subversion"]') takes both bumps, and minconf 1 keeps a bump's added coins confirmed"
