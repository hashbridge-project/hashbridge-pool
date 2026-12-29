#!/usr/bin/env bash
# scripts/hub-up.sh's upstream pools (TDR 06b section 4.10): the flags, and the wizard with
# its answers piped in, each run in a scratch directory with a stub docker that answers
# bitcoind's calls, each hub.toml then checked by hb-hub config-check. In the dev container:
#
#   MSYS_NO_PATHCONV=1 docker run --rm -v hb-target:/target -v "$(pwd -W)":/work -w /work \
#     hashbridge-dev:1.88 bash scripts/test-hub-up.sh
#
# ("$PWD" for "$(pwd -W)" off Windows). HB_HUB names another hb-hub binary.
set -euo pipefail
cd "$(dirname "$0")/.."
REPO="$PWD"
HUB="${HB_HUB:-/target/debug/hb-hub}"
[ -x "$HUB" ] || { echo "no $HUB: run scripts/cargo.sh build -p hub-api --bin hb-hub" >&2; exit 1; }
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT

KEY_A=9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72 # examples/hub.toml's
KEY_B=9c8nFm6PWDFXaxi5FNv29vXr2iKDNgnqxmx7774cFrZHYuTKJ2G # 2G's x, base58check
KEY_C=9bZBweHhn6px2Quf1hADVUTrWxX65vtRBweWHP66kfkKGFTQRHs # G's x: the custom pool
ADDR=tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx

# The stub docker: a block count and an address from bitcoind, nothing from anything else.
# The installer pipes the RPC password into exec.
mkdir -p "$T/bin"
cat > "$T/bin/docker" <<EOF
#!/usr/bin/env bash
[ -z "\${DOCKER_LOG:-}" ] || printf '%s\n' "\$*" >> "\$DOCKER_LOG"
case " \$* " in *" exec "*) cat >/dev/null ;; esac
case " \$* " in
  *" getblockcount "*) echo 1 ;;
  *" getnewaddress "*) echo "\${STUB_ADDR:-$ADDR}" ;;
  *" genesis "*) printf 'ab%.0s' {1..32}; echo ;;
esac
exit 0
EOF
cat > "$T/bin/curl" <<'EOF'
#!/usr/bin/env bash
OUT_FILE=""
URL=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) OUT_FILE="$2"; shift 2 ;;
    --max-filesize|--connect-timeout|--max-time|--proto|--max-redirs) shift 2 ;;
    -*) shift ;;
    *) URL="$1"; shift ;;
  esac
done
if [ -n "${CURL_FAIL:-}" ]; then exit 22; fi
if [ -n "$OUT_FILE" ]; then
  if [ -n "${CURL_DOWNLOAD_FILE:-}" ]; then
    cp "$CURL_DOWNLOAD_FILE" "$OUT_FILE"
    exit 0
  fi
fi
case "$URL" in
  */chain_info)
    if [ -n "${CURL_CHAIN_INFO:-}" ]; then
      printf '%s\n' "$CURL_CHAIN_INFO"
      exit 0
    fi
    ;;
esac
exit 0
EOF
chmod +x "$T/bin/docker" "$T/bin/curl"
export PATH="$T/bin:$PATH"

# Two vetted signet pools, and a list with none, written as the shipped files are.
mkdir -p "$T/pools" "$T/empty"
cat > "$T/pools/signet.toml" <<EOF
# Test pools.

[[pool]]
name = "vetA"
mining_url = "a.example:3333"
jds_url = "a.example:3334"   # a comment
authority_pubkey = "$KEY_A"
scheme = "fpps"
pool_fee_bps = 250
verified = "2026-12-01"
verified_with = "0.2.0"
signup = "https://a.example/signup"

[[pool]]
# B has no signup page.
name = "vetB"
mining_url = "b.example:3333"
jds_url = "b.example:3334"
authority_pubkey = "$KEY_B"
scheme = "fpps"
pool_fee_bps = 300 # its fee
verified = "2026-11-01"
verified_with = "0.2.0"
notes = "a note, with # in it"
EOF
cat > "$T/empty/signet.toml" <<'EOF'
# SV2 pools the HashBridge project has run a hub against on signet.
# No pool has been vetted on signet yet.
EOF

CASE=""; D=""; RC=0
# run CASE POOLS_DIR ARGS...: hub-up.sh in a fresh copy of the repo's scripts and
# networks, stdin passed on.
run() {
  CASE="$1"; D="$T/$1"
  local pools="$2"
  shift 2
  mkdir -p "$D"
  cp -r "$REPO/scripts" "$REPO/networks" "$D/"
  RC=0
  HB_POOLS_DIR="$pools" bash "$D/scripts/hub-up.sh" "$@" > "$D/out" 2>&1 || RC=$?
}
fail() {
  {
    echo "FAIL $CASE: $*"
    echo "--- hub-up.sh (exit $RC):"
    cat "$D/out"
    [ ! -f "$D/config/hub.toml" ] || { echo "--- config/hub.toml:"; cat "$D/config/hub.toml"; }
    [ ! -f "$D/check.out" ] || { echo "--- config-check:"; cat "$D/check.out"; }
  } >&2
  exit 1
}
written() { [ "$RC" = 0 ] && [ -f "$D/config/hub.toml" ] || fail "no config/hub.toml written"; }
has() { for l in "$@"; do grep -qxF -- "$l" "$D/config/hub.toml" || fail "hub.toml has no line: $l"; done; }
lacks() { for l in "$@"; do ! grep -qxF -- "$l" "$D/config/hub.toml" || fail "hub.toml has the line: $l"; done; }
said() { grep -qF -- "$1" "$D/out" || fail "hub-up.sh did not say: $1"; }
count() { # N LINE
  local n
  n="$(grep -cxF -- "$2" "$D/config/hub.toml" || true)"
  [ "$n" = "$1" ] || fail "hub.toml has $n of $2, not $1"
}
# The line after [[upstream.backup]] number N (1-based) is LINE.
backup_named() {
  local got
  got="$(grep -A1 -xF '[[upstream.backup]]' "$D/config/hub.toml" | grep -v -e '^\[\[' -e '^--$' | sed -n "$1p")"
  [ "$got" = "$2" ] || fail "backup $1 starts with $got, not $2"
}
# config-check on a copy of hub.toml that reads the scratch config/ for /etc/hashbridge/.
check() {
  sed "s#/etc/hashbridge/#$D/config/#g" "$D/config/hub.toml" > "$D/check.toml"
  "$HUB" --config "$D/check.toml" config-check > "$D/check.out" 2>&1 || fail "config-check failed"
}
checked() { grep -q -- "$1" "$D/check.out" || fail "config-check did not print: $1"; }
unchecked() { ! grep -q -- "$1" "$D/check.out" || fail "config-check printed: $1"; }

BASE=(--no-start --chain signet --host h.example)

# (a) A vetted pick by flag, standalone.
run a "$T/pools" "${BASE[@]}" --standalone --pool vetA=acct1
written
has 'path = "split"' '[split]' 'default = 100' '[upstream]' 'name = "vetA"' \
  'pool = "a.example:3333"' 'jds = "a.example:3334"' "authority_pubkey = \"$KEY_A\"" \
  'user_identity = "acct1"' 'scheme = "fpps"' 'pool_fee_bps = 250'
lacks 'path = "federation"' '[[upstream.backup]]' '[sidecar]'
count 1 "payout_address = \"$ADDR\""
check
checked '^# upstream pool 0 vetA: '
unchecked '^# upstream pool 1 '
echo "ok a: a vetted pool by flag"

# (b) The wizard: a custom pool, then vetB as its backup by number, on the custom pool's
# account. The answers, a line each in the wizard's order.
REST=('' '' '' '' '' '' '' '' '') # private farm, share interval, receipt days, prune, BDK,
                                  # donation, own relay, relays, TLS
ANSWERS=(
  '' '' s                                                 # chain, host, mode
  c mypool my.example:3333 my.example:3334 "$KEY_C" 150   # a custom pool
  hubacct                                                 # its account
  2 ''                                                    # a backup: vetB, the same account
  ''                                                      # no more backups
  ''                                                      # no limit on what it owes
  "${REST[@]}" w                                          # write only
)
run b "$T/pools" --wizard "${BASE[@]}" < <(printf '%s\n' "${ANSWERS[@]}")
written
said 'Mine for an FPPS pool upstream?'
said '1) vetA: fee 250 bps, verified 2026-12-01, sign up at https://a.example/signup'
said '2) vetB: fee 300 bps, verified 2026-11-01'
said 'Add a backup pool?'
said 'cannot be given as a flag'
has 'path = "split"' 'default = 100' '[upstream]' 'name = "mypool"' \
  'pool = "my.example:3333"' 'jds = "my.example:3334"' "authority_pubkey = \"$KEY_C\"" \
  'user_identity = "hubacct"' 'pool_fee_bps = 150'
count 1 '[[upstream.backup]]'
backup_named 1 'name = "vetB"'
has 'pool = "b.example:3333"' 'pool_fee_bps = 300'
count 2 'user_identity = "hubacct"'
check
checked '^# upstream pool 0 mypool: '
checked '^# upstream pool 1 vetB: '
said 'Note: backup vetB charges 300 bps, above primary mypool (150 bps)'
checked '^# warning: upstream backup vetB charges 300 bps, above primary 150 bps'
echo "ok b: the wizard, a custom pool and a vetted backup"

# (c) A backup by flag.
run c "$T/pools" "${BASE[@]}" --standalone --pool vetA=acct1 --pool vetB=acct2
written
has 'name = "vetA"' 'user_identity = "acct1"' 'user_identity = "acct2"'
count 1 '[[upstream.backup]]'
backup_named 1 'name = "vetB"'
check
checked '^# upstream pool 0 vetA: '
checked '^# upstream pool 1 vetB: '
said 'Note: backup vetB charges 300 bps, above primary vetA (250 bps)'
checked '^# warning: upstream backup vetB charges 300 bps, above primary 250 bps'
echo "ok c: a backup by flag"

# (d) The wizard on a chain with no vetted pool, choosing none: the config as without pools.
run d "$T/empty" --wizard "${BASE[@]}" < <(printf '%s\n' '' '' s '' "${REST[@]}" w)
written
said 'No pool has been vetted for signet yet'
has 'path = "federation"'
lacks 'path = "split"' '[split]' '[upstream]'
check
unchecked '^# upstream pool'
echo "ok d: the wizard with an empty list, no pool"

# (e) A federated hub: split=auto by default, with the node's read API and strict node.toml.
run e "$T/pools" "${BASE[@]}" --first-node --pool vetA=acct1
written
has 'path = "split"' 'default = "auto"' '[sidecar]' 'api_url = "node:46884"' 'api_user = "hb"' '[upstream]' \
  'params_file = "/etc/hashbridge/network.toml"'
grep -qE '^api_password = ".+"$' "$D/config/hub.toml" || fail "hub.toml missing api_password"
[ -f "$D/config/node.toml" ] || fail "no config/node.toml written"
grep -qxF 'auth_user = "hb"' "$D/config/node.toml" || fail "node.toml missing auth_user"
grep -qE '^auth_token = "[0-9a-f]+\$[0-9a-f]+"$' "$D/config/node.toml" || fail "node.toml missing salt\$hmac auth_token"
! grep -qE '^dns_seed[[:space:]]*=' "$D/config/node.toml" || fail "node.toml contains obsolete dns_seed"
grep -qxF 'dns_seeds = []' "$D/config/node.toml" || fail "node.toml missing dns_seeds = []"
check
checked '^# upstream pool 0 vetA: '
echo "ok e: a federated hub, split=auto and dns_seeds = [] in node.toml"

# (f) A name the list does not have.
run f "$T/pools" "${BASE[@]}" --standalone --pool nosuch=acct
[ "$RC" != 0 ] || fail "hub-up.sh took a pool the list does not have"
said 'no vetted pool nosuch'
[ ! -f "$D/config/hub.toml" ] || fail "hub.toml written"
echo "ok f: an unknown pool refused"

# (g) split=auto needs the node's read API: refused standalone.
run g "$T/pools" "${BASE[@]}" --standalone --pool vetA=acct1 --split-default auto
[ "$RC" != 0 ] || fail "hub-up.sh took --split-default auto with --standalone"
said '--split-default auto'
[ ! -f "$D/config/hub.toml" ] || fail "hub.toml written"
echo "ok g: --split-default auto refused standalone"

# (h) A fixed default on a federated hub, written as an integer.
run h "$T/pools" "${BASE[@]}" --first-node --pool vetB=acct2 --split-default 040
written
has 'default = 40' 'name = "vetB"'
check
echo "ok h: --split-default 40"

# (i) NODE_COMMIT pinning against a temp NODE_SRC git repository.
mkdir -p "$T/node-repo" "$T/node-nongit"
git -C "$T/node-repo" init -q
touch "$T/node-repo/README"
git -C "$T/node-repo" add README
git -C "$T/node-repo" -c user.name=test -c user.email=test@example.com -c commit.gpgsign=false commit -q -m "node init"
NODE_HEAD="$(git -C "$T/node-repo" rev-parse HEAD)"

# Mismatch fails fast with expected, actual HEAD, and NODE_COMMIT=any hint.
NODE_SRC="$T/node-repo" run i_mismatch "$T/pools" "${BASE[@]}" --first-node
[ "$RC" != 0 ] || fail "hub-up.sh accepted mismatched NODE_SRC HEAD"
said "$NODE_HEAD"
EXPECTED_NODE="$(sed -n 's/^DEFAULT_NODE_COMMIT="\([^"]*\)".*/\1/p' scripts/hub-up.sh)"
said "expected $EXPECTED_NODE"
said "NODE_COMMIT=any"
[ ! -f "$D/config/hub.toml" ] || fail "hub.toml written on NODE_COMMIT mismatch"

# Exact match via NODE_COMMIT env succeeds and persists NODE_COMMIT in .env.
NODE_SRC="$T/node-repo" NODE_COMMIT="$NODE_HEAD" run i_match "$T/pools" "${BASE[@]}" --first-node
written
grep -qxF "NODE_COMMIT='$NODE_HEAD'" "$D/.env" || fail ".env missing NODE_COMMIT"

# Unambiguous >=7 char prefix via --node-commit succeeds and persists in .env.
NODE_SRC="$T/node-repo" run i_prefix "$T/pools" "${BASE[@]}" --first-node --node-commit "${NODE_HEAD:0:7}"
written
grep -qxF "NODE_COMMIT='${NODE_HEAD:0:7}'" "$D/.env" || fail ".env missing prefix NODE_COMMIT"

# NODE_COMMIT=any bypasses git HEAD check and persists in .env.
NODE_SRC="$T/node-repo" NODE_COMMIT=any run i_any "$T/pools" "${BASE[@]}" --first-node
written
grep -qxF "NODE_COMMIT='any'" "$D/.env" || fail ".env missing NODE_COMMIT='any'"
grep -qxF "NODE_SRC='$T/node-repo'" "$D/.env" || fail ".env missing NODE_SRC"

# Re-running in the same dir without repeating --node-commit or NODE_SRC reuses .env values.
run i_any "$T/pools" "${BASE[@]}" --first-node
written
NODE_SRC="$T/node-repo" run i_any "$T/pools" "${BASE[@]}" --first-node
written

# --node-commit any --no-start persisted to .env and reused on subsequent start/re-run without --node-commit.
NODE_SRC="$T/node-repo" run i_roundtrip "$T/pools" --no-start --chain signet --host h.example --first-node --node-commit any
written
grep -qxF "NODE_COMMIT='any'" "$D/.env" || fail ".env missing NODE_COMMIT='any' from --node-commit"
DOCKER_LOG="$T/docker-rt.log" run i_roundtrip "$T/pools" --chain signet --host h.example --first-node
written
grep -qE "compose --profile federation run --rm --no-deps --user 0:0 --entrypoint chown node -R [0-9]+:[0-9]+ /p2poolv2" "$T/docker-rt.log" ||
  fail "roundtrip start missing node /p2poolv2 chown"

# Non-git NODE_SRC skips the git rev-parse check.
NODE_SRC="$T/node-nongit" run i_nongit "$T/pools" "${BASE[@]}" --first-node
written
! grep -q '^NODE_COMMIT=' "$D/.env" || fail ".env should omit default NODE_COMMIT when unset"

# Invalid NODE_COMMIT rejected.
run i_bad "$T/pools" "${BASE[@]}" --standalone --node-commit not-a-sha
[ "$RC" != 0 ] || fail "hub-up.sh accepted invalid NODE_COMMIT"
said "NODE_COMMIT must be"
echo "ok i: NODE_COMMIT verification and .env persistence"

# (j) Starting federation profile chowns both /data/hub and node /p2poolv2; standalone only /data/hub.
DOCKER_LOG="$T/docker-fed.log" NODE_SRC="$T/node-nongit" run j_fed "$T/pools" --chain signet --host h.example --first-node
written
grep -qE "compose --profile hub run --rm --no-deps --user 0:0 --entrypoint chown hub -R [0-9]+:[0-9]+ /data/hub" "$T/docker-fed.log" ||
  fail "missing hub /data/hub chown in federation start"
grep -qE "compose --profile federation run --rm --no-deps --user 0:0 --entrypoint chown node -R [0-9]+:[0-9]+ /p2poolv2" "$T/docker-fed.log" ||
  fail "missing node /p2poolv2 chown in federation start"

DOCKER_LOG="$T/docker-solo.log" run j_solo "$T/pools" --chain signet --host h.example --standalone
written
grep -qE "compose --profile hub run --rm --no-deps --user 0:0 --entrypoint chown hub -R [0-9]+:[0-9]+ /data/hub" "$T/docker-solo.log" ||
  fail "missing hub /data/hub chown in standalone start"
! grep -q "/p2poolv2" "$T/docker-solo.log" || fail "standalone start should not chown node /p2poolv2"
echo "ok j: hub and node volume chown on start"

# (k) dns_seeds propagation from network.toml + --dns-seed into config/node.toml (deduped).
cat > "$T/seeded-signet.toml" <<'EOF'
schema = 1
chain = "signet"
share_interval_secs = 10
asert_halflife_secs = 600
window_shares = 120960
maturity_skip = 6048
uncle_depth = 3
max_payees = 256
max_outputs = 500
dust_sats = 546
floor_bits = "1b384bd7"
genesis_time = 1776855600
genesis_share_hash = "e8c85565a9e955390bab5a2ce462c4c0a322d821c3ad0e1ade393e9c85896703"
seeds = ["/dns4/seed1.example/tcp/6884"]
dns_seeds = ["dns1.example:6884", "dns2.example:6884"]
EOF
run k_dns "$T/pools" "${BASE[@]}" --params "$T/seeded-signet.toml" --peer /dns4/seed1.example/tcp/6884 --peer /dns4/seed2.example/tcp/6884 --dns-seed dns2.example:6884 --dns-seed dns3.example:6884
written
grep -qxF 'dial_peers = ["/dns4/seed1.example/tcp/6884", "/dns4/seed2.example/tcp/6884"]' "$D/config/node.toml" || {
  cat "$D/config/node.toml" >&2; fail "dial_peers mismatch"; }
grep -qxF 'dns_seeds = ["dns2.example:6884", "dns3.example:6884", "dns1.example:6884"]' "$D/config/node.toml" || {
  cat "$D/config/node.toml" >&2; fail "dns_seeds mismatch"; }

# --dns-seed alone satisfies peer requirement without --peer.
run k_dns_only "$T/pools" "${BASE[@]}" --dns-seed solo-dns.example:6884
written
grep -qxF 'dial_peers = []' "$D/config/node.toml" || fail "expected empty dial_peers"
grep -qxF 'dns_seeds = ["solo-dns.example:6884"]' "$D/config/node.toml" || fail "expected solo-dns in node.toml"

# Malformed --dns-seed is rejected (including sed/LDH injection attempts).
for bad_dns in 'bad-no-port' 'x|w/tmp/pwned:1' 'a&b:1' '-bad.example:6884' 'user@host:6884'; do
  run k_bad_dns "$T/pools" "${BASE[@]}" --dns-seed "$bad_dns"
  [ "$RC" != 0 ] || fail "hub-up.sh accepted malformed --dns-seed: $bad_dns"
  said "a dns seed is host:port"
  RC=0
  bash "$D/scripts/new-network.sh" --chain signet --out "$D/net.toml" --dns-seed "$bad_dns" > "$D/nn.out" 2>&1 || RC=$?
  [ "$RC" != 0 ] || fail "new-network.sh accepted malformed --dns-seed: $bad_dns"
done
echo "ok k: dns_seeds propagation, dedupe, and validation"

# (k2) The node is built with the file's ruleset. That file names none, so it is ruleset 1;
# the shipped one is ruleset 2. A value the node would not take is refused.
build_args() {
  local want
  for want in "HB_RULESET_VERSION='$2'" "HB_MAX_PAYEES='$3'" "HB_MAX_UNCLES='$4'"; do
    grep -qxF "$want" "$T/$1/.env" || fail "$1/.env does not have $want"
  done
}
build_args k_dns 1 256 3
build_args k_dns_only 2 16 3
for bad in 's/^max_uncles = .*/max_uncles = 4/' 's/^ruleset_version = .*/ruleset_version = 3/' 's/^max_payees = .*/max_payees = x/'; do
  sed "$bad" "$REPO/networks/signet.toml" > "$T/bad-ruleset.toml"
  run k_bad_ruleset "$T/pools" "${BASE[@]}" --params "$T/bad-ruleset.toml" --first-node
  [ "$RC" != 0 ] || fail "hub-up.sh accepted $bad"
done
RC=0
DOCKER_LOG="$T/docker-nn.log" bash "$REPO/scripts/new-network.sh" --chain signet --out "$T/nn.toml" --max-uncles 0 --genesis-time 1776855600 > "$T/nn.out" 2>&1 || RC=$?
[ "$RC" = 0 ] || { cat "$T/nn.out" >&2; fail "new-network.sh failed"; }
for want in RULESET_VERSION=2 MAX_PAYEES=16 MAX_UNCLES=0; do
  grep -q -- "--build-arg HASHBRIDGE_$want " "$T/docker-nn.log" || fail "new-network.sh did not build with $want"
done
grep -qx 'max_uncles = 0' "$T/nn.toml" && grep -qx 'ruleset_version = 2' "$T/nn.toml" || fail "new-network.sh wrote another ruleset"
run k_no_uncles "$T/pools" "${BASE[@]}" --params "$T/nn.toml" --first-node
written
build_args k_no_uncles 2 16 0
! bash "$REPO/scripts/new-network.sh" --chain signet --out "$T/nn4.toml" --max-uncles 4 >/dev/null 2>&1 || fail "new-network.sh accepted --max-uncles 4"
echo "ok k2: the node is built with the file's ruleset"

# (k3) --chain testnet4 takes the live ruleset-2 networks/testnet4.toml, while a ruleset-2 file
# carrying the retired legacy ruleset-1 Testnet4 genesis hash is still refused.
T4=(--chain testnet4 --host h.example --no-start)
LIVE=networks/testnet4.toml
LEGACY=networks/legacy/testnet4-v1.toml
run k_t4 "$T/pools" "${T4[@]}"
written
cmp -s "$D/config/network.toml" "$REPO/$LIVE" || fail "--chain testnet4 did not take $LIVE"
build_args k_t4 2 16 3
grep -qxF 'dial_peers = ["/dns4/hub1.testnet4.hashbridge.io/tcp/6884", "/dns4/hub2.testnet4.hashbridge.io/tcp/6884"]' "$D/config/node.toml" || fail "the live chain's seeds are not dialled"
sed -e 's/^genesis_share_hash = .*/genesis_share_hash = "90e2b7d6bc805f33247c18b2ae5ad3d0e33ca3f0eab647c2c3d895f2c3dd2e26"/' "$REPO/$LIVE" > "$T/bad-r2-on-v1.toml"
for how in "--peer /dns4/hub1.testnet4.hashbridge.io/tcp/6884" --first-node; do
  # shellcheck disable=SC2086
  run k_t4_bad "$T/pools" "${T4[@]}" --params "$T/bad-r2-on-v1.toml" $how
  [ "$RC" != 0 ] || fail "hub-up.sh took a ruleset-2 file onto the legacy ruleset-1 genesis ($how)"
  said "keeps ruleset 1"
  [ ! -e "$D/.env" ] && [ ! -e "$D/config/network.toml" ] || fail "configs written ($how)"
done
run k_t4_legacy "$T/pools" "${T4[@]}" --params "$LEGACY"
written
build_args k_t4_legacy 1 256 3

# An install keeps its own file: run again without --params it goes on with that one, another
# chain's file is refused, and so is a .env that builds the node by other rules.
again() {
  RC=0
  HB_POOLS_DIR="$T/pools" bash "$D/scripts/hub-up.sh" "$@" > "$D/out" 2>&1 || RC=$?
}
CASE=k_again; D="$T/k_no_uncles"
again "${BASE[@]}" --first-node
[ "$RC" = 0 ] || fail "hub-up.sh did not go on with the install's own parameter file"
cmp -s "$D/config/network.toml" "$T/nn.toml" || fail "config/network.toml changed"
again "${BASE[@]}" --params networks/signet.toml --first-node
[ "$RC" != 0 ] || fail "hub-up.sh took another chain's file on an existing install"
said "config/network.toml is kept"
sed -i "s/^HB_MAX_UNCLES=.*/HB_MAX_UNCLES='3'/" "$D/.env"
again "${BASE[@]}" --first-node
[ "$RC" != 0 ] || fail "hub-up.sh took a .env of other rules than the file's"
said ".env is kept"
# From before rulesets, .env names none: ruleset 1, which is right on a legacy ruleset-1 install.
D="$T/k_t4_legacy"
sed -i '/^HB_RULESET_VERSION=/d; /^HB_MAX_PAYEES=/d; /^HB_MAX_UNCLES=/d' "$D/.env"
again "${T4[@]}"
[ "$RC" = 0 ] || fail "hub-up.sh refused an install of the legacy chain from before rulesets"
D="$T/k_dns_only"
sed -i '/^HB_RULESET_VERSION=/d; /^HB_MAX_PAYEES=/d; /^HB_MAX_UNCLES=/d' "$D/.env"
again "${BASE[@]}" --dns-seed solo-dns.example:6884
[ "$RC" != 0 ] || fail "hub-up.sh would build a ruleset-1 node on a ruleset-2 chain"
said "ruleset 1"
echo "ok k3: the live Testnet4 chain keeps its own file, and an install its own"

# (l) scripts/join.sh --no-start preflight checks and hub-up.sh forwarding.
run_join() {
  CASE="$1"; D="$T/$1"
  local pools="$2"
  shift 2
  mkdir -p "$D"
  cp -r "$REPO/scripts" "$REPO/networks" "$D/"
  RC=0
  HB_POOLS_DIR="$pools" bash "$D/scripts/join.sh" "$@" > "$D/out" 2>&1 || RC=$?
}

# Refuses --first-node and --standalone.
run_join l_first "$T/pools" --no-start --host h.example --first-node
[ "$RC" != 0 ] || fail "join.sh accepted --first-node"
said "--first-node"
run_join l_solo "$T/pools" --no-start --host h.example --standalone
[ "$RC" != 0 ] || fail "join.sh accepted --standalone"
said "--standalone"

# Refuses when both params seeds/dns_seeds and CLI --peer/--dns-seed are empty.
run_join l_noseeds "$T/pools" --no-start --chain signet --host h.example
[ "$RC" != 0 ] || fail "join.sh succeeded with no seeds or peers"
said "Pass --peer"
[ ! -f "$D/config/hub.toml" ] || fail "hub.toml written when no seeds existed"

# Succeeds with default chain testnet4 (the live ruleset-2 file, its seeds + CLI --peer/--dns-seed).
run_join l_ok "$T/pools" --no-start --host h.example --peer /dns4/t4.example/tcp/6884 --dns-seed t4dns.example:6884
written
has 'chain = "testnet4"' 'params_file = "/etc/hashbridge/network.toml"'
grep -qxF 'dial_peers = ["/dns4/t4.example/tcp/6884", "/dns4/hub1.testnet4.hashbridge.io/tcp/6884", "/dns4/hub2.testnet4.hashbridge.io/tcp/6884"]' "$D/config/node.toml" || fail "join.sh missing dial_peers"
grep -qxF 'dns_seeds = ["t4dns.example:6884", "seed.testnet4.hashbridge.io:6884"]' "$D/config/node.toml" || fail "join.sh missing dns_seeds"
said '/ui/#/federation'
build_args l_ok 2 16 3
check

# --params https://... + --seed-api matching genesis_share_hash succeeds; mismatch fails.
T4_GENESIS="$(sed -n 's/^genesis_share_hash = "\(.*\)"/\1/p' "$REPO/networks/testnet4.toml" | tr -d '\r')"
CURL_DOWNLOAD_FILE="$T/seeded-signet.toml" CURL_CHAIN_INFO='{"genesis_blockhash":"e8c85565a9e955390bab5a2ce462c4c0a322d821c3ad0e1ade393e9c85896703"}' \
  run_join l_url_ok "$T/pools" --no-start --chain signet --host h.example --params https://seed.example/signet.toml --seed-api http://seed.example:46884
written
grep -qxF 'dns_seeds = ["dns1.example:6884", "dns2.example:6884"]' "$D/config/node.toml" || fail "join.sh --params URL missing dns_seeds"

CURL_CHAIN_INFO="{\"genesis_blockhash\":\"$(printf '0%.0s' {1..64})\"}" \
  run_join l_bad_api "$T/pools" --no-start --chain testnet4 --host h.example --peer /dns4/t4.example/tcp/6884 --seed-api http://seed.example:46884
[ "$RC" != 0 ] || fail "join.sh accepted mismatched --seed-api genesis_blockhash"
said "genesis_share_hash mismatch"
said "$T4_GENESIS"
[ ! -f "$D/config/hub.toml" ] || fail "hub.toml written on --seed-api mismatch"

# Rejects @ userinfo in --params and --seed-api URLs, and LDH/sed-injection --dns-seed values.
run_join l_bad_params_at "$T/pools" --no-start --host h.example --params "http://127.0.0.1:80@evil.example/net.toml" --peer /dns4/t4.example/tcp/6884
[ "$RC" != 0 ] || fail "join.sh accepted @ userinfo in --params"
said "credentials/@ not allowed"

run_join l_bad_api_at "$T/pools" --no-start --host h.example --peer /dns4/t4.example/tcp/6884 --seed-api "http://user:pass@seed.example:46884"
[ "$RC" != 0 ] || fail "join.sh accepted @ userinfo in --seed-api"
said "without credentials"

run_join l_bad_dns "$T/pools" --no-start --host h.example --dns-seed 'x|w/tmp/pwned:1'
[ "$RC" != 0 ] || fail "join.sh accepted injection --dns-seed"
said "invalid --dns-seed"
echo "ok l: scripts/join.sh preflight, URL params, --seed-api, and forwarding"

# (m) Amendment 50: a vetted Stratum V1 pool by flag, with a vetted SV2 backup. The SV1
# pool's table says protocol = "sv1" and has no jds or authority_pubkey; the SV2 one is
# written as before; hb-hub takes both. Then the wizard's v: a custom Stratum V1 pool.
mkdir -p "$T/pools-sv1"
cat > "$T/pools-sv1/signet.toml" <<EOF
# Test pools, one of them Stratum V1.

[[pool]]
name = "vetV1"
protocol = "sv1"   # btcpool-style FPPS
mining_url = "v1.example:3333"
scheme = "fpps"
pool_fee_bps = 200
verified = "2026-12-02"
verified_with = "0.2.0"

[[pool]]
name = "vetA"
mining_url = "a.example:3334"
jds_url = "a.example:3335"
authority_pubkey = "$KEY_A"
scheme = "fpps"
pool_fee_bps = 250
verified = "2026-12-01"
verified_with = "0.2.0"
EOF
run m "$T/pools-sv1" "${BASE[@]}" --standalone --pool vetV1=acct.worker1 --pool vetA=acct1
written
has '[upstream]' 'name = "vetV1"' 'pool = "v1.example:3333"' 'protocol = "sv1"' \
  'user_identity = "acct.worker1"' 'pool_fee_bps = 200' \
  'pool = "a.example:3334"' 'jds = "a.example:3335"' "authority_pubkey = \"$KEY_A\""
count 1 'protocol = "sv1"'
count 1 '[[upstream.backup]]'
backup_named 1 'name = "vetA"'
count 1 'jds = "a.example:3335"'
! grep -q '^password' "$D/config/hub.toml" || fail "hub.toml has a password"
check
checked '^# upstream pool 0 vetV1: '
checked '^# upstream pool 1 vetA: '
# An SV1 entry with a JDS is not as pools/README.md says.
mkdir -p "$T/pools-bad"
sed 's/^protocol = "sv1".*/protocol = "sv1"\njds_url = "v1.example:3334"/' "$T/pools-sv1/signet.toml" > "$T/pools-bad/signet.toml"
run m_bad "$T/pools-bad" "${BASE[@]}" --standalone --pool vetV1=acct1
[ "$RC" != 0 ] || fail "hub-up.sh took an sv1 pool with a jds_url"
said 'is not as pools/README.md says'
ANSWERS=(
  '' '' s                                                 # chain, host, mode
  v myv1 myv1.example:3333 120                            # a custom Stratum V1 pool
  hubacct                                                 # its account
  1 ''                                                    # a backup: vetV1, the same account
  ''                                                      # no more backups
  ''                                                      # no limit on what it owes
  "${REST[@]}" w                                          # write only
)
run m_wizard "$T/pools-sv1" --wizard "${BASE[@]}" < <(printf '%s\n' "${ANSWERS[@]}")
written
said '1) vetV1: fee 200 bps, verified 2026-12-02, Stratum V1'
has 'name = "myv1"' 'pool = "myv1.example:3333"' 'pool_fee_bps = 120' 'name = "vetV1"'
count 2 'protocol = "sv1"'
count 2 'user_identity = "hubacct"'
lacks 'jds = ""' 'authority_pubkey = ""'
check
checked '^# upstream pool 0 myv1: '
checked '^# upstream pool 1 vetV1: '
echo "ok m: Stratum V1 pools, vetted by flag and custom in the wizard"

# (n) Amendment 54: --mint. The seed, the [ehash] section, .env's gate, mintd's env file
# with two valid, distinct BIP-39 mnemonics and the RPC password, and its config; a
# start brings up the mint profile; a re-run keeps every secret; mainnet needs
# HB_ALLOW_MAINNET_EHASH as well. HB_MINTD_OUT, if set, receives the written mintd files
# (for cdk-mintd config validate in its own image).
mapfile -t BIP39 < <(tr -d '\r' < "$REPO/scripts/bip39-english.txt")
[ ${#BIP39[@]} = 2048 ] || { echo "FAIL: scripts/bip39-english.txt has ${#BIP39[@]} words" >&2; exit 1; }
declare -A BIP39_AT=()
for i in "${!BIP39[@]}"; do BIP39_AT[${BIP39[i]}]=$i; done
bip39_ok() { # "12 words": each in the list, and the checksum right
  local w i b idx bits="" hex="" sum
  # shellcheck disable=SC2086
  set -- $1
  [ $# = 12 ] || return 1
  for w; do
    idx="${BIP39_AT[$w]:-}"
    [ -n "$idx" ] || return 1
    for ((b = 10; b >= 0; b--)); do bits+="$(((idx >> b) & 1))"; done
  done
  for ((i = 0; i < 128; i += 4)); do hex+="$(printf '%x' "$((2#${bits:i:4}))")"; done
  sum="$(printf "$(printf '%s' "$hex" | sed 's/../\\x&/g')" | openssl dgst -sha256 | awk '{print $NF}')"
  [ "$((16#${sum:0:1}))" = "$((2#${bits:128:4}))" ]
}
bip39_ok "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" ||
  { echo "FAIL: bip39_ok refuses the BIP-39 test vector" >&2; exit 1; }
! bip39_ok "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon" ||
  { echo "FAIL: bip39_ok takes a bad checksum" >&2; exit 1; }
mode() { stat -c %a "$1"; }
envline() { sed -n "s/^$1=//p" "$2"; }
DOCKER_LOG="$T/docker-mint.log" run n "$T/pools" --chain signet --host h.example --standalone --mint
written
has '[ehash]' 'enabled = true' 'seed_file = "/etc/hashbridge/ehash.seed"'
count 1 '[ehash]'
grep -qxF "HB_EXPERIMENTAL_EHASH='1'" "$D/.env" || fail ".env has no HB_EXPERIMENTAL_EHASH='1'"
! grep -q '^HB_ALLOW_MAINNET_EHASH=' "$D/.env" || fail ".env allows mainnet eHash on signet"
grep -qxE '[0-9a-f]{64}' "$D/config/ehash.seed" && [ "$(wc -l < "$D/config/ehash.seed")" = 1 ] ||
  fail "config/ehash.seed is not 64 hex digits and a newline"
[ "$(mode "$D/config/ehash.seed")" = 600 ] || fail "config/ehash.seed is mode $(mode "$D/config/ehash.seed")"
[ "$(mode "$D/config/mintd.env")" = 600 ] || fail "config/mintd.env is mode $(mode "$D/config/mintd.env")"
M1="$(envline CDK_MINTD_MNEMONIC "$D/config/mintd.env")"
M2="$(envline CDK_MINTD_BDK_MNEMONIC "$D/config/mintd.env")"
bip39_ok "$M1" || fail "CDK_MINTD_MNEMONIC is not a valid 12-word BIP-39 mnemonic"
bip39_ok "$M2" || fail "CDK_MINTD_BDK_MNEMONIC is not a valid 12-word BIP-39 mnemonic"
[ "$M1" != "$M2" ] || fail "the two mnemonics are the same"
[ "$(envline HB_RPC_PASSWORD "$D/config/mintd.env")" = "$(sed -n "s/^RPCPASS='\(.*\)'$/\1/p" "$D/.env")" ] ||
  fail "config/mintd.env's HB_RPC_PASSWORD is not the RPC password"
for l in 'payment_backend = []' 'listen_port = 8085' 'mnemonic = "env:CDK_MINTD_MNEMONIC"' \
  'onchain_backend = "bdk"' 'mnemonic = "env:CDK_MINTD_BDK_MNEMONIC"' 'network = "signet"' \
  'chain_source_type = "bitcoind_rpc"' 'bitcoind_rpc_host = "bitcoind"' 'bitcoind_rpc_port = 38332' \
  'bitcoind_rpc_user = "hb"' 'bitcoind_rpc_password = "env:HB_RPC_PASSWORD"' 'engine = "sqlite"' \
  'url = "http://h.example:8085/"'; do
  grep -qxF -- "$l" "$D/config/mintd.toml" || fail "mintd.toml has no line: $l"
done
grep -q -- "--profile mint" "$T/docker-mint.log" || fail "the start did not bring up the mint profile"
check
checked '^# ehash: experimental mode B enabled'
if [ -n "${HB_MINTD_OUT:-}" ]; then cp "$D/config/mintd.toml" "$D/config/mintd.env" "$HB_MINTD_OUT/"; fi
SEED="$(cat "$D/config/ehash.seed")"
run n "$T/pools" --no-start --chain signet --host h.example --standalone
written
count 1 '[ehash]'
[ "$(cat "$D/config/ehash.seed")" = "$SEED" ] || fail "a re-run replaced the mint's seed"
[ "$(envline CDK_MINTD_MNEMONIC "$D/config/mintd.env")" = "$M1" ] || fail "a re-run replaced mintd's mnemonic"
# A hub written without --mint gains the section on a run with it.
run n_late "$T/pools" "${BASE[@]}" --standalone
written
lacks '[ehash]'
[ ! -e "$D/config/mintd.env" ] || fail "mintd.env written without --mint"
run n_late "$T/pools" "${BASE[@]}" --standalone --mint
written
count 1 '[ehash]'
HB_ALLOW_MAINNET=1 run n_main "$T/pools" --no-start --chain mainnet --host h.example --standalone --mint
[ "$RC" != 0 ] || fail "--mint on mainnet without HB_ALLOW_MAINNET_EHASH"
said 'HB_ALLOW_MAINNET_EHASH'
[ ! -e "$D/config/hub.toml" ] || fail "hub.toml written for a refused mainnet mint"
# The gate is "1", as the hub reads it: any other value is refused here too.
HB_ALLOW_MAINNET=1 HB_ALLOW_MAINNET_EHASH=yes run n_main_yes "$T/pools" --no-start --chain mainnet --host h.example --standalone --mint
[ "$RC" != 0 ] || fail "--mint on mainnet with HB_ALLOW_MAINNET_EHASH=yes"
said 'HB_ALLOW_MAINNET_EHASH'
# mintd's port is checked as every other port is.
for p in 0 65536 99999 8085x; do
  HB_MINTD_PORT=$p run n_port "$T/pools" --no-start --chain signet --host h.example --standalone --mint
  [ "$RC" != 0 ] || fail "HB_MINTD_PORT=$p taken"
  said 'HB_MINTD_PORT'
done
HB_ALLOW_MAINNET=1 HB_ALLOW_MAINNET_EHASH=1 run n_main2 "$T/pools" --no-start --chain mainnet --host h.example --standalone --mint
written
grep -qxF "HB_ALLOW_MAINNET_EHASH='1'" "$D/.env" || fail ".env has no HB_ALLOW_MAINNET_EHASH='1'"
grep -qxF 'network = "bitcoin"' "$D/config/mintd.toml" || fail "mainnet mintd.toml is not on network bitcoin"
echo "ok n: --mint writes the mint's seed, section, gate and mintd's files"

# p) On mainnet a pool takes a limit on what the hub may owe for its work (amendment 62).
cp "$T/pools/signet.toml" "$T/pools/mainnet.toml"
P_MAIN=(--no-start --chain mainnet --host h.example --standalone --pool vetA=acct1)
HB_ALLOW_MAINNET=1 run p_none "$T/pools" "${P_MAIN[@]}"
[ "$RC" != 0 ] || fail "a mainnet pool without --max-unsettled-sats"
said '--max-unsettled-sats'
[ ! -e "$D/config/hub.toml" ] || fail "hub.toml written for a refused mainnet pool"
HB_ALLOW_MAINNET=1 run p_main "$T/pools" "${P_MAIN[@]}" --max-unsettled-sats 5000000
written
has '[upstream]' 'allow_operator_fpps = true' 'max_unsettled_sats = 5000000'
for n in 0 x -5; do
  run p_bad "$T/pools" "${BASE[@]}" --standalone --pool vetA=acct1 --max-unsettled-sats $n
  [ "$RC" != 0 ] || fail "--max-unsettled-sats $n taken"
done
run p_nopool "$T/pools" "${BASE[@]}" --standalone --max-unsettled-sats 5
[ "$RC" != 0 ] || fail "--max-unsettled-sats without a pool"
run p_signet "$T/pools" "${BASE[@]}" --standalone --pool vetA=acct1 --pool vetB=acct2 --max-unsettled-sats 70000
written
has 'max_unsettled_sats = 70000'
check
echo "ok p: a limit on what the hub owes for pools' work, needed on mainnet"

# o) Upgrade hint when an existing federated config/node.toml lacks [api] auth_token (Z4 / R5).
run o "$T/pools" "${BASE[@]}" --first-node
written
sed -i '/^auth_token[[:space:]]*=/d' "$D/config/node.toml"
run o "$T/pools" "${BASE[@]}" --first-node
written
said "existing config/node.toml has no [api] auth_token"
echo "ok o: upgrade hint printed when existing node.toml lacks auth_token"

for mode in tls plain disabled solo; do
  expected=false
  case "$mode" in
    tls) opts=(--first-node --tls); expected=true ;;
    plain) opts=(--first-node) ;;
    disabled) opts=(--first-node --tls --no-node-api) ;;
    solo) opts=(--standalone --tls) ;;
  esac
  run "gateway_$mode" "$T/pools" "${BASE[@]}" "${opts[@]}"
  [ "$RC" = 0 ] || fail "gateway $mode"
  grep -qx "HB_NODE_API='$expected'" "$D/.env" || fail "gateway env $mode"
  proxies='[]'
  [ "$expected" = false ] || proxies='["10.233.248.2/32"]'
  [ "$mode" = solo ] || grep -qxF "trusted_proxies = $proxies" "$D/config/node.toml" || fail "proxy $mode"
done
grep -qF 'ipv4_address: 10.233.248.2' "$REPO/docker-compose.yml" || fail "Caddy trusted IP"
grep -qF 'aliases: [node-audit]' "$REPO/docker-compose.yml" || fail "audit network alias"
grep -qF 'reverse_proxy node-audit:46884' "$REPO/docker/Caddyfile" || fail "audit proxy network"
grep -qF 'header_up X-Forwarded-For {http.request.remote.host}' "$REPO/docker/Caddyfile" || fail "audit client address"
echo "ok V6 gateway profile matrix"

# (q) Add-6, Add-7, Add-11, Add-18: .env persistence across re-runs (mainnet, custom ports,
# CRLF/quoted values, non-sourcing safety, chmod 600 tightening, --build/--pull flags).
HB_ALLOW_MAINNET=1 HB_ALLOW_MAINNET_EHASH=1 HB_API_PORT=9080 HB_STRATUM_PORT=4333 \
  HB_GRAFANA_PORT=4000 HB_RELAY_PORT=8777 \
  run q_persist "$T/pools" --no-start --chain mainnet --host h.example --standalone --mint
written
[ "$(mode "$D/.env")" = 600 ] || fail "initial .env mode is not 600"
chmod 644 "$D/.env"
# Add CRLF, double quotes, and a shell-injection trap to .env; re-run without env vars.
printf 'HB_API_PORT="9081"\r\nHB_SAFE_TRAP="$(touch %s/pwned)"\r\n' "$D" >> "$D/.env"
DOCKER_LOG="$T/docker-q.log" run q_persist "$T/pools" --chain mainnet --host h.example --standalone
written
[ ! -e "$D/pwned" ] || fail "hub-up.sh executed shell code from .env!"
[ "$(mode "$D/.env")" = 600 ] || fail "Add-7: re-run did not tighten .env back to 600 (got $(mode "$D/.env"))"
said "http://127.0.0.1:9081/ui/"
said "stratum+tcp://h.example:4333"
said "http://127.0.0.1:4000/"
grep -q -- "up -d --build" "$T/docker-q.log" || fail "Add-11: default local start missing --build"
# Explicit caller env overrides .env, and --no-build / --pull flags work.
DOCKER_LOG="$T/docker-q-ov.log" HB_API_PORT=9099 run q_persist "$T/pools" --chain mainnet --host h.example --standalone --no-build
written
said "http://127.0.0.1:9099/ui/"
grep -q -- "up -d --no-build" "$T/docker-q-ov.log" || fail "--no-build missing from compose up"
DOCKER_LOG="$T/docker-q-pull.log" run q_persist "$T/pools" --chain mainnet --host h.example --standalone --pull
written
grep -q -- "compose --profile hub --profile mint pull --ignore-buildable" "$T/docker-q-pull.log" || fail "--pull did not pass --ignore-buildable"
! grep -qE "pull (hub|node|bitcoind)$" "$T/docker-q-pull.log" || fail "--pull tried to pull local buildable service without HB_IMAGE/HB_NODE_IMAGE"
DOCKER_LOG="$T/docker-q-pull-img.log" HB_IMAGE=ghcr.io/x/hub:1 run q_persist "$T/pools" --chain mainnet --host h.example --standalone --pull
written
grep -q -- "compose --profile hub --profile mint pull --ignore-buildable" "$T/docker-q-pull-img.log" || fail "--pull with HB_IMAGE missing --ignore-buildable"
grep -q -- "compose --profile hub --profile mint pull hub" "$T/docker-q-pull-img.log" || fail "--pull with HB_IMAGE did not pull hub"
# R10: --build auto builds any active service lacking a prebuilt image override.
DOCKER_LOG="$T/docker-q-auto-nodeimg.log" HB_NODE_IMAGE=ghcr.io/x/node:1 run q_persist "$T/pools" --chain mainnet --host h.example --standalone
written
grep -q -- "up -d --build" "$T/docker-q-auto-nodeimg.log" || fail "R10: standalone auto with HB_NODE_IMAGE skipped --build for hub/bitcoind"
DOCKER_LOG="$T/docker-q-auto-hubimg.log" HB_IMAGE=ghcr.io/x/hub:1 run q_persist "$T/pools" --chain mainnet --host h.example --standalone
written
grep -q -- "compose --profile hub --profile mint build bitcoind" "$T/docker-q-auto-hubimg.log" || fail "R10: standalone auto with HB_IMAGE did not build bitcoind"
grep -q -- "up -d --no-build" "$T/docker-q-auto-hubimg.log" || fail "R10: standalone auto with HB_IMAGE rebuilt overridden hub"
DOCKER_LOG="$T/docker-fed-hubimg.log" NODE_SRC="$T/node-nongit" HB_IMAGE=ghcr.io/x/hub:1 run j_fed "$T/pools" --chain signet --host h.example --first-node
written
grep -q -- "compose --profile hub --profile federation build bitcoind node" "$T/docker-fed-hubimg.log" || fail "R10: fed auto with HB_IMAGE did not build bitcoind and node"
grep -q -- "up -d --no-build" "$T/docker-fed-hubimg.log" || fail "R10: fed auto with HB_IMAGE should pass --no-build after selective build"
# CRLF + double-quoted RPCPASS in .env produces clean hub.toml without CR.
mkdir -p "$T/q_crlf/config"
cp -r "$REPO/scripts" "$REPO/networks" "$T/q_crlf/"
printf 'RPCPASS="crlfsecret"\r\nHB_GENESIS_TIME=1776855600\r\nHB_RULESET_VERSION=2\r\nHB_MAX_PAYEES=16\r\nHB_MAX_UNCLES=3\r\n' > "$T/q_crlf/.env"
chmod 644 "$T/q_crlf/.env"
CASE=q_crlf; D="$T/q_crlf"; RC=0
HB_POOLS_DIR="$T/pools" bash "$D/scripts/hub-up.sh" --no-start --chain signet --host h.example --standalone > "$D/out" 2>&1 || RC=$?
written
grep -qxF 'rpc_password = "crlfsecret"' "$D/config/hub.toml" || fail "Add-18: CRLF/quoted RPCPASS mangled in hub.toml"
[ "$(mode "$D/.env")" = 600 ] || fail "Add-7: existing .env not tightened to 600"
find "$D" -maxdepth 2 -name '*.tmp.*' | grep -q . && fail "Add-11: leftover temp files found" || true
echo "ok q: .env persistence, safe parsing, chmod 600 tightening, and build/pull flags"

# (r) Add-10: join.sh forwards --max-unsettled-sats, --mint, --no-node-api and reads
# persisted HB_ALLOW_MAINNET from .env on re-runs.
mkdir -p "$T/r_join/scripts"
HB_ALLOW_MAINNET=1 HB_ALLOW_MAINNET_EHASH=1 \
  run_join r_join "$T/pools" --no-start --chain mainnet --host h.example \
  --peer /dns4/seed.example/tcp/6884 --pool vetA=acct1 --max-unsettled-sats 5000000 \
  --mint --tls --no-node-api
written
has '[upstream]' 'allow_operator_fpps = true' 'max_unsettled_sats = 5000000' '[ehash]' 'enabled = true'
grep -qxF "HB_NODE_API='false'" "$D/.env" || fail "Add-10: join.sh did not forward --no-node-api"
# Re-run join.sh on mainnet without HB_ALLOW_MAINNET in caller env (reads from .env).
RC=0
HB_POOLS_DIR="$T/pools" bash "$D/scripts/join.sh" --no-start --chain mainnet --host h.example \
  --peer /dns4/seed.example/tcp/6884 > "$D/out" 2>&1 || RC=$?
written
echo "ok r: join.sh forwards --max-unsettled-sats, --mint, --no-node-api and reads .env HB_ALLOW_MAINNET"

# (s) Add-16: hub-up.sh exits non-zero when /health stays down, and compose has healthchecks & node-resync.
CURL_FAIL=1 HB_HEALTH_WAIT_SECS=1 run s_health "$T/pools" --chain signet --host h.example --standalone
[ "$RC" != 0 ] || fail "Add-16: hub-up.sh exited 0 when /health never came up"
said "docker compose ps"
grep -qF 'stop_grace_period: 30s' "$REPO/docker-compose.yml" || fail "Add-16: missing stop_grace_period"
grep -qF 'http://127.0.0.1:8080/health' "$REPO/docker-compose.yml" || fail "Add-16: missing hub healthcheck"
grep -qF 'http://127.0.0.1:46884/health' "$REPO/docker-compose.yml" || fail "Add-16: missing node healthcheck"
grep -qF 'profiles: ["node-resync"]' "$REPO/docker-compose.yml" || fail "Add-8: missing node-resync profile"
echo "ok s: non-zero exit on /health timeout and compose healthchecks/node-resync"

# (t) M1-pool: mainnet --first-node writes network = "main" and url = "http://bitcoind:8332"
# in config/node.toml, and chain = "mainnet" in config/hub.toml.
sed "s/^genesis_time = .*/genesis_time = $(date +%s)/" "$REPO/networks/mainnet.toml" > "$T/fresh-mainnet.toml"
STUB_ADDR=bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq HB_ALLOW_MAINNET=1 \
  run t_mainnet_node "$T/pools" --no-start --chain mainnet --first-node --params "$T/fresh-mainnet.toml" --host main.example
written
has 'chain = "mainnet"' 'payout_address = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"'
[ -f "$D/config/node.toml" ] || fail "no config/node.toml written"
grep -qxF 'network = "main"' "$D/config/node.toml" || fail "mainnet node.toml missing network = \"main\""
grep -qxF 'url = "http://bitcoind:8332"' "$D/config/node.toml" || fail "mainnet node.toml missing url = \"http://bitcoind:8332\""
check
echo "ok t: mainnet --first-node writes network = \"main\" in node.toml and chain = \"mainnet\" in hub.toml"
