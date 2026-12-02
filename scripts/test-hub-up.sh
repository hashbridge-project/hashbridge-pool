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
  *" getnewaddress "*) echo $ADDR ;;
esac
exit 0
EOF
cat > "$T/bin/curl" <<'EOF'
#!/usr/bin/env bash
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
has 'path = "split"' 'default = "auto"' '[sidecar]' 'api_url = "node:46884"' '[upstream]' \
  'params_file = "/etc/hashbridge/network.toml"'
[ -f "$D/config/node.toml" ] || fail "no config/node.toml written"
! grep -q 'dns_seed' "$D/config/node.toml" || fail "node.toml contains obsolete dns_seed"
check
checked '^# upstream pool 0 vetA: '
echo "ok e: a federated hub, split=auto and no dns_seed in node.toml"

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
said "expected 7f8d3cf61bb51e423ee047a20ff8cf5c66b4e3fd"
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
