#!/bin/sh
# Hub C's external signer (service psbt-signer-c). Every SIGNER_INTERVAL_SECS (2) it signs
# each <kind>-<txid>.psbt hub-c has written to /data/psbt and not had answered, into
# <kind>-<txid>.signed.psbt beside it (hb-hub sign-psbt writes it whole, aside then renamed),
# which hub-c checks against what it recorded and sends. While /data/psbt/PAUSE exists it
# signs nothing, so a test can hold PSBTs queued. An answer hub-c refused (renamed
# .signed.rejected, or a .raw one .rejected) is not signed again: the refusal is for a person
# to look at.
set -u
DIR="${PSBT_DIR:-/data/psbt}"
WALLET="${SIGNER_WALLET:-/etc/signer/private.desc}"
KEY="${SIGNER_KEY_FILE:-/etc/signer/signer.key}"
INTERVAL="${SIGNER_INTERVAL_SECS:-2}"
say() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*"; }
say "signing PSBTs in $DIR every ${INTERVAL}s"
paused=0
while :; do
  if [ -f "$DIR/PAUSE" ]; then
    [ "$paused" = 1 ] || say "paused: $DIR/PAUSE exists"
    paused=1
  else
    [ "$paused" = 0 ] || say "resumed"
    paused=0
    for f in "$DIR"/*.psbt; do
      [ -f "$f" ] || continue
      case "$f" in *.signed.psbt) continue ;; esac
      base="${f%.psbt}"
      if [ -e "$base.signed.psbt" ] || [ -e "$base.raw" ]; then continue; fi
      if [ -e "$base.signed.rejected" ] || [ -e "$base.rejected" ]; then
        [ -e "$base.noted" ] || { say "not signing $(basename "$f") again: hub-c refused its answer"; : > "$base.noted"; }
        continue
      fi
      if hb-hub sign-psbt --wallet "$WALLET" --key-file "$KEY" --in "$f" --out "$base.signed.psbt" >/dev/null 2>"$DIR/.signer.err"; then
        say "signed $(basename "$f")"
      else
        say "could not sign $(basename "$f"): $(tail -1 "$DIR/.signer.err")"
      fi
    done
  fi
  sleep "$INTERVAL"
done
