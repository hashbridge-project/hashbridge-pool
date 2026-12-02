# Bitcoin Core 30+ with the multiprocess binaries, for the IPC mining interface
# (`bitcoin -m node -ipcbind=unix:<path>`) that the SRI pool and JDC read.
# Official release, checked against bitcoincore.org's SHA256SUMS.asc using
# pinned builder PGP keys from https://github.com/bitcoin-core/guix.sigs/tree/main/builder-keys
# (same verification as bitcoind.Dockerfile). SHA256SUMS itself is also pinned:
# for 31.2 its hash below was checked on 2026-10-31 against SHA256SUMS.asc, 8
# good signatures from the bitcoin-core/guix.sigs builder keys. Pass
# SUMS_SHA256= (empty) to build another VERSION without that pin.
#   docker build -t hashbridge-bitcoin-node:31.2 -f docker/bitcoin-node.Dockerfile docker
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
ARG VERSION=31.2
ARG MIN_PGP_SIGS=3
ARG SUMS_SHA256=18c62c92217759b2c10f456b526a86022039ebb85b5a7b245e299edb3793c044
COPY bitcoin-core-keys /tmp/bitcoin-core-keys
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl gnupg && rm -rf /var/lib/apt/lists/* \
 && ARCH="$(uname -m)" && { [ "$ARCH" = aarch64 ] || ARCH=x86_64; } \
 && cd /tmp && TARBALL="bitcoin-${VERSION}-${ARCH}-linux-gnu.tar.gz" \
 && curl -fsSLO "https://bitcoincore.org/bin/bitcoin-core-${VERSION}/${TARBALL}" \
 && curl -fsSLO "https://bitcoincore.org/bin/bitcoin-core-${VERSION}/SHA256SUMS" \
 && curl -fsSLO "https://bitcoincore.org/bin/bitcoin-core-${VERSION}/SHA256SUMS.asc" \
 && export GNUPGHOME=/tmp/gnupg && mkdir -m 0700 "$GNUPGHOME" \
 && gpg --batch --import /tmp/bitcoin-core-keys/*.gpg \
 && { gpg --batch --status-file /tmp/gpg.status --verify SHA256SUMS.asc SHA256SUMS || true; } \
 && ! grep -E '^\[GNUPG:\] (BADSIG|REVKEYSIG) ' /tmp/gpg.status >/dev/null \
 && GOOD_SIGS="$(awk '/^\[GNUPG:\] VALIDSIG / {print $NF}' /tmp/gpg.status | sort -u | wc -l)" \
 && rm -f /tmp/gpg.status \
 && echo "Verified ${GOOD_SIGS} good builder PGP signature(s) on SHA256SUMS" \
 && [ "$GOOD_SIGS" -ge "${MIN_PGP_SIGS}" ] \
 && { [ -z "${SUMS_SHA256}" ] || echo "${SUMS_SHA256}  SHA256SUMS" | sha256sum -c -; } \
 && grep " ${TARBALL}\$" SHA256SUMS | sha256sum -c - \
 && tar xzf "${TARBALL}" \
 && install -m 0755 bitcoin-${VERSION}/bin/bitcoin bitcoin-${VERSION}/bin/bitcoin-cli /usr/local/bin/ \
 && install -D -m 0755 bitcoin-${VERSION}/libexec/bitcoin-node /usr/local/libexec/bitcoin-node \
 && rm -rf /tmp/* /root/.gnupg && useradd -r -u 10002 -m bitcoin \
 && mkdir -p /home/bitcoin/.bitcoin /ipc && chown bitcoin:bitcoin /home/bitcoin/.bitcoin /ipc
USER bitcoin
VOLUME /home/bitcoin/.bitcoin
# `bitcoin -m node` execs libexec/bitcoin-node, the IPC-capable node.
ENTRYPOINT ["bitcoin", "-m", "node"]
