# Bitcoin Core from the official release, checked against bitcoincore.org's SHA256SUMS.
#   docker build -t hashbridge-bitcoind:28.1 -f docker/bitcoind.Dockerfile docker
FROM debian:bookworm-slim
ARG VERSION=28.1
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/* \
 && ARCH="$(uname -m)" && { [ "$ARCH" = aarch64 ] || ARCH=x86_64; } \
 && cd /tmp && TARBALL="bitcoin-${VERSION}-${ARCH}-linux-gnu.tar.gz" \
 && curl -fsSLO "https://bitcoincore.org/bin/bitcoin-core-${VERSION}/${TARBALL}" \
 && curl -fsSLO "https://bitcoincore.org/bin/bitcoin-core-${VERSION}/SHA256SUMS" \
 && grep " ${TARBALL}\$" SHA256SUMS | sha256sum -c - \
 && tar xzf "${TARBALL}" && install -m 0755 bitcoin-${VERSION}/bin/bitcoind bitcoin-${VERSION}/bin/bitcoin-cli /usr/local/bin/ \
 && rm -rf /tmp/* && useradd -r -u 10002 -m bitcoin \
 && mkdir -p /home/bitcoin/.bitcoin && chown bitcoin:bitcoin /home/bitcoin/.bitcoin
USER bitcoin
VOLUME /home/bitcoin/.bitcoin
ENTRYPOINT ["bitcoind"]
