# Release image: hb-hub, hb-devnet, auditor, hb-miner, gen-fixtures.
#   docker build -t hashbridge:0.1 -f docker/Dockerfile .
FROM rust:1.88-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --bins

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/* \
 && useradd -r -u 10001 -m hashbridge \
 && mkdir -p /data/hub && chown hashbridge /data/hub
COPY --from=build /src/target/release/hb-hub /src/target/release/hb-devnet /src/target/release/auditor /src/target/release/hb-miner /usr/local/bin/
USER hashbridge
WORKDIR /home/hashbridge
EXPOSE 3333 8080
CMD ["hb-hub", "--config", "/etc/hashbridge/hub.toml", "run"]
