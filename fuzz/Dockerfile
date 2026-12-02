# Nightly toolchain with cargo-fuzz, for fuzz/smoke.sh. cargo-fuzz needs
# nightly (-Zsanitizer); the project's own builds stay on 1.88 (docker/dev.Dockerfile).
#   docker build -t hashbridge-fuzz:nightly -f fuzz/Dockerfile fuzz
# The full (non-slim) image: libfuzzer-sys compiles libFuzzer's C++ with g++.
ARG BASE=rustlang/rust:nightly-bookworm
FROM ${BASE}
RUN rustup component add llvm-tools-preview \
 && cargo install cargo-fuzz --locked \
 && rm -rf /usr/local/cargo/registry /usr/local/cargo/git \
 && apt-get update && apt-get install -y --no-install-recommends python3 \
 && rm -rf /var/lib/apt/lists/*
