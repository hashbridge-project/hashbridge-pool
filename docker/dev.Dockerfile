# Toolchain image used by scripts/cargo.sh: pinned Rust plus fmt and clippy.
FROM rust:1.88-bookworm
RUN rustup component add rustfmt clippy && apt-get update && apt-get install -y --no-install-recommends python3 curl && rm -rf /var/lib/apt/lists/*
