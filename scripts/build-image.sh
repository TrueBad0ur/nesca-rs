#!/usr/bin/env bash
export PATH="$HOME/.cargo/bin:$PATH"
# Build and test nesca-rs locally, then package the prebuilt binary into a minimal image.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo test --locked
cargo build --release --locked

mkdir -p dist
cp target/release/nesca-rs dist/nesca-rs

docker build -t nesca-rs:local "$@" .
