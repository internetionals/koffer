#!/bin/sh
# Source checks and unit tests: formatting, clippy (warnings are errors) and
# `cargo test`, all against the committed Cargo.lock.
set -eu
cd "$(dirname "$0")/.."

echo "== cargo fmt"
cargo fmt --check
echo "== cargo clippy"
cargo clippy --locked --all-targets -- -D warnings
echo "== cargo test"
cargo test --locked
