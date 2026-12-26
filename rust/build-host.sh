#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Builds the host library (libpinky_ratchet.dylib on macOS, .so on Linux) that the Kotlin JVM tests
# load through JNA, and regenerates the Kotlin binding from it.
#
#   rust/build-host.sh
#
# Output:
#   rust/target/release/libpinky_ratchet.{dylib,so}                         (not committed)
#   kotlin/src/main/kotlin/com/pinkybloom/ratchet/ffi/pinky_ratchet.kt       (committed, generated)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"
cd "$HERE"
command -v cargo >/dev/null || { echo "cargo not found: install Rust (https://rustup.rs)" >&2; exit 1; }

# Not stripped: uniffi-bindgen reads its metadata from the library's symbols, and the release
# profile's `strip = true` removes them on Linux. This library is only for tests and bindgen.
export CARGO_PROFILE_RELEASE_STRIP=false
cargo build --locked --release --lib
HOST_LIB="$HERE/target/release/libpinky_ratchet.dylib"
[[ "$(uname -s)" == Linux ]] && HOST_LIB="$HERE/target/release/libpinky_ratchet.so"
cargo run --locked --release --features cli --bin uniffi-bindgen -- generate \
  --library "$HOST_LIB" --language kotlin --no-format --out-dir "$ROOT/kotlin/src/main/kotlin"
echo "built $HOST_LIB"
