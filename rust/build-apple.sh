#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Builds swift/PinkyRatchetFFI.xcframework (iOS device arm64 + iOS simulator arm64, plus macOS arm64
# with --macos) and regenerates the Swift binding. Needs macOS with Xcode and the Rust targets:
#
#   rustup target add aarch64-apple-ios aarch64-apple-ios-sim
#   rust/build-apple.sh --macos        # --macos: so `swift test` runs on a Mac without a simulator
#
# Output:
#   swift/PinkyRatchetFFI.xcframework                     (not committed: static libraries)
#   swift/Sources/PinkyRatchet/PinkyRatchet.swift         (committed, generated)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PKG="$(cd "$HERE/../swift" && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"
export IPHONEOS_DEPLOYMENT_TARGET=18.0
export MACOSX_DEPLOYMENT_TARGET=14.0
TARGET_DIR="${CARGO_TARGET_DIR:-$HERE/target}"
export CARGO_TARGET_DIR="$TARGET_DIR"
OUT="$HERE/target/apple-out"
cd "$HERE"
command -v cargo >/dev/null || { echo "cargo not found: install Rust (https://rustup.rs)" >&2; exit 1; }

MACOS=0; IOS=1
for a in "$@"; do
  case "$a" in
    --macos) MACOS=1 ;;
    --macos-only) MACOS=1; IOS=0 ;;
    *) echo "unknown option: $a" >&2; exit 2 ;;
  esac
done

TARGETS=()
[[ $IOS == 1 ]] && TARGETS+=(aarch64-apple-ios aarch64-apple-ios-sim)
[[ $MACOS == 1 ]] && TARGETS+=(aarch64-apple-darwin)
for t in "${TARGETS[@]}"; do
  cargo build --locked --release --lib --target "$t"
done

# Bindings come from the host build's metadata (library mode).
cargo build --locked --release --lib
rm -rf "$OUT"; mkdir -p "$OUT/gen" "$OUT/headers/PinkyRatchetFFI"
cargo run --locked --release --features cli --bin uniffi-bindgen -- generate \
  --library "$TARGET_DIR/release/libpinky_ratchet.dylib" --language swift --out-dir "$OUT/gen"

# Headers in a subdirectory, not at the root of Headers/: Xcode copies every static xcframework's
# headers into one include/ directory, and a second UniFFI xcframework there would clash on
# module.modulemap.
cp "$OUT/gen/PinkyRatchetFFI.h" "$OUT/headers/PinkyRatchetFFI/"
cp "$OUT/gen/PinkyRatchetFFI.modulemap" "$OUT/headers/PinkyRatchetFFI/module.modulemap"

ARGS=()
if [[ $IOS == 1 ]]; then
  ARGS+=(-library "$TARGET_DIR/aarch64-apple-ios/release/libpinky_ratchet.a" -headers "$OUT/headers")
  ARGS+=(-library "$TARGET_DIR/aarch64-apple-ios-sim/release/libpinky_ratchet.a" -headers "$OUT/headers")
fi
if [[ $MACOS == 1 ]]; then
  ARGS+=(-library "$TARGET_DIR/aarch64-apple-darwin/release/libpinky_ratchet.a" -headers "$OUT/headers")
fi
rm -rf "$PKG/PinkyRatchetFFI.xcframework"
xcodebuild -create-xcframework "${ARGS[@]}" -output "$PKG/PinkyRatchetFFI.xcframework" >/dev/null

cp "$OUT/gen/PinkyRatchet.swift" "$PKG/Sources/PinkyRatchet/PinkyRatchet.swift"
echo "built $PKG/PinkyRatchetFFI.xcframework (${TARGETS[*]})"
