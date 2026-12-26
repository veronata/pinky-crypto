# pinky-ratchet (Rust)

A thin [UniFFI](https://github.com/mozilla/uniffi-rs) wrapper around
[vodozemac](https://github.com/matrix-org/vodozemac) (Matrix's Rust Olm), exposing Olm's 1:1
double ratchet to Swift and Kotlin. It adds no cryptography of its own: every key, ratchet step
and cipher is vodozemac's. The olm_v1 layer that uses it is specified in
[`spec/OLM-V1-SPEC.md`](../spec/OLM-V1-SPEC.md).

## API

| Call | What it does |
|---|---|
| `RatchetAccount()` | New account: fresh Curve25519 identity + Ed25519 signing key |
| `identityKeys()` | Raw 32-byte public `curve25519` and `ed25519` keys |
| `generateFallbackKey()` / `markKeysAsPublished()` | One fallback key for the partner to start a session with |
| `createOutboundSession(partnerIdentityKey, partnerFallbackKey)` | Start a session (3DH) |
| `createInboundSession(partnerIdentityKey, preKeyMessage)` | Accept the first message; returns the session and its plaintext |
| `preKeyInfo(message)` | Read a PreKey message's session id and sender identity without touching any state |
| `RatchetSession.encrypt(plaintext)` | `OlmCiphertext { messageType: 0 pre-key / 1 normal, body }` |
| `RatchetSession.decrypt(message)` | Plaintext, or a typed error |
| `pickle(key)` / `fromPickle(pickle, key)` | Encrypted snapshot of an account or session, caller-supplied 32-byte key |
| `sessionId()` | Same value at both ends |
| `vodozemacVersion()` | The pinned vodozemac version |

Errors are one `RatchetError` enum (Swift `RatchetError`, Kotlin `RatchetException`). Nothing
panics on caller input; if Rust ever did panic, UniFFI turns it into a catchable internal error
(the release profile keeps `panic = "unwind"` for that reason).

## Rules it enforces

- **Failure changes nothing.** `decrypt` and `createInboundSession` work on a copy of the
  session or account and replace the original only on success.
- **Low-order keys are refused.** A partner identity, fallback, base or ratchet key that makes a
  Diffie-Hellman output all-zero is rejected with `NonContributoryKey` (vodozemac's contributory
  check, since 0.10). Tests cover the all-zero key, `u = 1` and the order-8 points.
- **Olm v1 only** (`SessionConfig::version_1()`, vodozemac's default, the one every Matrix client
  speaks). Olm v2 is behind vodozemac's `experimental-session-config` feature and has no
  published specification; v1's 64-bit truncated MAC is the known trade-off, which the apps
  cover with an outer AES-256-GCM layer.
- **Not compiled in:** `low-level-api` (raw root-key constructors), `insecure-pk-encryption`,
  `libolm-compat` (libolm pickle import), `precomputed-tables`. Megolm and SAS are unused.

Using it safely: persist the pickled session before sending what `encrypt` returned, keep one
writer per session, and keep pickles out of backups (OLM-V1-SPEC §5–§7).

## Build and test

Needs Rust 1.96 or newer (`rust-version` in Cargo.toml). Every build uses `--locked`, so it never
silently changes `Cargo.lock`.

```sh
cd rust && cargo test --release --locked   # 13 tests: 1,000 messages both ways, out-of-order,
                                           # replay, tamper, pickles, low-order keys, gaps
rust/build-host.sh          # host library for the Kotlin JVM tests + regenerates the Kotlin binding
rust/build-apple.sh --macos # swift/PinkyRatchetFFI.xcframework (iOS device, iOS simulator, macOS)
                            # + regenerates the Swift binding; needs Xcode and
                            # `rustup target add aarch64-apple-ios aarch64-apple-ios-sim`
```

The Swift and Kotlin bindings (`swift/Sources/PinkyRatchet/PinkyRatchet.swift`,
`kotlin/src/main/kotlin/com/pinkybloom/ratchet/ffi/pinky_ratchet.kt`) are generated and
committed, so an API change shows up as a reviewable diff. UniFFI checks their checksums against
the library at the first call. The binary artifacts are not committed.

For Android the apps build `libpinky_ratchet.so` for `arm64-v8a`, `armeabi-v7a` and `x86_64`
with [cargo-ndk](https://github.com/bbqsrc/cargo-ndk) (NDK 27.1, API level 26, linked with
`-Wl,-z,max-page-size=16384` for 16 KB pages):

```sh
cargo ndk --platform 26 -t arm64-v8a -t armeabi-v7a -t x86_64 -o <jniLibs dir> build --locked --release --lib
```

## Bumping vodozemac

1. Read the CHANGELOG between the pinned version and the new one, especially every **Security
   fixes** section and the GitHub security advisories of vodozemac. Note anything touching Olm
   sessions, pickles, zeroization or key validation.
2. Check the new `rust-version` and feature list: `default-features = false` must still exclude
   `low-level-api`, `insecure-pk-encryption` and `experimental-session-config`.
3. Change the exact pin in Cargo.toml and `VODOZEMAC_VERSION` in `src/lib.rs`, then
   `cargo update -p vodozemac --precise <new>` and review the `Cargo.lock` diff (new transitive
   crates are part of the review).
4. Pickle compatibility: a session pickled by the old version must load in the new one.
5. Run every suite (Rust, Swift, Kotlin) and regenerate both bindings.
6. Bump UniFFI separately from vodozemac, never in the same change.
