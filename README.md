# pinky-crypto

The end-to-end encryption core of **PinkyBloom** and **PinkyBond**, two apps for the two people
in a couple. It is published so that anyone can check how the apps protect what partners send
each other, and tell us where we got it wrong.

What one partner sends the other (chat, photos, videos, voice notes, files, calls, and the data
one partner chooses to share) is encrypted on one phone and decrypted only on the other. Our
servers pass along locked boxes they cannot open. The keys exist only on the two phones.

## The layers

| Layer | What it does | Spec |
|---|---|---|
| **Pairing key `K`** | When two phones pair, each makes an X25519 key pair and they agree on a 32-byte key, `K = HKDF-SHA256(X25519 secret, "PinkyBond-v1")`. Every message is sealed with AES-256-GCM. Partners can confirm there is nobody in the middle by comparing a 6-digit code, or by scanning each other's QR code. | [CORE-SPEC.md](spec/CORE-SPEC.md) |
| **In-person key (`psk_v2`)** | When partners scan each other's QR code in person, the QR carries a 32-byte secret `s` that never travels over any network. Both phones then seal messages under `K2 = HKDF-SHA256(K ‖ s, "PinkyBond-v2-psk")`. The envelope binds message type, sender and pairing, and pads messages to size buckets. | [PSK-V2-SPEC.md](spec/PSK-V2-SPEC.md) |
| **Forward secrecy (Olm)** | Inside that envelope, every message gets its own key from an Olm double ratchet ([vodozemac](https://github.com/matrix-org/vodozemac), Olm v1). Used keys are deleted, so a key taken from a phone later does not open messages already received. | [OLM-V1-SPEC.md](spec/OLM-V1-SPEC.md) |
| **Call frames** | For partners on the in-person key, every audio and video frame of a call is encrypted with AES-256-GCM under a key derived from `K2`, inside WebRTC's own DTLS-SRTP encryption. Once a couple has had such a call, their phones refuse a call without it. | [FORWARD-SECRECY-DESIGN.md §11.1](spec/FORWARD-SECRECY-DESIGN.md#111-call-frame-encryption-as-built) |

Why the layers are arranged this way, and which alternatives we weighed:
[FORWARD-SECRECY-DESIGN.md](spec/FORWARD-SECRECY-DESIGN.md).

**Status (2026-12-25).** All four layers are in the store releases, since 2026-12-21:
PinkyBloom 1.45 and PinkyBond 1.32 on iPhone, PinkyBloom 1.38.0 and PinkyBond 1.33.0 on Android.
A couple gets the newer layers only when **both** phones run one of these versions or later, and
the in-person key only after they have scanned each other's QR code.

## What is protected, and from whom

- **From us, our hosting providers, and anyone who breaks into our servers:** message and call
  content. The server relays and briefly stores ciphertext; it never has `K`, `s` or an Olm key.
- **From someone who records the traffic** (a network operator, a government tapping a cable):
  the same content. They see what our server sees, below.
- **From someone who records the traffic now and breaks X25519 later**, for example with a large
  quantum computer: content of couples who **scanned each other's QR code in person**. Their keys
  depend on `s`, which was never sent, and AES-256 under a key nobody can compute from recorded
  data is not known to be breakable by quantum computers.
- **From someone who takes a key off a phone later:** messages the phone already received and
  decrypted before that, once Olm is in use (forward secrecy covers keys, not the chat history
  stored on the phone).

## Known limits

Read these before anything else. The full list is
[CORE-SPEC.md §10](spec/CORE-SPEC.md#10-known-limits); each spec has its own.

- **Couples who paired remotely are not quantum-resistant yet.** If partners paired by a link or
  a typed code and never scanned each other's QR code in person, their protection rests on
  X25519 alone. A future quantum computer that breaks X25519 could open recordings of their
  traffic. The apps offer a scan the next time the partners are together.
- **Olm itself is classical** (X25519). Only the layers keyed from the in-person secret resist a
  quantum attacker.
- **A photo of the QR code reveals the in-person secret.** The apps hide the code while the screen
  is recorded and replace the secret after a screenshot, but a camera pointed at the screen sees it.
- **An unlocked phone in someone else's hands**, or a phone with malware, can read everything the
  app can read. Encryption protects messages on the way and on our servers, not on an open phone.
- **Our server sees metadata:** who is paired (pairing id, public keys, push tokens, and the
  account for partners who signed in), when and how often the partners send, each message's
  type and size (exact in the v1 envelope, rounded up to a size bucket with the in-person
  key), file sizes, call times and durations, and the IP addresses our hosting logs. Messages are
  deleted from the server a day after delivery, and at most 30 days after sending.
- **Not covered:** chats with the Coach (the AI assistant in both apps), which are not end-to-end
  encrypted and never part of a conversation between partners; and backups a person turns on,
  which carry the pairing keys encrypted under a key held by their Apple or Google account or a
  passphrase they choose (never the in-person secret, never Olm state).
- **No third-party audit yet.** Nobody outside the team has reviewed this code or protocol.
  vodozemac has had its own audit and public reviews; our use of it has not. Publishing it is
  how we invite that review.
- **The apps are closed source.** This repository holds the apps' crypto code and nothing else:
  no screens, networking or analytics. We compare it with the app code before each release, but
  you cannot verify from here that a given store build was built from it.

## What is here

| Path | What |
|---|---|
| [`spec/`](spec/) | The protocol, written from the code: [CORE-SPEC.md](spec/CORE-SPEC.md) (pairing, keys, envelope, relay auth, media, calls, limits), [PSK-V2-SPEC.md](spec/PSK-V2-SPEC.md), [OLM-V1-SPEC.md](spec/OLM-V1-SPEC.md), [FORWARD-SECRECY-DESIGN.md](spec/FORWARD-SECRECY-DESIGN.md) |
| [`rust/`](rust/) | `pinky-ratchet`: a thin UniFFI wrapper around vodozemac's Olm, with Swift and Kotlin bindings |
| [`swift/`](swift/) | Swift package: `PinkyCrypto` (CryptoKit only), `PinkyRatchet` (binding), `PinkyOlm` (the olm_v1 layer) |
| [`kotlin/`](kotlin/) | Kotlin/JVM project with the same code as the Android apps (Tink for X25519/HKDF, the JDK for AES-GCM/HMAC) |
| [`ts/`](ts/) | TypeScript references (Node standard library only) and the vector generators |
| [`vectors/`](vectors/) | Shared test vectors; every suite must agree on every byte. All keys in them are synthetic |

## Running the tests

```sh
cd rust && cargo test --release --locked                  # Rust 1.96+
cd swift && swift test                                    # macOS, Xcode 16+ (PinkyCrypto only)
rust/build-apple.sh --macos && (cd swift && swift test)   # + PinkyRatchet and PinkyOlm
cd kotlin && ./gradlew test                               # JDK 17+ (Olm tests skipped without the next line)
rust/build-host.sh && (cd kotlin && ./gradlew test)       # + the Olm tests against the Rust core
cd ts && npm test && npm run vectors:check                # Node 22.18+, no npm install
```

## Review it, and report problems

We welcome review of the protocol and the code, and questions about anything unclear. Please
report anything that could put couples at risk **privately**: see [SECURITY.md](SECURITY.md). We
answer findings in the open once they are fixed, and credit the people who found them
([CREDITS.md](CREDITS.md)). Questions about the spec can go in a public issue.

## License

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
