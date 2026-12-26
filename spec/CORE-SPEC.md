# PinkyBloom / PinkyBond crypto protocol

This document describes how the PinkyBloom and PinkyBond apps encrypt what two partners send
each other, and what the server is and is not able to do. It is written from the code, not from
earlier design notes. Where the code and a design note disagree, this document follows the
code.

It is detailed enough to build a compatible implementation. The vectors in `vectors/` let you
check that implementation against ours, byte for byte.

## 0. Status labels, terms, encodings

Every part of this document has one of two labels:

| Label | Meaning |
|---|---|
| **IN THE APPS** | In the apps' released code. The reference code in this repository is copied from it. Sections 3.2, 3.3 and 9 need both phones on a release from 2026-12-21 or later (PinkyBloom 1.45 and PinkyBond 1.32 on iPhone, PinkyBloom 1.38.0 and PinkyBond 1.33.0 on Android). |
| **PLANNED** | Designed, not built. No vectors exist for it. Details may still change. |

Terms:

- **Bloom** and **Bond** are the two apps. A pairing always has one of each, and each phone has a
  **role**, the string `"bloom"` or `"bond"`.
- **Session key `K`**: the 32-byte key both phones derive at pairing (section 2). The code calls
  it "shared secret", "pairing secret" or "session key" in different places. In every one of
  those places it means the HKDF output `K`, never the raw X25519 output.
- **The server** is the apps' backend. It relays messages and stores
  pairing sessions, relay-auth keys and push tokens. "Relay" means the same server.

Encodings, unless a section says otherwise:

- **base64** is standard base64 (RFC 4648 §4), with padding.
- **base64url** is the URL-safe alphabet (RFC 4648 §5), **without** padding.
- **hex** is lowercase.
- Strings are UTF-8.
- `‖` means byte concatenation.
- `u32be(n)` is `n` as a 4-byte big-endian unsigned integer.

## 1. Primitives

| Primitive | Use | iOS | Android | Server / reference |
|---|---|---|---|---|
| X25519 (RFC 7748) | key agreement | CryptoKit `Curve25519.KeyAgreement` | Tink `subtle.X25519` 1.18.0 | WebCrypto / node:crypto (reference only; the server never does key agreement) |
| HKDF-SHA256 (RFC 5869) | every derived key | CryptoKit `HKDF<SHA256>` | Tink `subtle.Hkdf` | WebCrypto / node:crypto |
| AES-256-GCM, 96-bit nonce, 128-bit tag | messages, media | CryptoKit `AES.GCM` | `javax.crypto` `AES/GCM/NoPadding` | node:crypto |
| HMAC-SHA256 | relay auth, key proof, call fingerprint MAC | CryptoKit `HMAC<SHA256>` | `javax.crypto.Mac` | WebCrypto |
| SHA-256 | pairing id, argument digests, media hashes | CryptoKit | `java.security.MessageDigest` | WebCrypto |

All three implementations refuse a public key that is a small-order point: the X25519 output
would be all zeros. Key agreement then fails, and pairing fails with it. Vectors:
`pinky-crypto-vectors.json` → `lowOrderPublicKeys`.

Since 2026-12-15 the apps also check this themselves: after X25519, `deriveSharedSecret`
refuses an all-zero shared secret in constant time, on iOS and Android (RFC 7748 §6.1). Before
that, the refusal came only from the libraries (CryptoKit, Tink, node:crypto/WebCrypto). The
check matters because swift-crypto with its BoringSSL backend (what Swift uses on Linux) does
**not** refuse these keys, so a port to it relies on this check (not yet re-run on Linux).

## 2. Keys and derivations (IN THE APPS)

Each phone generates a fresh X25519 key pair **per pairing session** and keeps the private key
on the phone (section 3.6). When both public keys are known:

```
raw = X25519(ownPrivate, partnerPublic)                                   32 bytes, never stored
K   = HKDF-SHA256(ikm = raw, salt = "PinkyBond-v1", info = "", L = 32)    the session key
```

Every other key is derived from `K`. HKDF `info` is empty everywhere. The salt is what keeps
the derived keys apart:

| Name | Derivation | Who holds it | Used for |
|---|---|---|---|
| `K`, message key | above | both phones only | AES-GCM of every relay message; root of all below |
| relay-auth key `RK` | `HKDF(K, salt "PinkyBloom-RelayAuth-v1", L 32)` | both phones **and the server** | HMAC that proves a call comes from a holder of `K` (section 5) |
| call key-exchange key | `HKDF(K, salt "PinkyBloom-CallKeyExchange-v1", L 32)` | both phones only | MAC on the DTLS fingerprint of each call (section 7) |
| verification code | `HKDF(K, salt "PinkyBond-Verify-v1", L 4)` → big-endian u32 → `mod 1,000,000` → 6 digits, zero-padded | both phones only | the code partners can compare by voice (section 8) |
| check value | `HKDF(K, salt "PinkyPair-Check-v1", L 16)` | both phones only | the "scan each other" check QR (section 8; IN THE APPS) |

The server gets `RK` and never `K`. HKDF is one-way, so `RK` does not reveal `K`.

**Pairing id.** It is public, and it names the couple on the server:

```
pairingId = hex( SHA-256( min(pubA, pubB) ‖ max(pubA, pubB) )[0..16] )     32 hex chars
```

`min`/`max` compare the raw 32-byte public keys as **unsigned** bytes, in lexicographic order.
The server computes the same id from a completed pairing session (`ts/src/pairingId.ts`). Each pairing session uses fresh keys, so pairing again gives
a new pairing id.

Vectors: `interop-vectors-crypto.json` → `keys`. `pinky-crypto-vectors.json` → `keyAgreement`
(includes the raw X25519 output), `pairingId` (including bytes `0x7f` vs `0x80`, which a signed
compare would order wrongly), `verificationCodes` (including two that start with `0`).

## 3. Pairing

### 3.1 Pairing sessions (IN THE APPS)

The phone that makes the invite is the **initiator**. The phone that accepts it is the
**responder**. Usually the initiator is Bloom (her app), but Bond can also make the invite.
These server functions carry the steps. None of them has relay authentication, because no key
exists yet.

1. **Initiator** → `relay:createPairingSession {sessionId, publicKey, app?}`.
   - `sessionId` is chosen by the client.
   - `publicKey` is the initiator's raw public key in base64.
   - The server stores the session for 72 hours and returns a **short code**. The server
     generates it: 6 characters from `ABCDEFGHJKMNPQRSTUVWXYZ23456789` (31 symbols, about 29.7
     bits).
2. The responder learns the session in one of three ways:
   - **Typed code:** `relay:redeemPairingShortCode {shortCode, …}` returns `{sessionId, publicKey}`.
     This lookup is rate-limited.
   - **Link or QR:** an `https://pinkybond.app/pair?session=<sessionId>[&via=qr]` link. Then
     `relay:getPairingSession {sessionId}` returns `{publicKey, responderPublicKey?, completed, …}`.
     The QR code is this same link. Since the 2026-12-21 releases the link and the QR also carry
     the initiator's key in the part of the address that browsers never send (section 3.2).
3. **Responder** derives `K` and sends `relay:completePairingSession {sessionId, publicKey, app?}`
   with its own public key in base64.
4. **Initiator** reads `relay:getPairingSession` and finds `responderPublicKey`. It derives `K`.
5. Both phones compute `pairingId` and register `RK` (section 3.5).

**What this trusts.** In the steps above, each phone gets the other phone's public key **from
the server**. A server acting in bad faith could hand each side a key of its own and sit in the
middle, reading and re-encrypting. Nothing in steps 1–5 detects that. The defences are these:

- the partners compare the 6-digit verification code (section 8);
- pairs made by link or QR check the keys themselves, with the key proof (section 3.2);
- pairs made by a typed code can scan the check QR later (section 8).

Section 10 says this plainly.

### 3.2 Key-in-link pairing (IN THE APPS)

The invite link and the QR code carry the initiator's key in the URL **fragment**. Browsers and
apps never send a fragment in an HTTP request, so the server, the web host and link-preview
crawlers do not see it:

```
https://pinkybond.app/pair?session=<sessionId>[&via=qr]#k=<K>&t=<T>[&s=<S>]
```

| Param | Content | Encoding | Where it may appear |
|---|---|---|---|
| `k` | the initiator's raw X25519 public key, 32 bytes | base64url, exactly 43 chars | QR code and shared link |
| `t` | a fresh random invite token, 16 bytes, kept on the initiator's phone with the pending session | base64url, exactly 22 chars | QR code and shared link |
| `s` | the **in-person secret**, 32 random bytes | base64url, exactly 43 chars, last | **only** the link drawn as a QR code on the initiator's screen |

**Building.** The fragment is exactly `#k=<K>&t=<T>`, or `#k=<K>&t=<T>&s=<S>`, in that order.

**Parsing.**

- The leading `#` is optional.
- Params are split on `&`, and each param is split on its first `=`.
- Unknown params are ignored and are not percent-decoded.
- `k`, `t` and `s` are percent-decoded once.
- `k` and `t` must each appear **exactly once**, and each must decode to exactly 32 or 16 bytes
  in the canonical form: url-safe alphabet, no padding, no stray trailing bits. Otherwise the
  whole fragment is rejected, and the app pairs the old way (section 3.1, "not checked").
- `s` never makes a parse fail. If `s` is missing, repeated, badly escaped or not exactly 32
  canonical bytes, it is dropped, and `k` and `t` still count.
- Inputs longer than 2048 characters are rejected.

Vectors: `key-in-link-vectors.json` → `fragments.valid` / `fragments.invalid`.

**Responder.** If the link it opened or scanned has a valid `k`/`t`:

1. It fetches the session as usual. If the server's `publicKey` ≠ `k`, it **stops** (key
   mismatch) and pairs with nothing. Otherwise it uses `k`.
2. It sends `completePairingSession {…, keyProof}`, where:

```
msg      = "PinkyPair-v1"                       12 bytes, no length prefix
         ‖ u32be(len(sid)) ‖ UTF-8(sid)          sid = the sessionId exactly as on the wire
         ‖ u32be(32) ‖ initiatorPublicKey
         ‖ u32be(32) ‖ responderPublicKey
keyProof = base64( HMAC-SHA256(key = t (16 raw bytes), msg) )     44 chars
```

`s` is **not** an input to the proof.

**Server.** It accepts an optional `keyProof` only as canonical padded base64 of exactly 32
bytes. Anything else is refused with `PAIRING_BAD_KEY_PROOF`. It stores the proof without
interpreting it, and it cannot check it, because it never sees `t`. A same-key retry keeps the
**first** stored proof. A proof is never added late to a session completed without one.
`getPairingSession` returns `responderKeyProof` to the initiator once the session is completed.

**Initiator.** It holds `t`:

- **Proof present and valid** for the responder key the server returned: the pair is
  **checked**. The server did not swap either key.
- **Proof present but wrong:** the initiator does **not** finalize. It sends nothing and shows
  an error.
- **No proof** (older app, a typed code, or a server that removed it): it finalizes as in 3.1,
  **not checked**.

After a checked pairing, the initiator sends one encrypted relay message, `pair_checked`. The
responder can decrypt it only if both phones hold the same `K`. Receiving it is the
responder's confirmation.

**Why the token.** With `k` alone, the responder knows the initiator's real key. But the server
could still swap the **responder's** key on its way to the initiator. The proof under `t`,
which only the two phones hold, closes that direction.

**Downgrade.** The server can strip the proof. The pair then shows as "not checked", which is
true. No claim about a checked pair applies to it.

**Where `s` travels, and where it never does.**

- `s` is created on the initiator's phone, one per invite, from the platform CSPRNG.
- `s` appears **only** in the fragment of the link drawn as a QR code (`via=qr`). The shared or
  copied link never carries it. Bond never draws an invite QR, so only Bloom's QR carries one.
- `s` is **never** sent to the server (it is in the fragment, and no request carries it).
  It is never logged, never put in analytics (both websites cut the fragment before analytics),
  and never written to a backup. On iOS it is stored in the Keychain (`AfterFirstUnlockThisDeviceOnly`,
  not synchronizable). On Android it is sealed with the same Keystore key as the pairing state.
  While a link waits for onboarding to finish, the responder keeps `s` in memory only.
- The website's `/pair` page does **not** forward `s` to the app, and an opened link drops it:
  a link hand-off passes through a browser that has seen it, and neither platform can tell a
  camera-app scan from a link tapped in a browser. Bond keeps `s` **only** from its in-app
  scanner. A couple who paired through the camera app gets the in-person key later from the
  check QR (section 3.3). Details: [PSK-V2-SPEC.md §7.1](PSK-V2-SPEC.md).
- When pairing completes, the initiator keeps `s` (role `offered`) **only if the pair is
  checked**. The responder keeps it (role `received`) only if it sent a proof and `s` arrived by
  its in-app scanner. Typed or pasted text drops `s`.
- `s` seeds `psk_v2` (section 9): the two phones confirm with a MAC that they hold the same `s`
  before either seals anything under `K2`.
- **Anyone who photographs the QR code learns `k`, `t` and `s`.**

### 3.3 Scanning each other later: the check QR (IN THE APPS)

A pair that is not checked can be upgraded when the partners are together. One phone shows:

```
"pinkypair-check:" + base64url( HKDF-SHA256(K, salt "PinkyPair-Check-v1", info "", L 16) )    38 chars
```

The other phone scans it, trims whitespace, and compares it with its own value in constant
time. A match means both phones hold the same `K`, so nobody is in the middle. The scanning
phone then sends `pair_checked`. On iOS, a received `pair_checked` counts for an unchecked
pairing only within 30 minutes after this phone showed its check QR.

Vectors: `key-in-link-vectors.json` → `checkPayload`;
`pinky-crypto-vectors.json` → `keyAgreement[*].checkPayload`.

With `psk_v2`, the check QR also carries an in-person secret: `pinkypair-check:<22 chars>&s=<43
chars>`. The scanner keeps `s` only if the check part matches its own value, so the QR came from
a holder of `K`. This is how partners who paired remotely move to the in-person key when they
meet. Format, expiry and screenshot handling: [PSK-V2-SPEC.md §4 and §7.1](PSK-V2-SPEC.md);
vectors: `psk-v2-vectors.json` → `checkQr`.

### 3.4 The 6-digit verification code (IN THE APPS)

Both phones show `HKDF(K, "PinkyBond-Verify-v1", 4 bytes) mod 10^6` (section 2). The partners
compare the two codes out loud. A server in the middle holds two different `K`s, one with each
phone, so the codes match only by chance: 1 in 1,000,000 per attempt.

### 3.5 Relay-auth key registration (IN THE APPS)

After pairing, each phone sends `relay:registerRelayAuthKey {pairingId, authKey = base64(RK), role?, environment?}`.

- The key is stored **bound** if a completed pairing session derives that `pairingId`
  (section 2). Otherwise it is stored as a legacy **unbound** key, and the functions that need a
  bound key refuse it.
- This call is not signed.
- Re-registering the same key changes nothing (`already_registered`). A **different** key for a
  pairing id that already has one is refused (`conflict`), so the first registered key stays.

### 3.6 Key storage on the phones (IN THE APPS)

- **iOS:** the Keychain, with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (not
  synchronized to other devices). It holds the own private key, the partner's public key, `K`
  and the pairing id.
- **Android:** an app-private file. It holds the own private key, the partner's public key, `K`
  and the pairing id, sealed with an AES-GCM key in the Android Keystore.

The long-term private key stays on the phone after pairing.

## 4. Message envelope (IN THE APPS)

Every message between the partners goes through `relay:sendMessage`:

| Field | Visible to the server | Content |
|---|---|---|
| `pairingId` | yes | section 2 |
| `senderRole` | yes | `"bloom"` / `"bond"` |
| `messageType` | yes | one of `chat`, `media_chat`, `snapshot`, `ack`, `read_receipt`, `media_blob_ref`, `app_event`, `app_event_ephemeral`, `call_signal`, `chat_delete` |
| `ciphertext` | yes, but opaque | `base64( nonce(12) ‖ AES-256-GCM(K, nonce, plaintext, aad = none) ‖ tag(16) )` |
| `timestamp` | yes | sender's clock, milliseconds |
| `ttlHours` | yes | requested lifetime. The server applies its own lifetime for each type: chat, media and app events 720 h, `app_event_ephemeral` 6 h, `snapshot` 24 h, `call_signal` 1 h. |
| `authTs`, `authNonce`, `authMac` | yes | relay authentication (section 5) |

- **The nonce** is 12 random bytes from the system CSPRNG, new for every message. It is the
  layout of CryptoKit's `SealedBox.combined`.
- **No AAD.** The cleartext fields above are not bound into the encryption.
- **Opening a message.** The receiver takes the first 12 bytes as the nonce and the last 16 as
  the tag. Inputs shorter than 28 bytes are refused. A wrong key or any changed bit makes the
  message fail to open.
- **The plaintext** is UTF-8 text, usually a JSON object whose shape depends on the type. For
  example, a `chat` message is `{"text": …, "senderMessageID": <uuid>, …}`, with every value a
  string. The plaintext formats are app data, not part of the crypto, and are not specified here.

Vectors: `interop-vectors-crypto.json` → `gcm`. `pinky-crypto-vectors.json` → `gcm.cases`
(empty, JSON, UTF-8/RTL/emoji, 1000 bytes) and `gcm.mustFail` (flipped ciphertext, tag and
nonce bits, truncation, wrong key).

**Older media (IN THE APPS, for older partners).** Before media_v2, a file went to the
server's file storage encrypted as **one** AES-GCM message under `K`, in the format above. Its
thumbnail was encrypted the same way. That path still exists for partners whose apps do not
support media_v2.

## 5. Relay authentication (IN THE APPS)

**What it is for.** The `pairingId` is not secret. It comes from public keys and appears in
push payloads and server logs. Relay authentication stops someone who knows only the
`pairingId` from reading, deleting or marking a couple's messages, or from spending their
quotas. It proves that the caller holds `RK`, and so `K`.

**What it does not do.** It does not protect against the server, which holds `RK` itself
(section 10).

### 5.1 The MAC

Each signed call carries three extra arguments:

```
canonical = fn ‖ "\n" ‖ pairingId ‖ "\n" ‖ (role ?? "") ‖ "\n" ‖ (argDigest ?? "") ‖ "\n" ‖ authNonce ‖ "\n" ‖ decimal(authTs)
authMac   = base64( HMAC-SHA256(RK, UTF-8(canonical)) )
authTs    = milliseconds since 1970, sent as a JSON number (the server also accepts a 64-bit integer)
authNonce = a fresh UUID string per attempt (the apps send it upper case)
```

- **`fn`** uses the dotted form, for example `relay.sendMessage`. The function's name on the
  wire uses a colon: `relay:sendMessage`. One function predates a rename: its MAC uses
  `livekit.getCallToken`, while the wire path is `turnNode:getIceServers`.
- **`role`** is the role the call acts for. It is empty for functions without one.
- **`argDigest`** is the lowercase hex SHA-256 of the arguments that matter for security, or
  empty. Retrying a call mints a new nonce, timestamp and MAC.

| `fn` (canonical) | role | `argDigest` input (then SHA-256 hex) |
|---|---|---|
| `relay.sendMessage` | sender | `messageType ‖ "|" ‖ ciphertext` |
| `relay.pollMessages`, `relay.getUndeliveredCount`, `relay.getUndeliveredMessages` | receiver | — |
| `relay.markMessagesDelivered` | — | message ids, sorted, joined by `,` |
| `relay.getRowStatus` | own | row ids, sorted, joined by `,` |
| `relay.registerMediaBlob` / `relay.getMediaDownloadUrl` | sender / — | `storageId` |
| `relay.clearPairing`, `relay.getMessageById`, `relay.generateMediaUploadUrl` | — | — |
| `calls.markRinging`, `calls.getCall` | own | `callId` |
| `calls.reportOutcome` / `calls.reportNotPlaced` | own | `callId ‖ "|" ‖ event` / `callId ‖ "|" ‖ reason` |
| `calls.listCallLog` / `calls.markMissedSeen` | own | decimal digits of `since` / `upTo` (ms) |
| `media.startUpload` | own | decimal digits of `sealedSize` |
| `media.presignParts` | own | `objectKey ‖ "|" ‖ partNumbers joined by ","` (in the order sent) |
| `media.completeUpload`, `media.getDownloadUrl`, `media.confirmDownloaded` | own | `objectKey` |
| `push.registerDeviceToken` | own | `platform|apnsToken|voipToken|fcmToken` (absent = empty) |
| `push.sendTaskPush` / `push.sendTogetherPush` | sender | `kind` / `inviteId` |
| `push.setTaskPushOptIn` | own | `"1"` or `"0"` |
| `push.setCheckinSchedule` | own | `enabled(1/0)|tz|dow|minute|quietStart|quietEnd` |
| `push.sendCallPush` / `push.sendCallCancelPush` | caller | `callId|callType` / `callId` |
| `push.getPartnerCallCapabilities`, `presence.getPartnerPresence` | own | — |
| `livekit.getCallToken` (wire: `turnNode:getIceServers`) | own | `callId ‖ "|audio"` |

The ids are compared as plain strings when sorted. All ids in use are ASCII, and for ASCII the
sort orders of Swift, Kotlin and JavaScript agree.

### 5.2 What the server checks

If a pairing has a registered key and a call carries the auth fields, the server checks, in
this order (`verifyRelayAuth` in `ts/src/relayAuth.ts` restates these steps; the shared helpers
are copied unedited from the server):

1. All three fields are present.
2. **Mutations only:** `|serverNow − authTs| ≤ 90 s`. Queries have no time window, because a
   live query re-runs with the same arguments for minutes. Replaying a read only returns data
   the caller was already allowed to read.
3. `authMac` equals `HMAC-SHA256(RK, canonical)`, compared in constant time.
4. **Mutations only:** the pair `(pairingId, authNonce)` has not been seen before. The server
   remembers a nonce until `authTs + 5 min`, which is longer than the time window.

Vectors: `pinky-crypto-vectors.json` → `relayAuth.serverChecks`. They cover the window edges
(±90 s accepted, 90.001 s refused), changed role, function, digest, timestamp or nonce, a
missing MAC, and a replay.

**Rollout modes.** These are configuration flags on the server, and this document does not
state their production values:

- `RELAY_AUTH_ENFORCE`: unless it is `true`, a failed check on the relay functions is logged
  and the call is allowed.
- A pairing with **no** registered key is allowed unsigned (the seconds after pairing). The
  media and call-log functions are the exception: they require a bound key (`requireKey`).
- The `push.*`, `presence.*` and call-token functions are "phased":
  - a **signed** call is always checked strictly, whatever the flags;
  - an **unsigned** call is allowed for older app versions, until the device acting for that
    role has once signed, or until `PUSH_AUTH_ENFORCE` / `CALL_TOKEN_AUTH_ENFORCE` is set.

Vectors: `interop-vectors-crypto.json` → `relayAuth`. `relay-auth-calls-vectors.json`, generated
by running the server's own verifier. `pinky-crypto-vectors.json` → `relayAuth.vectors`: 17
functions, with each app's digest helper checked against them.

## 6. Media v2: photos, video, files (IN THE APPS)

Large files go to object storage, not through the relay.

- **Key:** a fresh random 32-byte **file key** per file, from the CSPRNG.
- **Chunks:** the plaintext is cut into chunks of `chunkSize` bytes. Senders use 1 MiB.
  Receivers accept 64 B … 16 MiB. An empty file is one empty chunk.
  `n = max(1, ceil(len / chunkSize))`.
- **Each chunk** is sealed with AES-256-GCM under the file key:
  - AAD is the ASCII string `pinky-media-v2`;
  - the nonce is `u64be(chunkIndex) ‖ 00 00 00 ‖ finalFlag`, where `finalFlag` is `01` on the
    last chunk and `00` otherwise;
  - the output is `ciphertext ‖ tag(16)`.
- **The object** is the sealed chunks back to back, with no header. Its length is `len + 16·n`.
- **The message:** `fileKey` (base64), `objectKey`, `chunkSize`, `sizeBytes` and the plaintext
  `sha256` travel **inside** an encrypted `media_chat` message (section 4). The server never
  sees the file key.
- **Opening.** A receiver takes `sizeBytes` and `chunkSize` from that message, never from the
  server. It then requires:
  - that the object length is exactly `len + 16·n`;
  - that every chunk opens with its own index and final flag;
  - that the plaintext matches `sha256`.

  Any failure rejects the whole file. Together these checks catch flipped bits, reordered
  chunks, a cut at a chunk boundary, and added chunks.
- **What the server sees.** It sees the sealed size (and so the plaintext size, give or take 16
  bytes per MiB). It deletes the object when the receiver confirms the download, or after 30
  days at most.

Vectors: `media-v2-vectors.json`, 7 vectors and 4 `mustFail`. The TypeScript reference
regenerates this file byte for byte.

## 7. Calls (IN THE APPS)

**Signalling.** Offers, answers and ICE candidates travel as `call_signal` relay messages,
encrypted under `K` like everything else (section 4).

**Media.** The audio and video use WebRTC's DTLS-SRTP:

- each call does its own DTLS handshake, with keys created for that call;
- calls go directly between the phones when the network allows;
- otherwise they go through a TURN relay, which forwards encrypted packets.

**Fingerprint binding.** WebRTC completes DTLS with whoever presents the certificate whose
fingerprint is in the SDP. To stop a signalling server from substituting its own certificate,
each phone sends, together with its offer or answer:

```
dtlsFingerprint = the value of the SDP's "a=fingerprint:sha-256 <value>" line
callKey         = HKDF-SHA256(K, salt "PinkyBloom-CallKeyExchange-v1", info "", L 32)
fingerprintMac  = base64( HMAC-SHA256(callKey, callId ‖ "|" ‖ senderRole ‖ "|" ‖ base64(UTF-8(dtlsFingerprint))) )
```

The receiver applies the SDP **only if all of the following hold**. Every check fails closed.

1. `dtlsFingerprint` and `fingerprintMac` are both present.
2. `senderRole` is not the receiver's own role. This rejects a signal reflected back to its
   sender.
3. `fingerprintMac` verifies (in constant time) for this `callId` and `senderRole`.
4. The SDP contains an `a=fingerprint:sha-256` line, and its value equals `dtlsFingerprint`,
   ignoring case.

The SDP value is found like this: split the SDP into lines, trim each line, take the first line
that starts with `a=fingerprint:sha-256 ` (ignoring case), take the rest, and trim it. An empty
value is skipped.

Vectors: `pinky-crypto-vectors.json` → `callKeyExchange.macs`, `fingerprintChecks` (13 cases:
genuine, reflected, replayed into another call, relabelled role, the attacker's SDP with the
genuine MAC, the wrong pairing key, a truncated MAC, missing fields), and `sdpFingerprints`.

**TURN credentials** come from `turnNode:getIceServers`, which is relay-authenticated as
`livekit.getCallToken` (section 5).

## 8. Comparing keys by hand

- **6-digit code** (IN THE APPS): section 3.4. Both platforms derive it. Where it appears on
  screen differs by app and platform, and this document does not describe the screens.
- **Check QR** (IN THE APPS): section 3.3.
- **Key proof at pairing** (IN THE APPS): section 3.2.

## 9. The layers added on top (IN THE APPS)

Three layers sit on top of what sections 2 to 7 describe. Each has its own specification and
shared vectors, and all three are asserted by the Swift, Kotlin and (where a reference exists)
TypeScript suites in this repository.

| Layer | What it does | Spec | Vectors |
|---|---|---|---|
| `psk_v2` | For partners who scanned each other's QR code in person: the message key becomes `K2 = HKDF-SHA256(K ‖ s, "PinkyBond-v2-psk")`, where `s` is the 32-byte secret that travelled only in the QR. The v2 envelope binds message type, sender role and pairing id as AES-GCM associated data and pads to size buckets. | [PSK-V2-SPEC.md](PSK-V2-SPEC.md) | `psk-v2-vectors.json` |
| `olm_v1` | Forward secrecy: every partner message gets its own key from an Olm double ratchet (vodozemac 0.12, Olm v1), inside the outer layer (`K`, or `K2` with `psk_v2`). Identities are bound by a MAC under the pairing key (under `K2` for pairs on the in-person key). | [OLM-V1-SPEC.md](OLM-V1-SPEC.md) | `olm-v1-vectors.json`, `olm-v1-transcript-{ios,android}.json` |
| Call frames | For pairs with a confirmed in-person secret: every audio and video frame is encrypted with AES-256-GCM under a key derived from `K2`, inside DTLS-SRTP. A pair that once had a frame-encrypted call refuses a call without it. | [FORWARD-SECRECY-DESIGN.md §11](FORWARD-SECRECY-DESIGN.md#111-call-frame-encryption-as-built) | `call-frame-vectors.json` |

Why the layers are arranged this way, and which other options were weighed:
[FORWARD-SECRECY-DESIGN.md](FORWARD-SECRECY-DESIGN.md).

## 10. Known limits

These are true of the released apps today. Where the layers in section 9 change a limit, the
item says so. A couple has those layers only when both phones run a release from 2026-12-21 or later.

1. **Without Olm: one static key per pairing, no forward secrecy.** While either phone runs an
   older version, and for everything sent before both updated, every message of a pairing is
   encrypted under the same `K`. Someone who gets `K` off either phone can decrypt every
   message encrypted under it, including any copy recorded earlier. The server normally deletes
   a message a day after delivery, at most 30 days after sending, but a server acting in bad
   faith could keep copies. Olm (section 9, [OLM-V1-SPEC.md](OLM-V1-SPEC.md)) is the fix for
   what is sent once both phones have it.
2. **Pairing by a typed code trusts the server for the public keys** (section 3.1). So does any
   pairing made before the 2026-12-21 releases. A
   server acting in bad faith could put itself in the middle at pairing time. Defences:
   - partners who compare the 6-digit code would see the codes differ;
   - QR and link pairings check each other's keys without trusting the server (section 3.2);
   - a typed-code pair stays "not checked" until the partners scan each other in person.
3. **The server sees the metadata.** It sees:
   - **who is paired:** the pairing id, both public keys (in the pairing session), push tokens,
     and, for partners who signed in, their account;
   - **when they communicate**, how often, each message's type and **size** (exact in the
     v1 envelope; `psk_v2` rounds it up to a size bucket), file sizes, call times and durations;
   - the IP addresses its hosting providers log.

   The pairing id is the same for every message of a pairing.
4. **The cleartext fields are not bound to the ciphertext.** There is no AAD (section 4). The
   server can drop, delay, reorder or replay messages, change their `messageType`, or reflect a
   phone's own message back to it, because one key is used in both directions. It cannot read
   or forge content without `K`. The apps de-duplicate by message id, but the format itself
   does not prevent replays. The `psk_v2` envelope binds type, role and pairing id (section 9).
5. **Relay authentication does not authenticate anything against the server.** The server
   holds `RK`, so it can produce any MAC. Relay authentication only keeps out third parties who
   know a pairing id. Reads (queries) are replayable by design (section 5.2), and the rollout
   modes allow some unsigned calls from older app versions.
6. **Quantum computers.** Everything above rests on X25519. Someone who records traffic now and
   later breaks X25519 could derive `K`. `psk_v2` and call frame encryption (section 9) protect
   **only pairs who scanned each other's QR code in person** (at pairing, or later with the
   check QR). Partners who paired remotely and never scanned keep the X25519-only protection,
   which is **not** quantum-resistant. The Olm layer is classical (X25519) too.
7. **The in-person secret is only as private as the QR code.** A photo or screen recording of
   the QR code reveals `k`, `t` and `s`.
8. **The Coach is not covered.** The Coach (the AI assistant in both apps) runs on our servers,
   and on the AI services that write its answers. What a person tells the Coach is **not**
   end-to-end encrypted, and nothing in this repository describes it. The same applies to "Help
   me say it" drafts and to calls that include the Coach.
9. **The phones are out of scope.**
   - A phone in someone else's unlocked hands, a phone with malware, or a compromised operating
     system can read everything the app can read.
   - Keys sit in the iOS Keychain (`AfterFirstUnlockThisDeviceOnly`) and in an Android file
     sealed by a Keystore key. Those protect against copying the files off the phone. They do
     not protect against someone using the phone.
   - Forward secrecy protects keys, not the chat history kept on the phone.
10. **Short checks are short.** The 6-digit code gives a 1-in-a-million chance per attempt; the
    typed short code is about 29.7 bits and is rate-limited by the server.
11. **iOS and Android agree on every vector.** Two small differences found by these vectors were
    fixed in the apps on 2026-12-15 (vectors/README.md, "Known divergences"); neither ever let a
    wrong key or fingerprint through.
12. **This is not the app.** The apps are closed source. This repository contains copies of their
    crypto code, which the maintainers compare with the app code before each release. You cannot
    verify from here that a given store build was built from that code.
13. **Nobody has audited this.** No third party has reviewed this code or protocol. vodozemac has
    had its own audit and public reviews; our use of it has not been audited.
14. **Backups the person switches on are not covered here.** Chat backup is off unless the
    person turns it on. When it is on, the backup carries the pairing keys (the phone's private
    key, the partner's public key and `K`), so that a restored phone stays paired. Everything in
    it is encrypted on the phone with a backup key. That key is kept by the person's Apple
    account (iCloud Keychain) or Google account (Block Store), or derived from a passphrase they
    choose. So a backup is as safe as that account and its screen lock, or that passphrase. We
    never hold the backup key. The backup code is not in this repository.

## 11. Implementing against this

To check an implementation, run it on every file in `vectors/` (see `vectors/README.md` for what
each section means). The three suites in this repository do exactly that, and each must agree
with the others on every vector.
