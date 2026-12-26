# olm_v1: a new key for every partner message — spec as built

Status: **in the apps' store releases on both platforms** (since 2026-12-21).
Design: [FORWARD-SECRECY-DESIGN.md](FORWARD-SECRECY-DESIGN.md) §4–§7. Outer layer: the v1 envelope
under `K` ([CORE-SPEC.md](CORE-SPEC.md) §4), or psk_v2's `K2` envelope ([PSK-V2-SPEC.md](PSK-V2-SPEC.md)).

Code: `swift/Sources/PinkyOlm` (Swift library `PinkyOlm`) and
`kotlin/src/main/kotlin/com/pinkybloom/ratchet/olm` (Kotlin). Both drive the same Rust core
(`rust/`, vodozemac `=0.12.0`, Olm v1 only). Vectors: `vectors/olm-v1-vectors.json` (byte
formats), `olm-v1-transcript-ios.json` and `olm-v1-transcript-android.json` (a live exchange made
by each platform, opened by the other).

## 1. What it does

Every partner message is encrypted with its own Olm message key, inside the outer envelope. Keys are
deleted once used, so a phone or key taken later does not open messages already received; a session
that breaks is replaced by a new one, verified under the pairing key, and never by falling back to
the outer layer alone.

```
plaintext
  └─ lp(relay type) ‖ payload           relay type bound inside the ratchet
       └─ Olm v1 (vodozemac)           new key per message, self-healing (double ratchet)
            └─ frame  NUL "olm1." t "." sessionId "." base64(body)
                 └─ outer: AES-256-GCM under K, or K2 with psk_v2's AAD   (unchanged)
                      └─ relay (sees only this)
```

A recorded-traffic attacker, quantum or not, has to break the outer key (for in-person pairs, `K2`,
which needs the in-person secret `s`) **and** Olm.

## 2. What goes through Olm

| Relay type | Inner layer | Note |
|---|---|---|
| `chat`, `media_chat`, `snapshot`, `app_event`, `app_event_ephemeral` | **Olm** | Content. media_v2 file keys ride inside `media_chat`, so they inherit it. |
| `app_event` kind `olm_keys` | outer only | The layer's own announcement; must work while a session is broken. |
| `app_event` kind `psk_confirm` | outer only | psk_v2's MAC, needed by a restored phone. Carries no content. |
| `app_event` kind `call_frames` | outer only, **K2 only** | Call frame encryption's statement (FORWARD-SECRECY-DESIGN §11.1). Carries no content; it must open under K2 itself so the receiver knows which in-person secret it was sealed under before it pins the pair (`OlmWire.defaultOuterOnlyKinds` / `DEFAULT_OUTER_ONLY_KINDS`). |
| `call_signal`, `ack`, `read_receipt`, `chat_delete` | outer only | No content (calls: DTLS-SRTP, plus frame encryption, FORWARD-SECRECY-DESIGN §11.1). |
| Legacy media blobs (server storage, pre-media_v2) | **not covered** | Sealed directly under `K`/`K2`. See §9. |

Coach and Together are not partner content and never touch this layer.

## 3. Formats (all pinned by `olm-v1-vectors.json`)

```
lp(x)  = u32be(byte length of UTF-8 x) ‖ UTF-8 x                 (same as psk_v2)
IK(k)  = HKDF-SHA256(ikm = K,  salt "PinkyBond-v1-olm-identity", info "", 32)
IK(k2) = HKDF-SHA256(ikm = K2, salt "PinkyBond-v2-olm-identity", info "", 32)   (PSK-V2-SPEC §8)
```

**`olm_keys`** is an `app_event` (AppEvent JSON: `eventID`, `kind`, `extra`, `timestamp`) whose
`extra` holds strings only:

| Field | Value |
|---|---|
| `v` | `"1"` |
| `gen` | the account's generation: its creation time in ms, decimal, no leading zeros |
| `ik`, `sk`, `fk` | Curve25519 identity, Ed25519 signing key, Curve25519 fallback key; standard padded base64 of 32 bytes |
| `tier` | `"k"` or `"k2"`: which pairing key the MAC is under |
| `reply` | `"1"` = "I already have your keys, don't answer"; `"0"` = please answer with yours |
| `reset` | `"1"` = "I have no working session, start a new one" |
| `mac` | base64 `HMAC-SHA256(IK(tier), lp("PinkyBond-olm-keys-v1") ‖ lp(pairingId) ‖ lp(senderRole) ‖ lp(tier) ‖ lp(gen) ‖ lp(ik) ‖ lp(sk) ‖ lp(fk) ‖ lp(reply) ‖ lp(reset))` |

Parsing is strict: any missing field, a key that is not exactly 32 canonical-base64 bytes, a flag
other than `"0"`/`"1"`, or a `gen` that is not a positive canonical integer is refused.

**`olm_start`** is an ordinary `app_event` (`extra: {v, sid}`) sealed **through** Olm. It only exists
so Bloom's first PreKey message reaches Bond when Bloom has nothing else to say; the layer consumes it.

**Frame** (the outer plaintext of an Olm row): bytes `00 6f 6c 6d 31 2e` ("\0olm1."), then ASCII
`t "." sessionId "." base64(body)` with `t` = `0` (PreKey) or `1` (normal), a session id of 1–64
characters, a non-empty canonical base64 body. No legacy outer plaintext starts with NUL.

**Inner plaintext** (what Olm encrypts): `lp(relay type) ‖ payload`, type at most 64 bytes. A row
whose inner type is not its relay type is refused (the v1 outer layer has no AAD, so without this a
holder of `K` could relabel a chat row as a snapshot).

## 4. Identity binding

- Each phone has one Olm account per pairing. Its `olm_keys` is MAC'd under `IK(k2)` when the pair
  is on the in-person key (psk_v2 status `on`), else `IK(k)`. The receiver verifies it with the
  **partner's** role, so a reflected announcement fails.
- A phone on the in-person key accepts **only** `k2` announcements: a quantum attacker who recovered
  `K` from the recorded X25519 exchange cannot introduce an identity. `k2` here is `K2(active)` **or
  `K2(candidate)`** on both platforms, matching psk_v2 §5 rule 5 (a row opens under either): the
  partner may already have promoted the secret this phone still holds as candidate, and psk_v2
  promotes it only after the batch. Sealing binds under `K2(active)`. When a pair moves to `on`, both
  phones re-announce under `k2` (same identity, same session, no notice).
- Replays: an announcement with a smaller `gen` than the partner's current one, or the same `gen`
  with a different identity key, is refused. A reinstall creates a newer `gen`.
- A PreKey message is accepted only if the identity key inside it is the partner's verified one
  (`pre_key_info`, a read-only call added to the crate).
- **Identity change** (reinstall, new phone): a verified announcement with a new identity key. The
  phone shows the notice once, as one calm line in the chat: *"Your partner's phone changed. Your
  chat is still locked to your two phones."* (English; translated at the cut). It is a line this phone
  writes, never a partner message: no unread count, tab badge, receipt, notification, review moment
  or streak day (iOS: a `.pinky` system row stored read, written into the attached chat store; Android:
  a `notice.*` row that every partner-row query skips). The old session is
  kept only for late messages. A forged or replayed change is refused and counted, never shown.

## 5. State machine (one record per pairing, same JSON on both platforms)

```
record = { v, pairingId, role, account, gen, fk, sent{gen,tier,fk,at}?, partner{ik,sk,fk,gen,tier}?,
           advertised, session?, sid?, prev?, prevSid?, olmOnly, lock, needStart, awaitingSince,
           oweReply, oweReset, retired[], seen[], notices[], held[{id,type,d}]? }
```

| Flag | Meaning |
|---|---|
| `olmOnly` | **Sticky.** This phone had an Olm session in this pairing: it never seals content outer-only again. |
| `lock` | **Sticky.** An Olm message from the partner opened here: outer-only content from it is refused. |
| `advertised` | The partner advertised `olm_v1` (or sent a verified announcement). Only ever set. |
| `needStart` | Bloom owes an `olm_start` for its new session. |
| `awaitingSince` | Bond is waiting for Bloom's new session (ms). Asks again after 10 minutes. |
| `oweReply` / `oweReset` | Bond/Bloom owes an announcement: an answer, or a request for a new session (with a fresh fallback key). |
| `retired` | Last 8 replaced session ids: a late message on one is stale, not a reason to repair. |
| `seen` | Short hashes (first 16 bytes of SHA-256) of the last 512 Olm bodies opened: a redelivery is a duplicate, never a "broken session". |
| `held` | Content Olm opened whose relay row is not marked delivered yet, by relay row id (at most 256 rows / 4 MB, oldest dropped). The ratchet key is spent once a row opens, so an app killed before it stored the content (a push-woken app whose chat never came up) opens the SAME row again from here, never as a duplicate. Dropped when the relay accepts the mark (`delivered(rowIds:)`). Sealed with the record, device-only. Rows without an id are never held. |

Rules:

1. **Start.** A phone announces (`takeControl`) once the partner advertises `olm_v1` or has
   announced. It asks for the partner's capabilities on subscription start and, while its status is
   `off`, after every batch (both platforms): a partner that registered after this phone's subscription
   began is learnt as soon as anything arrives. An announcement still unanswered (no partner keys) 10 minutes after it was queued
   (`sent.at`) goes again: the relay can refuse the send for good (a phone clock more than a day
   off), and the pair would otherwise stay outer-only forever (found in a two-phone test); an
   old record without `at` re-announces once. **Only Bloom creates sessions** (outbound, from Bond's identity and fallback key); Bond
   only accepts PreKey messages. There is no simultaneous start to resolve.
2. **Sealing** (`seal`): with a session, through Olm; the new ratchet state is **persisted before the
   ciphertext is returned**, and a failed write puts the ratchet back and fails the send. Without a
   session: before the pair ever used Olm and while the partner's keys are unknown, outer-only (the
   pre-Olm world); otherwise **not now** (the message stays in its queue) and, on Bond, a request for
   a new session. Never outer-only after `olmOnly`. Held content is sent again as soon as a batch brings
   the session (iOS: the offline queue and the app-event outbox; Android: `olmSessionReady`, after which the
   chat resends the held texts by id), not at the next foreground or on a tap. The control events
   (`olm_keys`, `olm_start`) go to the front of the **same** outbox the drain reads (iOS: a
   backup-excluded file). A test on real phones found that writing them anywhere else delayed a new
   pair's first messages until the next cold launch.
3. **Opening** (`open(rows:)`): rows in server-time order (Olm keeps 40 skipped keys per chain and
   accepts gaps up to 2,000); each row judged against `lock` **as it was when the batch began**
   (psk_v2's rule), state persisted once after the batch. Frame for the current or previous session:
   decrypt (on a copy; state changes only on success). PreKey for a new session from the verified
   identity: new inbound session. Normal message for an unknown session: `unknownSession`, and repair
   (Bloom without a session starts one; Bond asks once). Outer-only content after the lock:
   **refused** (`downgrade`), counted, never shown.
4. **Restore.** A chat backup and the account KeyBundle (iOS `KeyBundlePlain.olm`; Android's bundle is the pairing material) carry one boolean, `olm`, when the pair used Olm (`usesOlm`: `olmOnly`,
   `lock` or a session). A phone restored from it writes a new record with `olmOnly` set
   (`seedRestored`) before the app sends anything, so it holds content until its new session starts
   instead of sealing it outer-only for a partner who would refuse it. Never a key or a session.
5. **Unpair** deletes every Olm record (`forgetAll`): the pairing id may already be gone when the
   relay's local state is cleared. The device key stays; a next pairing starts a new identity. The
   live channel is `close()`d first (it never writes again, so a seal, open or Settings read still in
   flight cannot put the deleted keys back), and the relay service never rebuilds a channel for a
   forgotten pairing id while its secrets are still being cleared.
6. **Repair** never falls back: a lost session, a restored phone or a reinstall all end in a new
   session verified by the pairing key. Messages sealed for the lost session cannot be opened by the
   phone that lost it; their sender still has them.

Status for Settings: `off` (partner has no olm_v1), `waiting`, `on` (session and lock: "Messages: new
key for every message"), `repairing` (content waits for a new session).

## 6. Storage: device only, never in a backup

- **iOS:** one file per pairing in a directory the app chooses (the shared app-group container, so the
  extension can read it), `isExcludedFromBackup` on the directory and on every file after each atomic
  write, file protection "until first user authentication". The record is AES-GCM sealed (AAD =
  pairing id) under `HKDF(device key, "PinkyBond-olm-record-v1")`; pickles under
  `HKDF(device key, "PinkyBond-olm-pickle-v1")`. The 32-byte device key is a Keychain item
  `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, `kSecAttrSynchronizable = false`, in the shared
  access group. Never in iCloud Keychain, never restored to another device. It is made only when the
  Keychain answers `errSecItemNotFound`; any other read failure (locked before the first unlock,
  errSecAuthFailed, a daemon hiccup) leaves it alone and Olm stays not ready until it reads again.
- **Android:** `noBackupFilesDir/olm/`, the record sealed with a non-exportable Android Keystore AES
  key (`pinky_olm_state_v1`), the pickle key 32 random bytes sealed the same way. Both apps' backup
  rules are include-only and name none of it. The Keystore key is generated only when its alias is
  absent; a Keystore that cannot answer now never leads to a new key, pickle key or identity.
- **Real corruption** (a key that exists but can never open the record or pickles) resets through the
  protocol: a new identity, announced and answered like any identity change (§4).
- **Never** (beyond the one `olm` boolean, rule 4 of §5, which the chat backup, the Android pairing material and the iOS account KeyBundle all carry) in those, iCloud/iTunes
  backup, Auto Backup or device transfer. Tests on both platforms assert the exclusions, the Keychain
  attributes, the include-only rules, and that the backup and KeyBundle code never references the
  Olm store.

## 7. One writer, and the notification extension

- **App process only.** `OlmChannel` is the only writer; every state change holds its lock and
  persists before returning. The relay service owns the single instance.
- **iOS notification extension:** `OlmPeek.open` loads the record **read-only** (its store type has no
  write; it never creates the device key), returns a row's `held` copy when the app already opened it,
  else decrypts a row of the current or previous session on a
  fresh object made from the stored pickle (that object is the copy, dropped on return), and **never
  writes**. Anything else (a PreKey that would create a session, outer-only content after the lock,
  a failure) shows the **generic** notification. The extension already stamps rows without consuming
  them, so the app always opens the same row again from stored state.
- **Android:** neither app declares `android:process`; FCM runs in the app process and goes through
  the same `OlmChannel`. A test pins that. `OlmPeek` exists on Android too, for parity only.

## 8. Capability and server

- `olm_v1` in the device registration's capabilities, kept by the server's capability allowlist.
- No new table, no new function. Announcements travel in the encrypted channel itself as app events,
  so there is no key directory to trust or attack. One-time keys are not used: there is no server to
  hand them out, and a fallback key over an authenticated channel is Olm's designed path for that.
- The server can **delay** the start (drop the token or the announcements), never fake an identity
  (MAC), never undo a session (state is sticky on the phones), never read a key.
- Size: the frame base64s the Olm body inside the outer base64. With the relay's 1 MiB ciphertext cap,
  an Olm row carries at most about 590 KB of plaintext. Today's content is far below that.

## 9. Limits

- Olm is classical (X25519). Only the outer layer resists a quantum attacker, and only for pairs on
  the in-person key.
- Forward secrecy protects keys, not the chat history stored on the phone.
- The first message of a session uses the partner's fallback key, which is reused until rotated
  (rotated on every new-session request).
- **Legacy media blobs** (pre-media_v2 uploads to server storage) are sealed directly under the pairing
  key, so they are not forward-secret. Only media_v2 (per-file random key inside `media_chat`) is.
- A **restored phone** keeps one fact, the `olm` boolean (§5 rule 4), from the chat backup or the
  account KeyBundle (both platforms since 2026-12-15). A restore that cannot write it is not claimed.
- Messages the sender sealed for a session the receiver lost cannot be opened there. The design's
  "Sent before your partner moved to a new phone" + resend is not built.
