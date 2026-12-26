// SPDX-License-Identifier: Apache-2.0
//
// The TypeScript reference for call frame keys (in the apps' store releases since 2026-12-21; the server never runs it).

// Call frame encryption keys: the REFERENCE the iOS (Swift `CallFrameKeys`) and Android
// (Kotlin `CallFrameKeys`) clients mirror. Design: spec/FORWARD-SECRECY-DESIGN.md §11.
// Shared vectors, asserted in TS, Swift and Kotlin: vectors/call-frame-vectors.json
// (regenerate with `node ts/tools/gen-call-frame-vectors.ts`;
// never by hand). Pure WebCrypto, no server imports. The server never runs any of this: it never
// holds K or s.
//
// ── Keys ────────────────────────────────────────────────────────────────────────────────────────
//
//   K    = the stored 32-byte pairing session key (PinkyCrypto.deriveSharedSecret, both platforms)
//   s    = the 32-byte in-person secret, used ONLY once both phones have confirmed they hold the
//          same one (psk_v2 `active.ok`; InPersonKey.confirmedSecret on each platform)
//   KS   = K ‖ s                                     (64 bytes; K first, the order psk_v2 uses)
//   K2   = HKDF-SHA256(ikm = KS, salt = UTF-8 "PinkyBond-v2-psk", info = "", L = 32)
//          psk_v2's in-person message key (PSK-V2-SPEC §2): calls are keyed from the same K2.
//
//   frameKey(callId, role) = HKDF-SHA256(ikm = K2, salt = UTF-8 "PinkyCall-frame-v1",
//                                        info = UTF-8(callId ‖ "|" ‖ role), L = 32)
//       One key per call AND per direction: `role` is the SENDER's role ("bloom" | "bond").
//       The role is from a fixed set without "|", so the info splits unambiguously at its last "|".
//   macKey = HKDF-SHA256(ikm = K2, salt = UTF-8 "PinkyCall-frame-v1", info = UTF-8 "offer-mac", L = 32)
//   pinTag = HKDF-SHA256(ikm = K2, salt = UTF-8 "PinkyCall-frame-v1", info = UTF-8 "pin", L = 16)
//       Local only: names "this pairing, with this s" in the downgrade pin, so a new s starts fresh.
//
// ── Offer / answer field (inside the E2E call_signal, next to the fingerprint MAC) ──────────────
//
//   "frame"    = "v1"
//   "frameMac" = base64( HMAC-SHA256(macKey, UTF-8("calls_frame_v1|" ‖ kind ‖ "|" ‖ callId ‖ "|"
//                                    ‖ senderRole ‖ "|" ‖ base64(UTF-8(dtlsFingerprint)))) )
//       kind = "offer" | "answer". Standard base64 with padding (44 chars). Verified in constant
//       time, canonical base64 only, with the PARTNER's role (a reflected signal fails). Keyed from
//       s, so it also proves the partner holds the same s before any media flows.
//
// ── What WebRTC's frame cryptor does with frameKey (not ours: webrtc-sdk FrameCryptor) ──────────
//
//   cipherKey = HKDF-SHA256(ikm = frameKey, salt = UTF-8 "PinkyCall-frame-v1",
//                           info = 128 zero bytes, L = 32)               → AES-256-GCM
//       webrtc-sdk 150.7871.10's key provider in HKDF mode with key_size 256
//       (api/crypto/frame_crypto_transformer.cc DeriveHkdfSha256FromSecret; the info is its
//       fixed 128 zero bytes). Both apps pin that build: iOS LiveKitWebRTC, Android
//       io.github.webrtc-sdk:android, one native source.
//   Per frame: codec header bytes in the clear (Opus 1, VP8 key 10 / delta 3, H.264 per NALU) and
//   used as AAD; then ciphertext ‖ 16-byte tag ‖ IV(12) ‖ 0x0C ‖ keyIndex(0).
//   cipherKey is in the vectors so anyone can check a captured frame against it.

export const FRAME_SALT = "PinkyCall-frame-v1";
/** psk_v2's salt for K2 (ts/src/pskV2.ts, spec/PSK-V2-SPEC.md §2). */
export const PSK_SALT = "PinkyBond-v2-psk";
export const FRAME_CAPABILITY = "calls_frame_v1";
export const FRAME_MODE_V1 = "v1";
export const MAC_INFO = "offer-mac";
export const PIN_INFO = "pin";
/** webrtc-sdk's HKDF mode uses 128 zero bytes as the info. */
export const CIPHER_INFO_ZERO_BYTES = 128;
export const CIPHER_KEY_BYTES = 32;
export const ROLES: readonly string[] = ["bloom", "bond"];
export const KINDS: readonly string[] = ["offer", "answer"];

const enc = new TextEncoder();
type Bytes = Uint8Array<ArrayBuffer>;
const bytes = (b: Uint8Array): Bytes => new Uint8Array(b) as Bytes;

function toBinary(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return s;
}
export const b64 = (b: Uint8Array): string => btoa(toBinary(b));

/** Standard base64 WITH padding, canonical (re-encodes to itself), of exactly `len` bytes; else null. */
export function fromB64Exact(s: unknown, len: number): Uint8Array | null {
  if (typeof s !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) return null;
  let bin: string;
  try { bin = atob(s); } catch { return null; }
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  if (out.length !== len || b64(out) !== s) return null;
  return out;
}

/** K ‖ s, or null unless both are exactly 32 bytes. */
export function ikm(sessionKey: Uint8Array, secret: Uint8Array): Uint8Array | null {
  if (sessionKey.length !== 32 || secret.length !== 32) return null;
  const out = new Uint8Array(64);
  out.set(sessionKey, 0);
  out.set(secret, 32);
  return out;
}

async function hkdfRaw(ikmBytes: Uint8Array, salt: string, info: string, length: number): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", bytes(ikmBytes), "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: bytes(enc.encode(salt)), info: bytes(enc.encode(info)) }, key, length * 8));
}

/** psk_v2's in-person message key K2 = HKDF-SHA256(K ‖ s, salt "PinkyBond-v2-psk", info "", 32). */
export async function k2(ks: Uint8Array): Promise<Uint8Array> {
  return hkdfRaw(ks, PSK_SALT, "", 32);
}

/** Every call-frame key comes from K2, with the call-frame salt and its own info. */
async function hkdf(ks: Uint8Array, info: string, length: number): Promise<Uint8Array> {
  return hkdfRaw(await k2(ks), FRAME_SALT, info, length);
}

/** The frame key material for frames SENT by `senderRole` in `callId`; null on bad input. */
export async function frameKey(sessionKey: Uint8Array, secret: Uint8Array, callId: string, senderRole: string): Promise<Uint8Array | null> {
  const m = ikm(sessionKey, secret);
  if (!m || callId.length === 0 || !ROLES.includes(senderRole)) return null;
  return hkdf(m, `${callId}|${senderRole}`, 32);
}

export async function macKey(sessionKey: Uint8Array, secret: Uint8Array): Promise<Uint8Array | null> {
  const m = ikm(sessionKey, secret);
  return m ? hkdf(m, MAC_INFO, 32) : null;
}

export async function pinTag(sessionKey: Uint8Array, secret: Uint8Array): Promise<Uint8Array | null> {
  const m = ikm(sessionKey, secret);
  return m ? hkdf(m, PIN_INFO, 16) : null;
}

export function macMessage(kind: string, callId: string, senderRole: string, dtlsFingerprint: string): Uint8Array {
  return enc.encode(`${FRAME_CAPABILITY}|${kind}|${callId}|${senderRole}|${b64(enc.encode(dtlsFingerprint))}`);
}

async function hmac(key: Uint8Array, msg: Uint8Array): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey("raw", bytes(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, bytes(msg)));
}

/** The `frameMac` a sender attaches to its offer/answer; null on bad input. */
export async function frameMac(sessionKey: Uint8Array, secret: Uint8Array, kind: string, callId: string,
                               senderRole: string, dtlsFingerprint: string): Promise<string | null> {
  const k = await macKey(sessionKey, secret);
  if (!k || !KINDS.includes(kind) || callId.length === 0 || !ROLES.includes(senderRole) || dtlsFingerprint.length === 0) return null;
  return b64(await hmac(k, macMessage(kind, callId, senderRole, dtlsFingerprint)));
}

/**
 * Receiver side. `senderRole` is the role the signal CLAIMS; it must not be `ownRole` (a reflected
 * signal is byte-identical to one we sent). Canonical base64 of exactly 32 bytes, constant-time compare.
 */
export async function verifyFrameMac(mac: unknown, sessionKey: Uint8Array, secret: Uint8Array, kind: string,
                                     callId: string, senderRole: string, ownRole: string, dtlsFingerprint: string): Promise<boolean> {
  if (senderRole === ownRole) return false;
  const got = fromB64Exact(mac, 32);
  if (!got) return false;
  const want = await frameMac(sessionKey, secret, kind, callId, senderRole, dtlsFingerprint);
  if (!want) return false;
  const w = fromB64Exact(want, 32)!;
  let diff = 0;
  for (let i = 0; i < 32; i++) diff |= got[i] ^ w[i];
  return diff === 0;
}

/** What webrtc-sdk's FrameCryptor derives from `frameKey` (key provider, HKDF mode, 256 bits): the AES-256-GCM key. */
export async function cipherKey(frameKeyBytes: Uint8Array): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", bytes(frameKeyBytes), "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: bytes(enc.encode(FRAME_SALT)), info: new Uint8Array(CIPHER_INFO_ZERO_BYTES) },
    key, CIPHER_KEY_BYTES * 8));
}

// ── Negotiation (the state machine both PeerCallSessions run; scenarios in the vectors) ────────
//
// Inputs per call: hasSecret (a confirmed s exists for this pairing), pinned (this pairing, with
// this s, has already completed a frame-verified call). The mode starts `undecided` and is decided
// by the FIRST description exchange; after that it never changes.
//
//   Outgoing offer:  frame field iff (mode = frame) or (mode = undecided and hasSecret).
//   Outgoing answer: frame field iff mode = frame.
//   Incoming offer  (we answer):
//     undecided: v1 + valid MAC → frame; v1 + bad MAC → REFUSE mismatch; v1 and no secret → plain;
//                absent → pinned ? REFUSE downgrade : plain.
//     frame:     v1 + valid → frame; v1 + bad → REFUSE mismatch; absent → REFUSE downgrade.
//     plain:     anything → plain (an upgrade mid-call is not a thing; the field is ignored).
//   Pinned and plain at once (unreachable): REFUSE downgrade, whatever arrives.
//   Incoming answer (we offered; `offered` = our last offer carried the field):
//     offered:   v1 + valid → frame; v1 + bad → REFUSE mismatch; absent → pinned or mode = frame ?
//                REFUSE downgrade : plain (the partner's build lacks it: today's DTLS-SRTP call).
//     not offered: v1 → REFUSE unexpected (they would encrypt, we could not decrypt: silence);
//                  absent → plain.
//   A field value other than "v1" counts as absent (a future version also sends v1 until it knows).

export type FrameMode = "undecided" | "frame" | "plain";
export type FrameRefusal = "mismatch" | "downgrade" | "unexpected";
export type FrameOutcome = { mode: "frame" | "plain" } | { refuse: FrameRefusal };

export interface NegotiationInput {
  hasSecret: boolean;
  pinned: boolean;
  mode: FrameMode;
  incoming: "offer" | "answer";
  /** answer only: did our last offer carry the frame field? */
  offered?: boolean;
  /** the incoming description's `frame` value, or null */
  frame: string | null;
  /** did its frameMac verify (meaningful only when frame === "v1" and hasSecret) */
  macValid: boolean;
}

export function negotiate(i: NegotiationInput): FrameOutcome {
  const present = i.frame === FRAME_MODE_V1;
  const pinned = i.pinned && i.hasSecret;
  // Unreachable in a consistent run (a pinned pair refuses before it could settle on plain), and
  // refused if it ever happens: a pinned pair never carries on without frames.
  if (pinned && i.mode === "plain") return { refuse: "downgrade" };
  if (i.incoming === "offer") {
    if (i.mode === "plain") return { mode: "plain" };
    if (present) {
      if (!i.hasSecret) return i.mode === "frame" ? { refuse: "mismatch" } : { mode: "plain" };
      return i.macValid ? { mode: "frame" } : { refuse: "mismatch" };
    }
    return pinned || i.mode === "frame" ? { refuse: "downgrade" } : { mode: "plain" };
  }
  if (i.offered) {
    if (present) return i.macValid && i.hasSecret ? { mode: "frame" } : { refuse: "mismatch" };
    return pinned || i.mode === "frame" ? { refuse: "downgrade" } : { mode: "plain" };
  }
  return present ? { refuse: "unexpected" } : { mode: "plain" };
}

export function offerCarriesFrame(mode: FrameMode, hasSecret: boolean): boolean {
  return mode === "frame" || (mode === "undecided" && hasSecret);
}

export function answerCarriesFrame(mode: FrameMode): boolean {
  return mode === "frame";
}
