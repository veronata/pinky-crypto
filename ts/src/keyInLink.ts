// SPDX-License-Identifier: Apache-2.0
//
// Copied from the server (`keyInLink.ts`; in store releases since 2026-12-21).
// No edits. Pure WebCrypto; this is the reference the Swift and Kotlin copies mirror.
// BEGIN COPY ts-keyinlink
// Key-in-link pairing: the REFERENCE implementation the iOS and Android
// clients mirror. Spec: spec/CORE-SPEC.md §3. Shared test vector, asserted in TS,
// Swift and Kotlin: vectors/key-in-link-vectors.json (generated in the
// apps' repository; never by hand).
// Pure WebCrypto, no server imports: runs under plain `node --test` and in the server runtime.
// The server itself only uses `parseKeyProofArg` (relay.ts completePairingSession); everything
// else is here so the three platforms are checked against ONE definition.
//
// ── 1. Invite fragment ─────────────────────────────────────────────────────────────────────────
//
//   https://pinkybond.app/pair?session=<id>[&via=qr]#k=<K>&t=<T>[&s=<S>]
//
//   K = base64url, NO padding, of the initiator's raw 32-byte X25519 public key  (exactly 43 chars)
//   T = base64url, NO padding, of a fresh random 16-byte invite token             (exactly 22 chars)
//   S = base64url, NO padding, of a fresh random 32-byte IN-PERSON SECRET         (exactly 43 chars)
//       OPTIONAL, and ONLY on the link rendered as a QR code (`via=qr`): never on a shared or
//       copied link, which travels through a messenger and is not "in person". Stored by both
//       phones, NOT used for any key yet (forward-secrecy design §3, `psk_v2`), and NOT part of
//       the key proof below; possession is confirmed when psk_v2 first uses it.
//
//   Built as exactly "#k=<K>&t=<T>" or "#k=<K>&t=<T>&s=<S>" (that order). Parsing: a leading "#"
//   is optional; params are split on "&", each on its first "="; unknown params are ignored
//   (future-proof); values are percent-decoded once (a share sheet may encode them); `k` and `t`
//   must each appear EXACTLY once (a repeated one is rejected as ambiguous) and decode to exactly
//   32 / 16 bytes using the url-safe alphabet without padding. Anything else ⇒ null ⇒ the client
//   pairs as an old client ("not checked"). `s` never fails a parse: absent, repeated or not
//   exactly 32 canonical bytes ⇒ it is DROPPED (`inPersonSecret` absent) and k/t stand.
//
// ── 2. Key proof (responder → server → initiator) ───────────────────────────────────────────────
//
//   msg   = UTF-8 "PinkyPair-v1"                       (12 bytes, NO length prefix)
//         ‖ u32be(len(sid))     ‖ UTF-8 sessionId       (exactly as on the wire, case preserved)
//         ‖ u32be(32)           ‖ initiatorPub          (raw 32 bytes: whoever MADE the invite)
//         ‖ u32be(32)           ‖ responderPub          (raw 32 bytes: whoever claims it)
//   proof = HMAC-SHA256(key = T (the 16 raw token bytes), msg)                       (32 bytes)
//   wire  = standard base64 WITH padding (exactly 44 chars, ending "=")
//
//   u32be = 4-byte big-endian unsigned length in BYTES. "initiator"/"responder" are roles, not
//   apps: Bloom-made invite ⇒ initiator = her; Bond-made invite (spec §3.7) ⇒ initiator = him.
//
// ── 3. Check QR for "not checked yet" pairs (spec §3.5) ─────────────────────────────────────────
//
//   check   = HKDF-SHA256(ikm = sessionKey, salt = UTF-8 "PinkyPair-Check-v1", info = empty, L = 16)
//   payload = "pinkypair-check:" + base64url-no-pad(check)                (16 + 22 = 38 chars)
//
//   sessionKey = the 32-byte shared secret AS THE APPS STORE IT: PinkyCrypto.deriveSharedSecret
//   (iOS and Android, identical) = HKDF-SHA256(ikm = raw X25519 shared secret,
//   salt = UTF-8 "PinkyBond-v1", info = empty, L = 32). Same input as deriveRelayAuthKey and the
//   6-digit verification code; fixture `sessionKeyHex` in interop-vectors-crypto.json.

export const KEY_PROOF_LABEL = "PinkyPair-v1";
export const CHECK_SALT = "PinkyPair-Check-v1";
export const CHECK_PREFIX = "pinkypair-check:";
export const SESSION_SALT = "PinkyBond-v1";
export const PUBLIC_KEY_BYTES = 32;
export const TOKEN_BYTES = 16;
export const KEY_PROOF_BYTES = 32;
export const IN_PERSON_SECRET_BYTES = 32;

const enc = new TextEncoder();
type Bytes = Uint8Array<ArrayBuffer>;
const bytes = (b: Uint8Array): Bytes => new Uint8Array(b) as Bytes;

// ── base64 ─────────────────────────────────────────────────────────────────────────────────────

function toBinary(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return s;
}
function fromBinary(bin: string): Uint8Array {
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
export const b64 = (b: Uint8Array): string => btoa(toBinary(b));
export const b64url = (b: Uint8Array): string => b64(b).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

/** Strict base64url, no padding → bytes of exactly `len`; null otherwise. */
export function fromB64urlExact(s: unknown, len: number): Uint8Array | null {
  const chars = Math.ceil((len * 4) / 3);
  if (typeof s !== "string" || s.length !== chars || !/^[A-Za-z0-9_-]+$/.test(s)) return null;
  try {
    const t = s.replace(/-/g, "+").replace(/_/g, "/");
    const out = fromBinary(atob(t + "===".slice((t.length + 3) % 4)));
    // Re-encode: rejects non-canonical trailing bits (two strings must never mean one key).
    return out.length === len && b64url(out) === s ? out : null;
  } catch {
    return null;
  }
}

/** Strict standard base64 WITH padding → bytes of exactly `len`; null otherwise. */
export function fromB64Exact(s: unknown, len: number): Uint8Array | null {
  const chars = 4 * Math.ceil(len / 3);
  if (typeof s !== "string" || s.length !== chars || !/^[A-Za-z0-9+/]+={0,2}$/.test(s)) return null;
  try {
    const out = fromBinary(atob(s));
    return out.length === len && b64(out) === s ? out : null;
  } catch {
    return null;
  }
}

// ── 1. Fragment ────────────────────────────────────────────────────────────────────────────────

export type KeyFragment = {
  initiatorPublicKey: Uint8Array;
  token: Uint8Array;
  /** `s`: 32 bytes, only when the fragment came from a QR and carried a well-formed one. */
  inPersonSecret?: Uint8Array;
};

/**
 * "#k=<K>&t=<T>", the exact string to append to the invite link. With `inPersonSecret` (ONLY for
 * the link rendered as a QR code): "#k=<K>&t=<T>&s=<S>".
 */
export function buildKeyFragment(initiatorPublicKey: Uint8Array, token: Uint8Array, inPersonSecret?: Uint8Array): string {
  if (initiatorPublicKey.length !== PUBLIC_KEY_BYTES) throw new Error("keyInLink: public key must be 32 bytes");
  if (token.length !== TOKEN_BYTES) throw new Error("keyInLink: token must be 16 bytes");
  if (inPersonSecret !== undefined && inPersonSecret.length !== IN_PERSON_SECRET_BYTES) {
    throw new Error("keyInLink: in-person secret must be 32 bytes");
  }
  const s = inPersonSecret ? `&s=${b64url(inPersonSecret)}` : "";
  return `#k=${b64url(initiatorPublicKey)}&t=${b64url(token)}${s}`;
}

/**
 * Parse a fragment ("#k=…&t=…[&s=…]", with or without "#"); null when `k`/`t` are absent, repeated
 * or malformed. A malformed or repeated `s` is dropped (never fails the parse); unknown keys are ignored.
 */
export function parseKeyFragment(fragment: unknown): KeyFragment | null {
  if (typeof fragment !== "string" || fragment.length > 2048) return null;
  const body = fragment.startsWith("#") ? fragment.slice(1) : fragment;
  let k: string | undefined, t: string | undefined, s: string | undefined, kSeen = 0, tSeen = 0, sSeen = 0;
  for (const part of body.split("&")) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    const name = part.slice(0, eq);
    if (name !== "k" && name !== "t" && name !== "s") continue; // unknown keys: ignored, never decoded
    let value: string;
    try { value = decodeURIComponent(part.slice(eq + 1)); } catch {
      if (name === "s") { sSeen++; continue; } // a broken `s` is dropped, not fatal
      return null;
    }
    if (name === "k") { k = value; kSeen++; }
    else if (name === "t") { t = value; tSeen++; }
    else { s = value; sSeen++; }
  }
  if (kSeen !== 1 || tSeen !== 1) return null;
  const initiatorPublicKey = fromB64urlExact(k, PUBLIC_KEY_BYTES);
  const token = fromB64urlExact(t, TOKEN_BYTES);
  if (!initiatorPublicKey || !token) return null;
  const inPersonSecret = sSeen === 1 ? fromB64urlExact(s, IN_PERSON_SECRET_BYTES) : null;
  return inPersonSecret ? { initiatorPublicKey, token, inPersonSecret } : { initiatorPublicKey, token };
}

/** A fresh 32-byte in-person secret from the platform CSPRNG (the QR's `s`). */
export function newInPersonSecret(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(IN_PERSON_SECRET_BYTES));
}

/** The fragment of a whole invite URL (text after the first "#"), parsed; null if none or bad. */
export function parseKeyFragmentFromUrl(url: unknown): KeyFragment | null {
  if (typeof url !== "string") return null;
  const i = url.indexOf("#");
  return i < 0 ? null : parseKeyFragment(url.slice(i + 1));
}

// ── 2. Key proof ───────────────────────────────────────────────────────────────────────────────

function u32be(n: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n, false);
  return out;
}
function concat(parts: Uint8Array[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out as Bytes;
}

/** The exact bytes the proof's HMAC covers (§2 above). Exported for the vector and for debugging clients. */
export function keyProofMessage(sessionId: string, initiatorPublicKey: Uint8Array, responderPublicKey: Uint8Array): Bytes {
  if (initiatorPublicKey.length !== PUBLIC_KEY_BYTES || responderPublicKey.length !== PUBLIC_KEY_BYTES) {
    throw new Error("keyInLink: public keys must be 32 bytes");
  }
  const sid = enc.encode(sessionId);
  return concat([
    enc.encode(KEY_PROOF_LABEL),
    u32be(sid.length), sid,
    u32be(initiatorPublicKey.length), initiatorPublicKey,
    u32be(responderPublicKey.length), responderPublicKey,
  ]);
}

async function hmac(key: Uint8Array, msg: Uint8Array): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey("raw", bytes(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, bytes(msg)));
}

/** Raw 32-byte proof. */
export async function keyProofBytes(token: Uint8Array, sessionId: string, initiatorPublicKey: Uint8Array, responderPublicKey: Uint8Array): Promise<Uint8Array> {
  if (token.length !== TOKEN_BYTES) throw new Error("keyInLink: token must be 16 bytes");
  return hmac(token, keyProofMessage(sessionId, initiatorPublicKey, responderPublicKey));
}

/** The proof as sent on the wire (`relay:completePairingSession { keyProof }`): standard base64, padded. */
export async function keyProof(token: Uint8Array, sessionId: string, initiatorPublicKey: Uint8Array, responderPublicKey: Uint8Array): Promise<string> {
  return b64(await keyProofBytes(token, sessionId, initiatorPublicKey, responderPublicKey));
}

/** Initiator side: does the proof the server relayed match the responder key the server relayed? Constant-time. */
export async function verifyKeyProof(proof: unknown, token: Uint8Array, sessionId: string, initiatorPublicKey: Uint8Array, responderPublicKey: Uint8Array): Promise<boolean> {
  const given = fromB64Exact(proof, KEY_PROOF_BYTES);
  if (!given || token.length !== TOKEN_BYTES) return false;
  const want = await keyProofBytes(token, sessionId, initiatorPublicKey, responderPublicKey);
  let diff = 0;
  for (let i = 0; i < KEY_PROOF_BYTES; i++) diff |= want[i] ^ given[i];
  return diff === 0;
}

/**
 * Server-side validation of the optional `keyProof` argument: canonical standard base64 (44 chars,
 * padded) of exactly 32 bytes. Returns the string to store unchanged, or null to reject. The server
 * cannot verify it (it never sees the token) and stores it opaquely.
 */
export function parseKeyProofArg(proof: unknown): string | null {
  return fromB64Exact(proof, KEY_PROOF_BYTES) ? (proof as string) : null;
}

// ── 3. Check QR ────────────────────────────────────────────────────────────────────────────────

async function hkdf(ikm: Uint8Array, salt: string, length: number): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", bytes(ikm), "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: bytes(enc.encode(salt)), info: new Uint8Array(0) }, key, length * 8));
}

/** "pinkypair-check:<22 chars>" from the stored 32-byte session key. */
export async function checkPayload(sessionKey: Uint8Array): Promise<string> {
  if (sessionKey.length !== 32) throw new Error("keyInLink: session key must be 32 bytes");
  return CHECK_PREFIX + b64url(await hkdf(sessionKey, CHECK_SALT, 16));
}

/** Scanner side: is this scanned text a well-formed check payload? (Compare with checkPayload, constant-time.) */
export const isCheckPayload = (s: unknown): s is string =>
  typeof s === "string" && s.startsWith(CHECK_PREFIX) && fromB64urlExact(s.slice(CHECK_PREFIX.length), 16) !== null;

// ── X25519 + session key (reference only, used by the vector generator and tests; the server
// never does key agreement). Mirrors PinkyCrypto.deriveSharedSecret on iOS and Android. ────────

const PKCS8_X25519_PREFIX = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20]);

async function importPrivate(priv: Uint8Array): Promise<CryptoKey> {
  if (priv.length !== 32) throw new Error("keyInLink: private key must be 32 bytes");
  return crypto.subtle.importKey("pkcs8", concat([PKCS8_X25519_PREFIX, priv]), { name: "X25519" }, true, ["deriveBits"]);
}

export async function x25519PublicKey(priv: Uint8Array): Promise<Uint8Array> {
  const jwk = await crypto.subtle.exportKey("jwk", await importPrivate(priv));
  const x = jwk.x!;
  return fromB64urlExact(x, 32)!;
}

/** PinkyCrypto.deriveSharedSecret: HKDF-SHA256(X25519(priv, pub), salt "PinkyBond-v1", info empty, 32). */
export async function deriveSessionKey(ownPrivate: Uint8Array, partnerPublic: Uint8Array): Promise<Uint8Array> {
  const pub = await crypto.subtle.importKey("raw", bytes(partnerPublic), { name: "X25519" }, false, []);
  const raw = new Uint8Array(await crypto.subtle.deriveBits({ name: "X25519", public: pub }, await importPrivate(ownPrivate), 256));
  return hkdf(raw, SESSION_SALT, 32);
}
// END COPY ts-keyinlink
