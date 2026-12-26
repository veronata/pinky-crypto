// SPDX-License-Identifier: Apache-2.0
//
// NOT a copy. A TypeScript port, written for this repository, of the app crypto that has no
// TypeScript original (the server never does key agreement or message encryption):
//   swift/Sources/PinkyCrypto/PinkyCrypto.swift   (iOS)
//   kotlin/src/main/kotlin/com/pinkybloom/relay/PinkyCrypto.kt (Android)
//   ...and the call fingerprint check in CallSignal.swift / CallSignalEnvelope.kt,
// as the apps run them.
// It uses node:crypto (OpenSSL), deliberately NOT the WebCrypto API keyInLink.ts uses, so the
// vectors are checked by a third, independent implementation. Every function names the
// Swift original it mirrors. Where Swift and Kotlin differ (see vectors/README.md,
// "Known divergences"), this port follows Swift.
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";

export const SESSION_SALT = "PinkyBond-v1";
export const RELAY_AUTH_SALT = "PinkyBloom-RelayAuth-v1";
export const VERIFY_SALT = "PinkyBond-Verify-v1";
export const CALL_KEY_EXCHANGE_SALT = "PinkyBloom-CallKeyExchange-v1";
const GCM_NONCE_BYTES = 12;
const GCM_TAG_BYTES = 16;

// DER wrappers that turn a raw 32-byte X25519 key into something OpenSSL imports (RFC 8410).
const PKCS8_X25519_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");
const SPKI_X25519_PREFIX = Buffer.from("302a300506032b656e032100", "hex");

const hkdf = (ikm: Uint8Array, salt: string, length: number): Buffer =>
  Buffer.from(hkdfSync("sha256", ikm, Buffer.from(salt, "utf8"), Buffer.alloc(0), length));

function privateKeyObject(raw: Uint8Array) {
  if (raw.length !== 32) throw new Error("X25519 private key must be 32 bytes");
  return createPrivateKey({ key: Buffer.concat([PKCS8_X25519_PREFIX, raw]), format: "der", type: "pkcs8" });
}

function publicKeyObject(raw: Uint8Array) {
  if (raw.length !== 32) throw new Error("X25519 public key must be 32 bytes");
  return createPublicKey({ key: Buffer.concat([SPKI_X25519_PREFIX, raw]), format: "der", type: "spki" });
}

/** PinkyCrypto.publicKey(from:) — the raw 32-byte public key of a raw private key. */
export function publicKey(privateKey: Uint8Array): Buffer {
  const der = createPublicKey(privateKeyObject(privateKey)).export({ format: "der", type: "spki" });
  return Buffer.from(der.subarray(der.length - 32));
}

/** The raw X25519 output (not stored by the apps; exposed for the vectors and the planned psk_v2). */
export function x25519(ownPrivate: Uint8Array, partnerPublic: Uint8Array): Buffer {
  return diffieHellman({ privateKey: privateKeyObject(ownPrivate), publicKey: publicKeyObject(partnerPublic) });
}

/**
 * PinkyCrypto.deriveSharedSecret: HKDF-SHA256(ikm = X25519(own, partner), salt = "PinkyBond-v1",
 * info = empty, L = 32). This 32-byte value is what the apps store and call the "session key" /
 * "shared secret" / "pairing secret". null when key agreement fails (bad length, low-order point).
 */
export function deriveSharedSecret(ownPrivate: Uint8Array, partnerPublic: Uint8Array, salt = SESSION_SALT): Buffer | null {
  try {
    return hkdf(x25519(ownPrivate, partnerPublic), salt, 32);
  } catch {
    return null;
  }
}

/** Unsigned lexicographic order, as Swift's `Data.lexicographicallyPrecedes`. */
function precedes(a: Uint8Array, b: Uint8Array): boolean {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] < b[i];
  return a.length < b.length;
}

/** PinkyCrypto.generatePairingID: SHA-256(sorted(a, b) concatenated), first 16 bytes, lowercase hex. */
export function generatePairingID(ownPublicKey: Uint8Array, partnerPublicKey: Uint8Array): string {
  const [first, second] = precedes(ownPublicKey, partnerPublicKey) ? [ownPublicKey, partnerPublicKey] : [partnerPublicKey, ownPublicKey];
  return createHash("sha256").update(first).update(second).digest().subarray(0, 16).toString("hex");
}

/** AES-256-GCM, no AAD; returns nonce(12) || ciphertext || tag(16) (CryptoKit `SealedBox.combined`). */
export function encryptWithNonce(plaintext: Uint8Array, key: Uint8Array, nonce: Uint8Array): Buffer {
  if (nonce.length !== GCM_NONCE_BYTES) throw new Error("GCM nonce must be 12 bytes");
  const c = createCipheriv("aes-256-gcm", key, nonce);
  return Buffer.concat([nonce, c.update(plaintext), c.final(), c.getAuthTag()]);
}

/** PinkyCrypto.encrypt: a fresh random 12-byte nonce per message. */
export function encrypt(plaintext: Uint8Array, key: Uint8Array): Buffer {
  return encryptWithNonce(plaintext, key, randomBytes(GCM_NONCE_BYTES));
}

/** PinkyCrypto.decrypt: null on any failure (short input, wrong key, altered byte). */
export function decrypt(combined: Uint8Array, key: Uint8Array): Buffer | null {
  if (combined.length < GCM_NONCE_BYTES + GCM_TAG_BYTES || key.length !== 32) return null;
  try {
    const d = createDecipheriv("aes-256-gcm", key, combined.subarray(0, GCM_NONCE_BYTES));
    d.setAuthTag(combined.subarray(combined.length - GCM_TAG_BYTES));
    return Buffer.concat([d.update(combined.subarray(GCM_NONCE_BYTES, combined.length - GCM_TAG_BYTES)), d.final()]);
  } catch {
    return null;
  }
}

/** PinkyCrypto.encryptMessage: UTF-8 in, standard padded base64 of the combined form out. */
export const encryptMessage = (message: string, key: Uint8Array): string => encrypt(Buffer.from(message, "utf8"), key).toString("base64");

/** PinkyCrypto.decryptMessage. */
export function decryptMessage(base64Ciphertext: string, key: Uint8Array): string | null {
  const opened = decrypt(Buffer.from(base64Ciphertext, "base64"), key);
  return opened ? opened.toString("utf8") : null;
}

/** PinkyCrypto.deriveRelayAuthKey: HKDF-SHA256(ikm = session key, salt "PinkyBloom-RelayAuth-v1", L = 32). */
export const deriveRelayAuthKey = (sessionKey: Uint8Array): Buffer => hkdf(sessionKey, RELAY_AUTH_SALT, 32);

/** PinkyCrypto.relayAuthMAC: base64(HMAC-SHA256(key, UTF-8 message)). */
export const relayAuthMAC = (message: string, key: Uint8Array): string =>
  createHmac("sha256", key).update(message, "utf8").digest("base64");

/** PinkyCrypto.sha256Hex. */
export const sha256Hex = (s: string): string => createHash("sha256").update(s, "utf8").digest("hex");

/** RelayCallSigner.canonical / RelayAuth.canonical. */
export const relayCanonical = (fn: string, pairingId: string, role: string | null, argDigest: string | null, nonce: string, tsMillis: number): string =>
  [fn, pairingId, role ?? "", argDigest ?? "", nonce, String(tsMillis)].join("\n");

/**
 * PinkyCrypto.callKeyExchangeMAC: key = HKDF-SHA256(session key, salt "PinkyBloom-CallKeyExchange-v1", L = 32);
 * MAC = base64(HMAC-SHA256(key, "<callID>|<role>|<base64(publicValue)>")).
 */
export function callKeyExchangeMAC(publicValue: Uint8Array, callID: string, role: string, sessionKey: Uint8Array): string {
  const key = hkdf(sessionKey, CALL_KEY_EXCHANGE_SALT, 32);
  return createHmac("sha256", key).update(`${callID}|${role}|${Buffer.from(publicValue).toString("base64")}`, "utf8").digest("base64");
}

/** PinkyCrypto.verifyCallKeyExchangeMAC, constant time. */
export function verifyCallKeyExchangeMAC(mac: string, publicValue: Uint8Array, callID: string, role: string, sessionKey: Uint8Array): boolean {
  // Strict, padded standard base64 as Swift's `Data(base64Encoded:)` (Buffer.from would skip junk).
  if (mac.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(mac)) return false;
  const a = Buffer.from(callKeyExchangeMAC(publicValue, callID, role, sessionKey), "base64");
  const b = Buffer.from(mac, "base64");
  return a.length === b.length && timingSafeEqual(a, b);
}

/** PinkyCrypto.deriveVerificationCode: HKDF(L = 4, salt "PinkyBond-Verify-v1") as big-endian u32, mod 10^6, 6 digits. */
export function deriveVerificationCode(sessionKey: Uint8Array): string {
  return String(hkdf(sessionKey, VERIFY_SALT, 4).readUInt32BE(0) % 1_000_000).padStart(6, "0");
}

/** CallSignal.fingerprintFromSDP (Swift behaviour). */
export function fingerprintFromSdp(sdp: string): string | null {
  const prefix = "a=fingerprint:sha-256 ";
  for (const raw of sdp.split(/\r\n|\r|\n/)) {
    const line = raw.trim();
    if (!line.toLowerCase().startsWith(prefix)) continue;
    const value = line.slice(prefix.length).trim();
    return value === "" ? null : value;
  }
  return null;
}

export type CallSignalFields = {
  callId: string;
  sdp?: string | null;
  dtlsFingerprint?: string | null;
  fingerprintMac?: string | null;
  senderRole: string;
};

/** CallSignal.verifyFingerprint: MAC verifies, SDP carries that fingerprint, sender is not us. */
export function verifyFingerprint(signal: CallSignalFields, sessionKey: Uint8Array, ownRole: string): boolean {
  const fp = signal.dtlsFingerprint;
  const mac = signal.fingerprintMac;
  if (!fp || !mac) return false;
  if (signal.senderRole === ownRole) return false;
  if (!verifyCallKeyExchangeMAC(mac, Buffer.from(fp, "utf8"), signal.callId, signal.senderRole, sessionKey)) return false;
  if (!signal.sdp) return false;
  const inSdp = fingerprintFromSdp(signal.sdp);
  return inSdp !== null && inSdp.toLowerCase() === fp.toLowerCase();
}
