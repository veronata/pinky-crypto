// SPDX-License-Identifier: Apache-2.0
//
// The TypeScript reference for psk_v2 (in the apps' store releases since 2026-12-21; the server never runs it).

// psk_v2: the in-person secret mixed into the message key. REFERENCE implementation that iOS
// (Swift `PskV2`) and Android (Kotlin `PskV2`) mirror. Spec: spec/PSK-V2-SPEC.md.
// Shared vectors, asserted in TS, Swift and Kotlin: vectors/psk-v2-vectors.json (regenerate with
// `node ts/tools/gen-psk-v2-vectors.ts`; never by hand).
// Pure WebCrypto, no server imports. The SERVER NEVER RUNS ANY OF THIS: it only relays the
// "v2." strings below as opaque ciphertext. It lives here so the three platforms are checked
// against one definition (the same arrangement as keyInLink.ts).
//
// ── 1. Keys ─────────────────────────────────────────────────────────────────────────────────────
//
//   K   = the 32-byte session key the apps already store (HKDF(X25519, salt "PinkyBond-v1"))
//   s   = the 32-byte in-person secret, read from a QR on the partner's screen; never sent
//   K2  = HKDF-SHA256(ikm = K ‖ s, salt = "PinkyBond-v2-psk",     info = "", L = 32)   message key
//   CK  = HKDF-SHA256(ikm = K2,    salt = "PinkyBond-v2-confirm", info = "", L = 32)   confirmation MAC key
//
//   K2 replaces K ONLY as the AES-GCM key of relay messages (and of legacy v1 media blobs). The relay
//   auth key, the 6-digit code, the check QR, the call fingerprint key and the account-link verifier
//   all keep deriving from K: the stored K is never replaced.
//
// ── 2. Envelope v2 ──────────────────────────────────────────────────────────────────────────────
//
//   lp(x)     = u32be(len(UTF-8 x)) ‖ UTF-8 x
//   aad       = lp("PinkyBond-v2") ‖ lp(messageType) ‖ lp(senderRole) ‖ lp(pairingId)
//   padded    = plaintext ‖ 0x80 ‖ 0x00 … to bucket(len(plaintext) + 1) bytes
//   bucket(n) = max(256, next power of two ≥ n)  for n ≤ 16384;  else ceil(n / 16384) · 16384
//   wire      = "v2." ‖ base64( nonce(12) ‖ AES-256-GCM(K2, nonce, padded, aad) ‖ tag(16) )
//
//   A v1 ciphertext is plain standard base64, which never contains ".", so "v2." is unambiguous.
//   Opening: prefix "v2." required; nonce = first 12 bytes; tag = last 16; ≥ 12 + 256 + 16 bytes;
//   the AAD the RECEIVER rebuilds uses the PARTNER's role (a reflected own message fails);
//   unpad = drop trailing 0x00, then require and drop one 0x80. Anything else fails.
//
// ── 3. Confirmation ─────────────────────────────────────────────────────────────────────────────
//
//   mac = base64( HMAC-SHA256(CK, lp("PinkyBond-v2-confirm") ‖ lp(pairingId) ‖ lp(senderRole)) )
//   Sent as app_event kind "psk_confirm", extra {"v": "1", "mac": mac}. It proves the sender holds
//   K and s; it reveals neither (HMAC under a key derived from a 256-bit secret).
//
// ── 4. Check QR with s ──────────────────────────────────────────────────────────────────────────
//
//   "pinkypair-check:" ‖ base64url(HKDF(K, "PinkyPair-Check-v1", 16)) ‖ "&s=" ‖ base64url(s)
//   The 38-char check part is exactly key-in-link's; `s` is accepted only when the check matches.
//
// ── 5. State machine ────────────────────────────────────────────────────────────────────────────
//
//   See `PskRecord` below and spec/PSK-V2-SPEC.md §5. Pure functions over a value record;
//   every platform implements the same transitions and runs the same scenarios
//   (psk-v2-vectors.json → scenarios).

import { b64, b64url, CHECK_PREFIX, checkPayload, fromB64urlExact, IN_PERSON_SECRET_BYTES } from "./keyInLink.ts";

export const PSK_SALT = "PinkyBond-v2-psk";
export const CONFIRM_SALT = "PinkyBond-v2-confirm";
export const CONFIRM_LABEL = "PinkyBond-v2-confirm";
export const AAD_LABEL = "PinkyBond-v2";
export const WIRE_PREFIX = "v2.";
export const CAPABILITY = "psk_v2";
export const CONFIRM_KIND = "psk_confirm";
export const PAD_MIN = 256;
export const PAD_STEP = 16384;
export const NONCE_BYTES = 12;
export const TAG_BYTES = 16;
/** A secret this phone SHOWED in a check QR is good for this long unless the partner confirms it. */
export const SHOWN_TTL_MS = 10 * 60 * 1000;

const enc = new TextEncoder();
type Bytes = Uint8Array<ArrayBuffer>;
const bytes = (b: Uint8Array): Bytes => new Uint8Array(b) as Bytes;

function concat(parts: Uint8Array[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out as Bytes;
}

export function lp(s: string): Uint8Array {
  const b = enc.encode(s);
  const out = new Uint8Array(4 + b.length);
  new DataView(out.buffer).setUint32(0, b.length);
  out.set(b, 4);
  return out;
}

async function hkdf(ikm: Uint8Array, salt: string, length: number): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", bytes(ikm), "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: bytes(enc.encode(salt)), info: new Uint8Array(0) }, key, length * 8));
}

async function hmac(key: Uint8Array, msg: Uint8Array): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey("raw", bytes(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, bytes(msg)));
}

// ── 1. Keys ──

export async function messageKey(sessionKey: Uint8Array, secret: Uint8Array): Promise<Uint8Array> {
  if (sessionKey.length !== 32 || secret.length !== IN_PERSON_SECRET_BYTES) throw new Error("pskV2: K and s must be 32 bytes");
  return hkdf(concat([sessionKey, secret]), PSK_SALT, 32);
}

export async function confirmKey(k2: Uint8Array): Promise<Uint8Array> {
  return hkdf(k2, CONFIRM_SALT, 32);
}

// ── 2. Envelope ──

export function aad(messageType: string, senderRole: string, pairingId: string): Uint8Array {
  return concat([lp(AAD_LABEL), lp(messageType), lp(senderRole), lp(pairingId)]);
}

export function bucket(n: number): number {
  if (n <= PAD_STEP) {
    let b = PAD_MIN;
    while (b < n) b *= 2;
    return b;
  }
  return Math.ceil(n / PAD_STEP) * PAD_STEP;
}

export function pad(plain: Uint8Array): Uint8Array {
  const out = new Uint8Array(bucket(plain.length + 1));
  out.set(plain, 0);
  out[plain.length] = 0x80;
  return out;
}

export function unpad(padded: Uint8Array): Uint8Array | null {
  let i = padded.length - 1;
  while (i >= 0 && padded[i] === 0) i--;
  if (i < 0 || padded[i] !== 0x80) return null;
  return padded.slice(0, i);
}

export const isV2 = (wire: unknown): wire is string => typeof wire === "string" && wire.startsWith(WIRE_PREFIX);

/** `nonce` only for vectors; real senders let it be random. */
export async function seal(k2: Uint8Array, messageType: string, senderRole: string, pairingId: string,
                           plaintext: Uint8Array, nonce: Uint8Array = crypto.getRandomValues(new Uint8Array(NONCE_BYTES))): Promise<string> {
  return sealPadded(k2, messageType, senderRole, pairingId, pad(plaintext), nonce);
}

/** Seals an already-padded body (vectors use it to build badly padded mustFail cases). */
export async function sealPadded(k2: Uint8Array, messageType: string, senderRole: string, pairingId: string,
                                 padded: Uint8Array, nonce: Uint8Array): Promise<string> {
  const key = await crypto.subtle.importKey("raw", bytes(k2), "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: bytes(nonce), additionalData: bytes(aad(messageType, senderRole, pairingId)), tagLength: 128 },
    key, bytes(padded)));
  return WIRE_PREFIX + b64(concat([nonce, ct]));
}

/** Plaintext, or null on ANY failure. `senderRole` is the role the receiver expects: its partner's. */
export async function open(k2: Uint8Array, messageType: string, senderRole: string, pairingId: string, wire: unknown): Promise<Uint8Array | null> {
  if (!isV2(wire)) return null;
  const body = wire.slice(WIRE_PREFIX.length);
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(body) || body.length % 4 !== 0) return null;
  let raw: Uint8Array;
  try { raw = Uint8Array.from(atob(body), (c) => c.charCodeAt(0)); } catch { return null; }
  if (raw.length < NONCE_BYTES + PAD_MIN + TAG_BYTES) return null;
  try {
    const key = await crypto.subtle.importKey("raw", bytes(k2), "AES-GCM", false, ["decrypt"]);
    const padded = new Uint8Array(await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: bytes(raw.slice(0, NONCE_BYTES)), additionalData: bytes(aad(messageType, senderRole, pairingId)), tagLength: 128 },
      key, bytes(raw.slice(NONCE_BYTES))));
    return unpad(padded);
  } catch {
    return null;
  }
}

// ── 3. Confirmation ──

export function confirmMessage(pairingId: string, senderRole: string): Uint8Array {
  return concat([lp(CONFIRM_LABEL), lp(pairingId), lp(senderRole)]);
}

export async function confirmMac(sessionKey: Uint8Array, secret: Uint8Array, pairingId: string, senderRole: string): Promise<string> {
  const ck = await confirmKey(await messageKey(sessionKey, secret));
  return b64(await hmac(ck, confirmMessage(pairingId, senderRole)));
}

export async function verifyConfirmMac(mac: unknown, sessionKey: Uint8Array, secret: Uint8Array, pairingId: string, senderRole: string): Promise<boolean> {
  if (typeof mac !== "string") return false;
  const want = await confirmMac(sessionKey, secret, pairingId, senderRole);
  if (mac.length !== want.length) return false;
  let d = 0;
  for (let i = 0; i < want.length; i++) d |= mac.charCodeAt(i) ^ want.charCodeAt(i);
  return d === 0;
}

// ── 4. Check QR with s ──

export async function checkPayloadWithSecret(sessionKey: Uint8Array, secret: Uint8Array): Promise<string> {
  return (await checkPayload(sessionKey)) + "&s=" + b64url(secret);
}

export type CheckScan = { kind: "match"; secret: Uint8Array | null } | { kind: "mismatch" } | { kind: "notACheckCode" };

/** Scanner side. `s` is returned only with a matching check; a malformed `s` is dropped, never fatal. */
export async function parseCheckScan(scanned: string, sessionKey: Uint8Array): Promise<CheckScan> {
  const text = scanned.trim();
  if (!text.startsWith(CHECK_PREFIX)) return { kind: "notACheckCode" };
  const amp = text.indexOf("&");
  const checkPart = amp < 0 ? text : text.slice(0, amp);
  if (fromB64urlExact(checkPart.slice(CHECK_PREFIX.length), 16) === null) return { kind: "notACheckCode" };
  const own = await checkPayload(sessionKey);
  let d = checkPart.length === own.length ? 0 : 1;
  for (let i = 0; i < Math.min(own.length, checkPart.length); i++) d |= own.charCodeAt(i) ^ checkPart.charCodeAt(i);
  if (d !== 0) return { kind: "mismatch" };
  let secret: Uint8Array | null = null;
  let count = 0;
  if (amp >= 0) {
    for (const param of text.slice(amp + 1).split("&")) {
      if (!param.startsWith("s=")) continue;
      count++;
      secret = fromB64urlExact(param.slice(2), IN_PERSON_SECRET_BYTES);
    }
  }
  return { kind: "match", secret: count === 1 ? secret : null };
}

// ── 5. State machine ────────────────────────────────────────────────────────────────────────────

export type Origin = "pairing" | "shown" | "scanned";
export type Slot = "active" | "candidate" | "previous";
/** `hello`: this phone's confirmation for it is handed to the relay. `ok`: the partner proved it holds it. */
export type PskSecret = { s: string /* hex */; origin: Origin; at: number; hello: boolean; ok: boolean };

/** One per pairing, persisted beside K, never in a backup. `send` and `lock` only ever go false → true. */
export type PskRecord = {
  pairingId: string;
  active: PskSecret | null;
  candidate: PskSecret | null;
  /** The active secret before the last rotation: still OPENS the partner's messages, never seals. */
  previous: string | null;
  /** This phone seals partner content under K2(active) only, never K again. */
  send: boolean;
  /** This phone refuses K-only content from the partner (it has seen the partner seal under K2). */
  lock: boolean;
  /** The partner seals under a key this phone lacks (a restored phone): scan again together. */
  rescan: boolean;
  /** This phone refused K-only content from the partner (the partner lost its key): scan again together. */
  partnerStale: boolean;
  /** The last confirmation from the partner matched none of this phone's secrets. */
  mismatch: boolean;
};

export const emptyRecord = (pairingId: string): PskRecord => ({
  pairingId, active: null, candidate: null, previous: null, send: false, lock: false, rescan: false, partnerStale: false, mismatch: false,
});

/** A restored phone whose backup said the pairing was on the in-person key (the flag, never the key). */
export const restoredRecord = (pairingId: string): PskRecord => ({ ...emptyRecord(pairingId), send: true, lock: true, rescan: true });

const shownExpired = (x: PskSecret | null, now: number) => !!x && x.origin === "shown" && !x.hello && now - x.at > SHOWN_TTL_MS;

/** A new secret: from pairing, from scanning the partner's check QR, or minted to show in ours. */
export function storeSecret(rec: PskRecord, s: string, origin: Origin, now: number): PskRecord {
  if (rec.active?.s === s || rec.candidate?.s === s) return rec;
  const fresh: PskSecret = { s, origin, at: now, hello: false, ok: false };
  // Until this phone seals under K2 (or when it has no key at all) the new secret simply replaces
  // the old: nothing was ever sealed under it. Once sealing under K2, it waits as the candidate,
  // so this phone never falls back to K while the two phones move to the new one.
  if (!rec.send || !rec.active) return { ...rec, active: fresh, candidate: null };
  return { ...rec, candidate: fresh };
}

/**
 * The secret this phone's check QR carries now: reuse, or mint (`minted`) when none is usable. A pairing secret the
 * partner has not proven is never reused: it rode the pairing QR, which a camera app may have opened in a browser
 * (§7.1, the partner's phone then dropped it), so the check QR must carry one that was only ever on this screen.
 */
export function qrSecret(rec: PskRecord, now: number, minted: string): { rec: PskRecord; s: string } {
  const slot: "active" | "candidate" = rec.send && rec.active ? "candidate" : "active";
  const current = rec[slot];
  if (current && !shownExpired(current, now) && (current.origin !== "pairing" || current.ok)) return { rec, s: current.s };
  const cleared: PskRecord = slot === "active" ? { ...rec, active: null } : { ...rec, candidate: null };
  return { rec: storeSecret(cleared, minted, "shown", now), s: minted };
}

/**
 * A screenshot (or the screen was being captured) while the check QR was up: the secret in the QR
 * slot may have left the room, so forget it. It is never one this phone already seals under (that
 * one is `active` with `send`, and the QR slot is then the candidate). The next QR mints a fresh one.
 */
export function forgetShown(rec: PskRecord): PskRecord {
  if (rec.send && rec.active) return { ...rec, candidate: null };
  return { ...rec, active: null };
}

export type SealChoice = { kind: "v1" } | { kind: "v2"; s: string } | { kind: "refuse" };

/**
 * Partner content: K2(active) once sending under K2, never K again; K before that. Only under a
 * secret the partner has proved it holds (`ok`): a restored phone that just scanned waits for that.
 */
export function sealContent(rec: PskRecord): SealChoice {
  if (!rec.send) return { kind: "v1" };
  return rec.active?.ok ? { kind: "v2", s: rec.active.s } : { kind: "refuse" };
}

/** A psk_confirm for secret `s`: under K2(s) once sending under K2 (never K), else K (it carries only a MAC). */
export function sealConfirm(rec: PskRecord, s: string): SealChoice {
  return rec.send ? { kind: "v2", s } : { kind: "v1" };
}

/** Which secrets may open a v2 envelope, in the order to try. */
export function openOrder(rec: PskRecord): { slot: Slot; s: string }[] {
  const out: { slot: Slot; s: string }[] = [];
  if (rec.active) out.push({ slot: "active", s: rec.active.s });
  if (rec.candidate) out.push({ slot: "candidate", s: rec.candidate.s });
  if (rec.previous) out.push({ slot: "previous", s: rec.previous });
  return out;
}

/** Per received row, decided against the record as it was when the batch began. */
export type Received =
  | { env: "v2"; opened: Slot | null }
  /** `refused`: it opened under K, but this phone is locked and it was not a psk_confirm. */
  | { env: "v1"; refused: boolean };

/** May a v1 (K-only) row be used? Before `lock`, yes. After, only a psk_confirm (it carries a MAC, never content). */
export const acceptsV1 = (rec: PskRecord, isConfirm: boolean): boolean => !rec.lock || isConfirm;

function promote(rec: PskRecord): PskRecord {
  if (!rec.candidate) return rec;
  return { ...rec, previous: rec.active?.s ?? rec.previous, active: rec.candidate, candidate: null };
}

const proven = (rec: PskRecord): PskRecord => (rec.active ? { ...rec, active: { ...rec.active, ok: true } } : rec);

/** Applied after a whole batch, so a K-only row the partner sent just before switching still counts. */
export function afterRow(rec: PskRecord, row: Received): PskRecord {
  if (row.env === "v1") return row.refused ? { ...rec, partnerStale: true } : rec;
  switch (row.opened) {
    case null: return { ...rec, rescan: true };
    case "previous": return { ...rec, lock: true };
    case "candidate": return { ...proven(promote(rec)), send: true, lock: true, rescan: false, partnerStale: false };
    case "active": return { ...proven(rec), send: true, lock: true, rescan: false, partnerStale: false };
  }
}

/**
 * The partner's psk_confirm. `verify(s)` checks its MAC for secret `s` with the PARTNER's role.
 * Returns the updated record and the secret this phone now owes its own confirmation for (or null).
 */
export function onConfirm(rec: PskRecord, now: number, verify: (s: string) => boolean): { rec: PskRecord; reply: string | null } {
  for (const slot of ["active", "candidate"] as const) {
    const x = rec[slot];
    if (!x || shownExpired(x, now) || !verify(x.s)) continue;
    let next = proven(slot === "candidate" ? promote(rec) : rec);
    next = { ...next, send: true, rescan: false, mismatch: false };
    return { rec: next, reply: next.active && !next.active.hello ? next.active.s : null };
  }
  return { rec: { ...rec, mismatch: true }, reply: null };
}

/** Secrets this phone should send its confirmation for now, unasked. */
export function confirmsDue(rec: PskRecord, partnerAdvertises: boolean): string[] {
  const out: string[] = [];
  for (const x of [rec.active, rec.candidate]) {
    if (!x || x.hello) continue;
    // A scanned secret: the partner showed it, so it holds it. A pairing secret: once the partner's
    // app says it speaks psk_v2. A shown one: only in reply to the partner's confirmation (onConfirm).
    if (x.origin === "scanned" || (x.origin === "pairing" && partnerAdvertises) || (x === rec.active && rec.send)) out.push(x.s);
  }
  return out;
}

/** The confirmation for `s` was handed to the relay outbox. */
export function markConfirmSent(rec: PskRecord, s: string): PskRecord {
  const mark = (x: PskSecret | null) => (x && x.s === s ? { ...x, hello: true } : x);
  return { ...rec, active: mark(rec.active), candidate: mark(rec.candidate) };
}

export type PskStatus = "off" | "waiting" | "on" | "scanAgain";

/** What Settings shows. `on` = both phones seal under K2 and this one refuses K. */
export function status(rec: PskRecord | null): PskStatus {
  if (!rec) return "off";
  if (rec.rescan || rec.partnerStale || (rec.send && !rec.active?.ok)) return "scanAgain";
  if (rec.lock && rec.active) return "on";
  if (rec.active || rec.send) return "waiting";
  return "off";
}

// ── 6. One received row, end to end (what every receive path does) ──────────────────────────────

export const hexToBytes = (h: string) => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));

export type RowOutcome =
  | { result: "accept"; plaintext: Uint8Array; row: Received }
  | { result: "refuse"; row: Received }
  | { result: "drop"; row: Received | null };

/**
 * Classify one received relay row against the record AS IT WAS WHEN THE BATCH BEGAN. `openV1` is the
 * existing K-only AES-GCM open (PinkyCrypto.decrypt); `isConfirm` says whether a K-only plaintext is a
 * psk_confirm app event. The caller collects every `row` and applies `afterRow` once the batch is done.
 */
export async function openRow(rec: PskRecord, sessionKey: Uint8Array, wire: string, messageType: string, partnerRole: string,
                              openV1: (wire: string) => Uint8Array | null, isConfirm: (messageType: string, plain: Uint8Array) => boolean): Promise<RowOutcome> {
  if (isV2(wire)) {
    for (const { slot, s } of openOrder(rec)) {
      const plain = await open(await messageKey(sessionKey, hexToBytes(s)), messageType, partnerRole, rec.pairingId, wire);
      if (plain) return { result: "accept", plaintext: plain, row: { env: "v2", opened: slot } };
    }
    return { result: "drop", row: { env: "v2", opened: null } };
  }
  const plain = openV1(wire);
  if (!plain) return { result: "drop", row: null };
  if (acceptsV1(rec, isConfirm(messageType, plain))) return { result: "accept", plaintext: plain, row: { env: "v1", refused: false } };
  return { result: "refuse", row: { env: "v1", refused: true } };
}
