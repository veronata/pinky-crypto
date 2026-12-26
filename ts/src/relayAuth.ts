// SPDX-License-Identifier: Apache-2.0
//
// The relay's proof-of-possession check, from the server (`relayAuth.ts`, main).
//
// Three regions are copied unedited (between COPY markers): the timing constants, the
// Web Crypto helpers through `macMatches`, and `argDigest`. Everything else in the source
// reads and writes the server database (key lookup, nonce table, push-token state,
// rollout flags, logging) and is left out. The two small types and `verifyRelayAuth` at the
// bottom are NOT copies: they restate, without a database, the checks the server's
// `verifyCore` + `verifyRelayAuthMutation` make, so the vectors can exercise them.
// SPEC.md section 5 describes the server-side behaviour that is not reproduced here.

export interface RelayAuthArgs {
  authTs?: number | bigint;
  authNonce?: string;
  authMac?: string;
}

interface VerifyParams {
  fn: string;
  pairingId: string;
  role?: string;
  argDigest?: string;
  auth: RelayAuthArgs;
}

// BEGIN COPY ts-relayauth-constants
/** Max allowed difference between client auth timestamp and server time. */
const AUTH_SKEW_MS = 90 * 1000;
/** How long a nonce is remembered (must exceed the skew window). */
const NONCE_TTL_MS = 5 * 60 * 1000;
// END COPY ts-relayauth-constants

// BEGIN COPY ts-relayauth-helpers
// Web Crypto helpers (available in the server's default runtime)
// ---------------------------------------------------------------------------

// Returns Uint8Array<ArrayBuffer> (not the default Uint8Array<ArrayBufferLike>)
// so it satisfies BufferSource for crypto.subtle under TypeScript 7. The
// construction below already produces an ArrayBuffer-backed view; this only
// stops the declared type widening. No runtime change.
function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.length; i++) hex += bytes[i].toString(16).padStart(2, "0");
  return hex;
}

export async function sha256Hex(input: string): Promise<string> {
  const data = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return bytesToHex(new Uint8Array(digest));
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function canonicalString(p: VerifyParams, ts: number, nonce: string): string {
  return [p.fn, p.pairingId, p.role ?? "", p.argDigest ?? "", nonce, String(ts)].join("\n");
}

async function macMatches(authKeyB64: string, canonical: string, providedMacB64: string): Promise<boolean> {
  let provided: Uint8Array;
  try {
    provided = base64ToBytes(providedMacB64);
  } catch {
    return false;
  }
  const key = await crypto.subtle.importKey(
    "raw",
    base64ToBytes(authKeyB64),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(canonical)));
  return constantTimeEqual(sig, provided);
}
// END COPY ts-relayauth-helpers

// BEGIN COPY ts-relayauth-argdigest
/** Build the per-function arg digest the client also computes. Keep in sync with the iOS client. */
export const argDigest = {
  sendMessage: (messageType: string, ciphertext: string) => sha256Hex(`${messageType}|${ciphertext}`),
  storageId: (storageId: string) => sha256Hex(storageId),
  messageIds: (ids: string[]) => sha256Hex([...ids].sort().join(",")),
  callToken: (callId: string, callType: string) => sha256Hex(`${callId}|${callType}`),
};
// END COPY ts-relayauth-argdigest

export { AUTH_SKEW_MS, NONCE_TTL_MS, canonicalString, macMatches, constantTimeEqual, base64ToBytes, bytesToHex };
export type { VerifyParams };

/** What `verifyRelayAuth` decided. `ok: false` carries the server's reason string. */
export type RelayAuthResult = { ok: true; ts: number; nonce: string } | { ok: false; reason: string };

/**
 * NOT a copy. The checks the server makes on a SIGNED call for a pairing that has a registered
 * relay-auth key, in the server's order (relayAuth.ts `verifyCore`, then the nonce step of
 * `verifyRelayAuthMutation`):
 *   1. all three fields present, else "missing auth fields for a registered pairing";
 *   2. mutations only: |now - authTs| <= AUTH_SKEW_MS (90 s), else "auth timestamp outside the
 *      allowed window" (queries skip this: a reactive query re-runs with ageing args);
 *   3. HMAC-SHA256(authKey, canonical) equals authMac (constant time), else "HMAC mismatch";
 *   4. mutations only: (pairingId, nonce) not seen before, else "replayed nonce"; the server keeps
 *      a nonce until authTs + NONCE_TTL_MS (5 min).
 * `seenNonces` stands in for the server's nonce table (pass a Set to share it across calls).
 */
export async function verifyRelayAuth(
  p: VerifyParams,
  authKeyB64: string,
  opts: { kind: "mutation" | "query"; nowMs: number; seenNonces?: Set<string> },
): Promise<RelayAuthResult> {
  const { authTs: rawAuthTs, authNonce, authMac } = p.auth;
  if (rawAuthTs === undefined || !authNonce || !authMac) return { ok: false, reason: "missing auth fields for a registered pairing" };
  const authTs = typeof rawAuthTs === "bigint" ? Number(rawAuthTs) : rawAuthTs;
  if (opts.kind === "mutation" && Math.abs(opts.nowMs - authTs) > AUTH_SKEW_MS) {
    return { ok: false, reason: "auth timestamp outside the allowed window" };
  }
  if (!(await macMatches(authKeyB64, canonicalString(p, authTs, authNonce), authMac))) return { ok: false, reason: "HMAC mismatch" };
  if (opts.kind === "mutation" && opts.seenNonces) {
    const k = `${p.pairingId}\n${authNonce}`;
    if (opts.seenNonces.has(k)) return { ok: false, reason: "replayed nonce" };
    opts.seenNonces.add(k);
  }
  return { ok: true, ts: authTs, nonce: authNonce };
}
