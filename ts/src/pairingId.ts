// SPDX-License-Identifier: Apache-2.0
//
// Copied from the server (`pairingId.ts`, main). No edits.
// BEGIN COPY ts-pairingid
// The pairingId two public keys derive — the SAME formula both clients use:
//   iOS     PinkyCrypto.generatePairingID(ownPublicKey:partnerPublicKey:)
//   Android PinkyCrypto.generatePairingID(ownPublicKey, partnerPublicKey)
// SHA-256 over the two RAW keys concatenated in lexicographic (unsigned byte)
// order, first 16 bytes as lowercase hex → 32 characters. Order-independent.
//
// The server computes it from a completed pairingSessions row so a relay-auth key
// can only be registered for a pairing that really happened (relay.ts
// registerRelayAuthKey, found in a security review). Pure: no server
// imports, runs under plain `node --test`.

function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> | null {
  try {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

/** Unsigned lexicographic compare, as Swift's `lexicographicallyPrecedes` on Data. */
function precedes(a: Uint8Array, b: Uint8Array): boolean {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return a[i] < b[i];
  }
  return a.length < b.length;
}

/** The pairingId for two Base64 public keys, or null when either is not Base64. */
export async function pairingIdFromPublicKeys(aB64: string, bB64: string): Promise<string | null> {
  const a = base64ToBytes(aB64);
  const b = base64ToBytes(bB64);
  if (!a || !b || a.length === 0 || b.length === 0) return null;
  const [first, second] = precedes(a, b) ? [a, b] : [b, a];
  const joined = new Uint8Array(first.length + second.length);
  joined.set(first, 0);
  joined.set(second, first.length);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", joined));
  let hex = "";
  for (let i = 0; i < 16; i++) hex += digest[i].toString(16).padStart(2, "0");
  return hex;
}
// END COPY ts-pairingid
