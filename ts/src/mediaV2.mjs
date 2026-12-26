// SPDX-License-Identifier: Apache-2.0
//
// Copied from the apps' media_v2 reference (`reference.mjs`, main): the Node reference of the media_v2 file
// format, which generated vectors/media-v2-vectors.json.
// Edits: the file-system imports and the command-line part that wrote the JSON file are
// left out, and `buildVectors` is exported so ts/test/mediaV2.test.ts can regenerate the
// vector file and compare it byte for byte. The maintainers' drift check ignores those lines.
// BEGIN COPY ts-mediav2
import { createCipheriv, createDecipheriv, createHash } from "node:crypto";

export const AAD = Buffer.from("pinky-media-v2", "ascii");
export const TAG_BYTES = 16;
export const DEFAULT_CHUNK = 1024 * 1024;
export const MIN_CHUNK = 64;
export const MAX_CHUNK = 16 * 1024 * 1024;

/** 12-byte nonce: 8-byte big-endian chunk index, 3 zero bytes, final flag. */
export function nonceFor(index, isFinal) {
  const n = Buffer.alloc(12);
  n.writeBigUInt64BE(BigInt(index), 0);
  n[11] = isFinal ? 1 : 0;
  return n;
}

export function chunkCount(plainLength, chunkSize) {
  return plainLength === 0 ? 1 : Math.ceil(plainLength / chunkSize);
}

export function sealedLength(plainLength, chunkSize) {
  return plainLength + TAG_BYTES * chunkCount(plainLength, chunkSize);
}

export function encrypt(key, plaintext, chunkSize = DEFAULT_CHUNK) {
  const n = chunkCount(plaintext.length, chunkSize);
  const out = [];
  for (let i = 0; i < n; i++) {
    const chunk = plaintext.subarray(i * chunkSize, Math.min((i + 1) * chunkSize, plaintext.length));
    const c = createCipheriv("aes-256-gcm", key, nonceFor(i, i === n - 1));
    c.setAAD(AAD);
    out.push(c.update(chunk), c.final(), c.getAuthTag());
  }
  return Buffer.concat(out);
}

/** Throws on any tampering, truncation, reordering or wrong key. */
export function decrypt(key, sealed, chunkSize = DEFAULT_CHUNK) {
  const stride = chunkSize + TAG_BYTES;
  const n = Math.max(1, Math.ceil(sealed.length / stride));
  if (sealed.length < TAG_BYTES) throw new Error("too short");
  const out = [];
  for (let i = 0; i < n; i++) {
    const part = sealed.subarray(i * stride, Math.min((i + 1) * stride, sealed.length));
    if (part.length < TAG_BYTES) throw new Error("truncated chunk");
    const d = createDecipheriv("aes-256-gcm", key, nonceFor(i, i === n - 1));
    d.setAAD(AAD);
    d.setAuthTag(part.subarray(part.length - TAG_BYTES));
    out.push(d.update(part.subarray(0, part.length - TAG_BYTES)), d.final());
  }
  return Buffer.concat(out);
}

// --- deterministic test data -------------------------------------------------

function seeded(seed, length) {
  // SHA-256 in counter mode: stable across platforms and Node versions.
  const out = Buffer.alloc(length);
  let off = 0;
  for (let ctr = 0; off < length; ctr++) {
    const block = createHash("sha256").update(`${seed}:${ctr}`).digest();
    block.copy(out, off, 0, Math.min(block.length, length - off));
    off += block.length;
  }
  return out;
}

const sha256 = (b) => createHash("sha256").update(b).digest("hex");

export function buildVectors() {
  const cases = [
    { name: "empty file", length: 0, chunkSize: 64 },
    { name: "shorter than one chunk", length: 10, chunkSize: 64 },
    { name: "exactly one chunk", length: 64, chunkSize: 64 },
    { name: "one chunk plus one byte", length: 65, chunkSize: 64 },
    { name: "three exact chunks", length: 192, chunkSize: 64 },
    { name: "many chunks, ragged end", length: 1000, chunkSize: 64 },
    { name: "default chunk size, two chunks", length: DEFAULT_CHUNK + 5, chunkSize: DEFAULT_CHUNK, omitBytes: true },
  ];
  const vectors = cases.map((c, i) => {
    const key = seeded(`key-${i}`, 32);
    const plain = seeded(`plain-${i}`, c.length);
    const sealed = encrypt(key, plain, c.chunkSize);
    if (!decrypt(key, sealed, c.chunkSize).equals(plain)) throw new Error("round trip failed");
    return {
      name: c.name,
      chunkSize: c.chunkSize,
      keyBase64: key.toString("base64"),
      plaintextLength: c.length,
      plaintextSha256: sha256(plain),
      // Large cases carry only digests; clients regenerate the plaintext with
      // the same seeded generator (see MEDIA-V2.md "test vectors").
      plaintextSeed: `plain-${i}`,
      ...(c.omitBytes ? {} : { plaintextBase64: plain.toString("base64"), sealedBase64: sealed.toString("base64") }),
      sealedLength: sealed.length,
      sealedSha256: sha256(sealed),
    };
  });

  // Negative cases, built from the "many chunks" vector: every one must FAIL.
  const base = cases.findIndex((c) => c.name === "many chunks, ragged end");
  const key = seeded(`key-${base}`, 32);
  const sealed = encrypt(key, seeded(`plain-${base}`, 1000), 64);
  const stride = 64 + TAG_BYTES;
  const flipped = Buffer.from(sealed); flipped[100] ^= 0x01;
  const swapped = Buffer.concat([sealed.subarray(stride, 2 * stride), sealed.subarray(0, stride), sealed.subarray(2 * stride)]);
  const truncated = sealed.subarray(0, sealed.length - (sealed.length % stride || stride)); // drop the final chunk
  const extended = Buffer.concat([sealed, encrypt(key, Buffer.alloc(10), 64)]);
  const negatives = [
    { name: "one bit flipped", sealedBase64: flipped.toString("base64") },
    { name: "first two chunks swapped", sealedBase64: swapped.toString("base64") },
    { name: "final chunk dropped (every remaining chunk is intact)", sealedBase64: truncated.toString("base64") },
    { name: "a foreign final chunk appended", sealedBase64: extended.toString("base64") },
  ].map((n) => ({ ...n, chunkSize: 64, keyBase64: key.toString("base64") }));
  for (const n of negatives) {
    let failed = false;
    try { decrypt(key, Buffer.from(n.sealedBase64, "base64"), 64); } catch { failed = true; }
    if (!failed) throw new Error(`negative vector decrypted: ${n.name}`);
  }

  return {
    format: "media_v2",
    spec: "spec/CORE-SPEC.md §6",
    aadAscii: AAD.toString("ascii"),
    nonce: "8-byte big-endian chunk index || 0x000000 || final flag (0x01 last chunk, else 0x00)",
    seededGenerator: "bytes = SHA256(seed + ':' + ctr) for ctr = 0,1,2,… concatenated, truncated to length",
    vectors,
    mustFail: negatives,
  };
}
// END COPY ts-mediav2
