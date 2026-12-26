// SPDX-License-Identifier: Apache-2.0
// media_v2 file encryption: the reference regenerates the vector file byte for byte.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { buildVectors, decrypt, encrypt, sealedLength } from "../src/mediaV2.mjs";
import { load, vectorsDir } from "./_vectors.ts";

const v = load("media-v2-vectors.json");
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
function seeded(seed: string, length: number): Buffer {
  const out = Buffer.alloc(length);
  for (let off = 0, ctr = 0; off < length; ctr++) {
    const block = createHash("sha256").update(`${seed}:${ctr}`).digest();
    block.copy(out, off, 0, Math.min(32, length - off));
    off += 32;
  }
  return out;
}

test("the reference regenerates vectors/media-v2-vectors.json exactly", () => {
  assert.equal(JSON.stringify(buildVectors(), null, 2) + "\n", readFileSync(vectorsDir + "media-v2-vectors.json", "utf8"));
});

test("every vector seals and opens", () => {
  assert.equal(v.vectors.length, 7);
  for (const c of v.vectors) {
    const key = Buffer.from(c.keyBase64, "base64");
    const plain = c.plaintextBase64 !== undefined ? Buffer.from(c.plaintextBase64, "base64") : seeded(c.plaintextSeed, c.plaintextLength);
    assert.equal(sha(plain), c.plaintextSha256, c.name);
    const sealed = encrypt(key, plain, c.chunkSize);
    assert.equal(sealed.length, c.sealedLength, c.name);
    assert.equal(sealedLength(c.plaintextLength, c.chunkSize), c.sealedLength, c.name);
    assert.equal(sha(sealed), c.sealedSha256, c.name);
    if (c.sealedBase64 !== undefined) assert.equal(sealed.toString("base64"), c.sealedBase64, c.name);
    assert.equal(sha(decrypt(key, sealed, c.chunkSize)), c.plaintextSha256, c.name);
  }
});

test("every mustFail vector fails", () => {
  assert.equal(v.mustFail.length, 4);
  for (const c of v.mustFail) {
    assert.throws(() => decrypt(Buffer.from(c.keyBase64, "base64"), Buffer.from(c.sealedBase64, "base64"), c.chunkSize), undefined, c.name);
  }
});
