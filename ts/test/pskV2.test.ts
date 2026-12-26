// SPDX-License-Identifier: Apache-2.0
//
// The TS reference must reproduce vectors/psk-v2-vectors.json, which the Swift and Kotlin suites
// also assert, and is checked differentially against node:crypto (a second HKDF / HMAC / AES-GCM).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createCipheriv, createDecipheriv, createHmac, hkdfSync } from "node:crypto";
import {
  aad, bucket, confirmMac, confirmMessage, emptyRecord, messageKey, open, pad, parseCheckScan, sealContent, storeSecret, unpad,
  checkPayloadWithSecret, onConfirm, afterRow, restoredRecord, status,
} from "../src/pskV2.ts";
import { runScenario } from "../tools/psk-v2-scenario.ts";

const root = new URL("../../", import.meta.url);
const vec = JSON.parse(readFileSync(new URL("vectors/psk-v2-vectors.json", root), "utf8"));
const fromHex = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

for (const d of vec.derivation) {
  test(`derivation ${d.name}: K2, CK and both MACs (and node:crypto agrees)`, async () => {
    const K = fromHex(d.sessionKeyHex), s = fromHex(d.secretHex);
    assert.equal(hex(await messageKey(K, s)), d.messageKeyHex);
    const k2n = Buffer.from(hkdfSync("sha256", Buffer.concat([K, s]), "PinkyBond-v2-psk", Buffer.alloc(0), 32));
    assert.equal(k2n.toString("hex"), d.messageKeyHex);
    const ckn = Buffer.from(hkdfSync("sha256", k2n, "PinkyBond-v2-confirm", Buffer.alloc(0), 32));
    assert.equal(ckn.toString("hex"), d.confirmKeyHex);
    for (const c of d.confirm) {
      assert.equal(hex(confirmMessage(vec.context.pairingId, c.senderRole)), c.messageHex);
      assert.equal(await confirmMac(K, s, vec.context.pairingId, c.senderRole), c.mac);
      assert.equal(createHmac("sha256", ckn).update(fromHex(c.messageHex)).digest("base64"), c.mac);
    }
    assert.notEqual(d.confirm[0].mac, d.confirm[1].mac, "the two roles' MACs differ (no reflection)");
  });
}

const K2 = fromHex(vec.envelopes.messageKeyHex);
for (const c of vec.envelopes.cases) {
  test(`envelope ${c.name}: opens, pads, and node:crypto agrees`, async () => {
    assert.equal(hex(aad(c.messageType, c.senderRole, c.pairingId)), c.aadHex);
    const plain = await open(K2, c.messageType, c.senderRole, c.pairingId, c.wire);
    assert.equal(hex(plain!), c.plaintextHex);
    assert.equal(pad(fromHex(c.plaintextHex)).length, c.paddedLength);
    const raw = Buffer.from(c.wire.slice(3), "base64");
    assert.equal(raw.length, 12 + c.paddedLength + 16);
    const d = createDecipheriv("aes-256-gcm", K2, raw.subarray(0, 12));
    d.setAAD(fromHex(c.aadHex));
    d.setAuthTag(raw.subarray(raw.length - 16));
    const padded = Buffer.concat([d.update(raw.subarray(12, raw.length - 16)), d.final()]);
    assert.equal(hex(unpad(padded)!), c.plaintextHex);
    const e = createCipheriv("aes-256-gcm", K2, fromHex(c.nonceHex));
    e.setAAD(fromHex(c.aadHex));
    const ct = Buffer.concat([e.update(pad(fromHex(c.plaintextHex))), e.final(), e.getAuthTag()]);
    assert.equal("v2." + Buffer.concat([fromHex(c.nonceHex), ct]).toString("base64"), c.wire);
  });
}
for (const m of vec.envelopes.mustFail) {
  test(`envelope must fail: ${m.name}`, async () => {
    assert.equal(await open(K2, m.messageType, m.senderRole, m.pairingId, m.wire), null);
  });
}
test("padding buckets", () => {
  for (const p of vec.padding) assert.equal(bucket(p.plaintextLength + 1), p.paddedLength);
});
test("check QR with s: payload and every scan", async () => {
  const K = fromHex(vec.checkQr.sessionKeyHex);
  assert.equal(await checkPayloadWithSecret(K, fromHex(vec.checkQr.secretHex)), vec.checkQr.payload);
  for (const s of vec.checkQr.scans) {
    const r = await parseCheckScan(s.text, K);
    assert.equal(r.kind, s.result, s.name);
    assert.equal(r.kind === "match" && r.secret ? hex(r.secret) : null, s.secretHex, s.name);
  }
});
for (const sc of vec.scenarios) {
  test(`scenario: ${sc.name}`, async () => {
    const steps = JSON.parse(JSON.stringify(sc.steps));
    assert.deepEqual(await runScenario(vec.context, sc.start, steps, false), []);
  });
}

// Invariants stated in the spec, checked directly rather than through the generated expectations.
test("once sealing under K2, no input ever makes content go back to K", () => {
  const A = "aa".repeat(32), B = "bb".repeat(32);
  let rec = storeSecret(emptyRecord("p"), A, "pairing", 0);
  rec = onConfirm(rec, 0, () => true).rec;
  assert.equal(sealContent(rec).kind, "v2");
  for (const r of [{ env: "v1", refused: true }, { env: "v1", refused: false }, { env: "v2", opened: null }] as const) rec = afterRow(rec, r);
  rec = onConfirm(rec, 0, () => false).rec;
  rec = storeSecret(rec, B, "scanned", 0);
  assert.notEqual(sealContent(rec).kind, "v1");
  assert.equal(rec.send, true);
});
test("a restored phone never seals under K", () => {
  const rec = restoredRecord("p");
  assert.equal(sealContent(rec).kind, "refuse");
  assert.equal(status(rec), "scanAgain");
});
