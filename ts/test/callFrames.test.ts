// SPDX-License-Identifier: Apache-2.0
// Asserts the shared call-frame vectors (vectors/call-frame-vectors.json) against the reference,
// so the file cannot drift from src/callFrames.ts. Swift and Kotlin assert the same file.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  answerCarriesFrame, cipherKey, frameKey, frameMac, macKey, negotiate, offerCarriesFrame, pinTag, verifyFrameMac,
} from "../src/callFrames.ts";

const v = JSON.parse(readFileSync(new URL("../../vectors/call-frame-vectors.json", import.meta.url), "utf8"));
const fromHex = (h: string) => Uint8Array.from((h.match(/../g) ?? []).map((x) => parseInt(x, 16)));
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const K = fromHex(v.sessionKeyHex);
const s = fromHex(v.inPersonSecretHex);

test("frame keys and the cipher keys WebRTC derives from them", async () => {
  assert.equal(v.frameKeys.length, 4);
  for (const k of v.frameKeys) {
    const fk = (await frameKey(K, s, k.callId, k.senderRole))!;
    assert.equal(hex(fk), k.frameKeyHex);
    assert.equal(hex(await cipherKey(fk)), k.cipherKeyHex);
  }
  // per direction: the two roles of one call never share a key
  assert.notEqual(v.frameKeys[0].frameKeyHex, v.frameKeys[1].frameKeyHex);
});

test("mac key, pin tag (a new s gives a new pin)", async () => {
  assert.equal(hex((await macKey(K, s))!), v.macKeyHex);
  assert.equal(hex((await pinTag(K, s))!), v.pinTagHex);
  assert.notEqual(v.pinTagHex, v.pinTagOtherSecretHex);
});

test("frame MACs", async () => {
  for (const m of v.macs) assert.equal(await frameMac(K, s, m.kind, m.callId, m.senderRole, m.dtlsFingerprint), m.frameMac);
});

test("receiver checks", async () => {
  for (const c of v.macChecks) {
    assert.equal(await verifyFrameMac(c.mac, fromHex(c.k), fromHex(c.s), c.kind, c.callId, c.senderRole, c.ownRole, c.fp), c.expect, c.name);
  }
});

test("rejected inputs derive nothing", async () => {
  for (const r of v.rejects) assert.equal(await frameKey(fromHex(r.k), fromHex(r.s), r.callId, r.senderRole), null, r.name);
});

test("negotiation scenarios and outgoing fields", () => {
  for (const n of v.negotiation) {
    const o = negotiate(n);
    assert.equal("refuse" in o ? `refuse:${o.refuse}` : o.mode, n.expect, n.name);
  }
  for (const o of v.outgoing) {
    assert.equal(offerCarriesFrame(o.mode, o.hasSecret), o.offer);
    assert.equal(answerCarriesFrame(o.mode), o.answer);
  }
});

test("the safety properties the table encodes", () => {
  const byName = (pred: (n: { name: string; expect: string }) => boolean) => v.negotiation.filter(pred);
  // a pinned pair never accepts a description without the field
  for (const n of byName((n) => n.name.includes("pinned=true") && n.name.includes("frame=null"))) assert.match(n.expect, /^refuse/, n.name);
  // a bad MAC is never accepted
  for (const n of byName((n) => n.name.includes("frame=v1, mac=false") && n.name.includes("secret=true") && !n.name.startsWith("offer in plain"))) assert.match(n.expect, /^refuse/, n.name);
  // nothing becomes "frame" without a valid MAC
  for (const n of byName((n) => n.expect === "frame")) assert.ok(n.name.endsWith("mac=true"), n.name);
});
