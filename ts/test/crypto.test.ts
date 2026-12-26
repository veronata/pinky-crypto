// SPDX-License-Identifier: Apache-2.0
// Key agreement, pairing id, message encryption, verification code, call fingerprint binding.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as pc from "../src/pinkyCrypto.ts";
import { deriveSessionKey, x25519PublicKey, checkPayload } from "../src/keyInLink.ts";
import { pairingIdFromPublicKeys } from "../src/pairingId.ts";
import { load, hex, fromHex, b64, fromB64 } from "./_vectors.ts";

const app = load("interop-vectors-crypto.json");
const v = load("pinky-crypto-vectors.json");

test("app fixture: keys, session key, pairing id, relay key, verification code", () => {
  const a = fromHex(app.keys.privateAHex), b = fromHex(app.keys.privateBHex);
  assert.equal(b64(pc.publicKey(a)), app.keys.publicABase64);
  assert.equal(b64(pc.publicKey(b)), app.keys.publicBBase64);
  const s = pc.deriveSharedSecret(a, pc.publicKey(b))!;
  assert.equal(hex(s), app.keys.sessionKeyHex);
  assert.equal(hex(pc.deriveSharedSecret(b, pc.publicKey(a))!), app.keys.sessionKeyHex);
  assert.equal(pc.generatePairingID(pc.publicKey(a), pc.publicKey(b)), app.keys.pairingID);
  assert.equal(hex(pc.deriveRelayAuthKey(s)), app.keys.relayAuthKeyHex);
  assert.equal(pc.deriveVerificationCode(s), app.keys.verificationCode);
  assert.equal(pc.sha256Hex(app.sha256Hex.input), app.sha256Hex.output);
});

test("app fixture: AES-GCM seals and opens", () => {
  const key = fromHex(app.keys.sessionKeyHex);
  for (const g of app.gcm) {
    assert.equal(b64(pc.encryptWithNonce(Buffer.from(g.plaintext, "utf8"), key, fromHex(g.nonceHex))), g.combinedBase64);
    assert.equal(pc.decryptMessage(g.combinedBase64, key), g.plaintext);
  }
});

test("key agreement vectors, two independent implementations (node:crypto and WebCrypto)", async () => {
  for (const c of v.keyAgreement) {
    const a = fromHex(c.privateAHex), b = fromHex(c.privateBHex);
    assert.equal(b64(pc.publicKey(a)), c.publicABase64, c.name);
    assert.equal(b64(await x25519PublicKey(b)), c.publicBBase64, c.name);
    assert.equal(hex(pc.x25519(a, fromB64(c.publicBBase64))), c.x25519SharedHex, c.name);
    assert.equal(hex(pc.deriveSharedSecret(b, fromB64(c.publicABase64))!), c.sessionKeyHex, c.name);
    assert.equal(hex(await deriveSessionKey(a, fromB64(c.publicBBase64))), c.sessionKeyHex, c.name);
    assert.equal(pc.generatePairingID(fromB64(c.publicABase64), fromB64(c.publicBBase64)), c.pairingID, c.name);
    assert.equal(await pairingIdFromPublicKeys(c.publicBBase64, c.publicABase64), c.pairingID, c.name);
    const s = fromHex(c.sessionKeyHex);
    assert.equal(hex(pc.deriveRelayAuthKey(s)), c.relayAuthKeyHex, c.name);
    assert.equal(pc.deriveVerificationCode(s), c.verificationCode, c.name);
    assert.equal(await checkPayload(s), c.checkPayload, c.name);
  }
});

test("low-order public keys are refused", () => {
  const a = fromHex(app.keys.privateAHex);
  for (const l of v.lowOrderPublicKeys) assert.equal(pc.deriveSharedSecret(a, fromHex(l.publicKeyHex)), null, l.name);
});

test("pairing id uses unsigned byte order (app and server code)", async () => {
  for (const c of v.pairingId) {
    assert.equal(pc.generatePairingID(fromB64(c.aBase64), fromB64(c.bBase64)), c.pairingID, c.name);
    assert.equal(pc.generatePairingID(fromB64(c.bBase64), fromB64(c.aBase64)), c.pairingID, c.name);
    assert.equal(await pairingIdFromPublicKeys(c.aBase64, c.bBase64), c.pairingID, c.name);
    assert.equal(await pairingIdFromPublicKeys(c.bBase64, c.aBase64), c.pairingID, c.name);
  }
});

test("AES-GCM vectors and must-fail cases", () => {
  const key = fromHex(v.gcm.keyHex);
  for (const c of v.gcm.cases) {
    assert.equal(b64(pc.encryptWithNonce(fromHex(c.plaintextHex), key, fromHex(c.nonceHex))), c.combinedBase64, c.name);
    assert.equal(hex(pc.decrypt(fromB64(c.combinedBase64), key)!), c.plaintextHex, c.name);
  }
  for (const f of v.gcm.mustFail) assert.equal(pc.decrypt(fromB64(f.combinedBase64), key), null, f.name);
  // The production path uses a random nonce: two seals of one message differ, both open.
  const one = pc.encryptMessage("same", key), two = pc.encryptMessage("same", key);
  assert.notEqual(one, two);
  assert.equal(pc.decryptMessage(one, key), "same");
});

test("verification codes, zero padded", () => {
  for (const c of v.verificationCodes) assert.equal(pc.deriveVerificationCode(fromHex(c.sessionKeyHex)), c.code);
});

test("call key exchange MACs and the fingerprint check", () => {
  const key = fromHex(v.callKeyExchange.sessionKeyHex);
  for (const m of v.callKeyExchange.macs) {
    assert.equal(pc.callKeyExchangeMAC(Buffer.from(m.publicValueUtf8, "utf8"), m.callId, m.role, key), m.macBase64);
    assert.ok(pc.verifyCallKeyExchangeMAC(m.macBase64, Buffer.from(m.publicValueUtf8, "utf8"), m.callId, m.role, key));
  }
  for (const c of v.callKeyExchange.fingerprintChecks) assert.equal(pc.verifyFingerprint(c.signal, key, c.ownRole), c.expect, c.name);
  for (const c of v.callKeyExchange.sdpFingerprints) assert.equal(pc.fingerprintFromSdp(c.sdp), c.fingerprint, c.name);
});

test("known divergences: this port follows Swift", () => {
  const key = fromHex(v.callKeyExchange.sessionKeyHex);
  for (const d of v.knownDivergences.sdpFingerprint) assert.equal(pc.fingerprintFromSdp(d.sdp), d.typescript, d.name);
  for (const d of v.knownDivergences.callKeyExchangeMacEncoding) {
    assert.equal(pc.verifyCallKeyExchangeMAC(d.macBase64, Buffer.from(d.publicValueUtf8, "utf8"), d.callId, d.role, key), d.typescript, d.name);
  }
});
