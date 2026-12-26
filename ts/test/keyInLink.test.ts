// SPDX-License-Identifier: Apache-2.0
// Key-in-link pairing (branch pairing/key-in-link, not yet released): every vector.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as kil from "../src/keyInLink.ts";
import * as pc from "../src/pinkyCrypto.ts";
import { load, hex, fromHex, b64 } from "./_vectors.ts";

const v = load("key-in-link-vectors.json");
const app = load("interop-vectors-crypto.json");

test("session key and check payload agree with the app fixture", async () => {
  assert.equal(v.sessionKeyHex, app.keys.sessionKeyHex);
  assert.equal(await kil.checkPayload(fromHex(v.sessionKeyHex)), v.checkPayload);
  assert.ok(kil.isCheckPayload(v.checkPayload));
  assert.ok(!kil.isCheckPayload(v.checkPayload + "A"));
});

test("both invite directions: fragment, links, key proof", async () => {
  for (const c of v.cases) {
    const init = fromHex(c.initiator.privateKeyHex), resp = fromHex(c.responder.privateKeyHex);
    const initPub = await kil.x25519PublicKey(init), respPub = await kil.x25519PublicKey(resp);
    assert.equal(b64(initPub), c.initiator.publicKeyBase64, c.name);
    assert.equal(kil.b64url(respPub), c.responder.publicKeyBase64Url, c.name);
    assert.equal(hex(await kil.deriveSessionKey(resp, initPub)), v.sessionKeyHex, c.name);
    const token = fromHex(c.tokenHex), secret = fromHex(c.inPersonSecretHex);
    assert.equal(kil.b64url(token), c.tokenBase64Url);
    assert.equal(kil.b64url(secret), c.inPersonSecretBase64Url);
    assert.equal(kil.buildKeyFragment(initPub, token), c.fragment, c.name);
    assert.equal(kil.buildKeyFragment(initPub, token, secret), c.qrFragment, c.name);
    for (const url of [c.inviteUrl, c.sharedLinkUrl]) {
      const f = kil.parseKeyFragmentFromUrl(url)!;
      assert.equal(hex(f.initiatorPublicKey), hex(initPub));
      assert.equal(hex(f.token), c.tokenHex);
      assert.equal(f.inPersonSecret, undefined);
    }
    const q = kil.parseKeyFragmentFromUrl(c.qrUrl)!;
    assert.equal(hex(q.inPersonSecret!), c.inPersonSecretHex);
    assert.equal(hex(kil.keyProofMessage(c.sessionId, initPub, respPub)), c.keyProofMessageHex, c.name);
    assert.equal(await kil.keyProof(token, c.sessionId, initPub, respPub), c.keyProof, c.name);
    assert.equal(await kil.keyProof(token, c.sessionId, respPub, initPub), c.keyProofIfKeysSwapped, c.name);
    assert.ok(await kil.verifyKeyProof(c.keyProof, token, c.sessionId, initPub, respPub));
    assert.ok(!(await kil.verifyKeyProof(c.keyProofIfKeysSwapped, token, c.sessionId, initPub, respPub)));
    assert.ok(!(await kil.verifyKeyProof(c.keyProof, token, c.sessionId.toLowerCase() === c.sessionId ? c.sessionId.toUpperCase() : c.sessionId.toLowerCase(), initPub, respPub)), "session id is case-sensitive");
    assert.equal(kil.parseKeyProofArg(c.keyProof), c.keyProof);
    // A server that swaps HIS key: her check fails. (node:crypto HMAC agrees with WebCrypto.)
    const mitm = pc.publicKey(Buffer.alloc(32, 7));
    assert.ok(!(await kil.verifyKeyProof(c.keyProof, token, c.sessionId, initPub, mitm)));
  }
});

test("fragment parsing: valid and invalid inputs", () => {
  for (const f of v.fragments.valid) {
    const p = kil.parseKeyFragment(f.input);
    assert.ok(p, f.note ?? f.input);
    assert.equal(kil.b64url(p.initiatorPublicKey), f.k);
    assert.equal(kil.b64url(p.token), f.t);
    assert.equal(p.inPersonSecret ? kil.b64url(p.inPersonSecret) : null, f.s, f.note ?? f.input);
  }
  for (const f of v.fragments.invalid) assert.equal(kil.parseKeyFragment(f.input), null, f.why);
});
