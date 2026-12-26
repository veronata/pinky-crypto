// SPDX-License-Identifier: Apache-2.0
// Relay authentication: the server's own helpers (copied) against every relay vector.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as pc from "../src/pinkyCrypto.ts";
import { argDigest, canonicalString, macMatches, sha256Hex, verifyRelayAuth } from "../src/relayAuth.ts";
import { load, hex, fromHex, b64 } from "./_vectors.ts";

const app = load("interop-vectors-crypto.json");
const calls = load("relay-auth-calls-vectors.json");
const v = load("pinky-crypto-vectors.json");

async function check(vec: any, pairingId: string, keyHex: string) {
  const digest = vec.argDigest === "" || vec.argDigest === null ? undefined : vec.argDigest;
  const role = vec.role === "" || vec.role === null ? undefined : vec.role;
  const canonical = canonicalString({ fn: vec.fn, pairingId, role, argDigest: digest, auth: {} }, vec.authTs, vec.authNonce);
  assert.equal(canonical, vec.canonical, vec.fn);
  assert.equal(pc.relayAuthMAC(canonical, fromHex(keyHex)), vec.macBase64, vec.fn);
  assert.ok(await macMatches(b64(fromHex(keyHex)), canonical, vec.macBase64), vec.fn);
  const r = await verifyRelayAuth({ fn: vec.fn, pairingId, role, argDigest: digest, auth: { authTs: vec.authTs, authNonce: vec.authNonce, authMac: vec.macBase64 } },
    b64(fromHex(keyHex)), { kind: "mutation", nowMs: vec.authTs, seenNonces: new Set() });
  assert.ok(r.ok, vec.fn);
}

test("app fixture relay vectors (Swift-generated)", async () => {
  for (const r of app.relayAuth) await check(r, app.keys.pairingID, app.keys.relayAuthKeyHex);
  // Its sendMessage digest is over "chat|<the second gcm vector>" (InteropVectorTests.swift).
  assert.equal(await argDigest.sendMessage("chat", app.gcm[1].combinedBase64), app.relayAuth[0].argDigest);
  assert.equal(await argDigest.messageIds(["j57abc", "j123xyz"]), app.relayAuth[2].argDigest);
});

test("call-log relay vectors (generated against the server verifier)", async () => {
  assert.equal(calls.relayAuthKeyHex, app.keys.relayAuthKeyHex);
  for (const r of calls.vectors) {
    assert.equal(await sha256Hex(Object.values(r.args).join("|")), r.argDigest, r.fn);
    assert.equal(r.wirePath, r.fn.replace(".", ":"));
    await check(r, calls.pairingId, calls.relayAuthKeyHex);
  }
});

test("pinky-crypto relay vectors: digests and MACs", async () => {
  const ra = v.relayAuth;
  assert.equal(hex(pc.deriveRelayAuthKey(fromHex(v.sessionKeyHex))), ra.relayAuthKeyHex);
  for (const r of ra.vectors) {
    assert.equal(r.argDigest, r.argDigestInput === null ? null : await sha256Hex(r.argDigestInput), r.fn);
    await check(r, ra.pairingId, ra.relayAuthKeyHex);
  }
  const byHelper = Object.fromEntries(ra.vectors.filter((r: any) => r.helper).map((r: any) => [r.helper.name, r]));
  assert.equal(await argDigest.sendMessage(...(byHelper.sendMessage.helper.args as [string, string])), byHelper.sendMessage.argDigest);
  assert.equal(await argDigest.messageIds(byHelper.messageIds.helper.args[0]), byHelper.messageIds.argDigest);
  assert.equal(await argDigest.storageId(byHelper.storageId.helper.args[0]), byHelper.storageId.argDigest);
  assert.equal(await argDigest.callToken(byHelper.callToken.helper.args[0], "audio"), byHelper.callToken.argDigest);
});

test("server-side decisions: window, binding, replay", async () => {
  const ra = v.relayAuth;
  const base = ra.vectors[0];
  for (const c of ra.serverChecks) {
    const ch = c.change ?? {};
    const params = {
      fn: ch.fn ?? base.fn, pairingId: ra.pairingId, role: ch.role ?? base.role ?? undefined, argDigest: ch.argDigest ?? base.argDigest ?? undefined,
      auth: { authTs: ch.authTs ?? base.authTs, authNonce: ch.authNonce ?? base.authNonce, authMac: ch.authMac ?? base.macBase64 },
    };
    const seen = new Set<string>();
    let r = await verifyRelayAuth(params, b64(fromHex(ra.relayAuthKeyHex)), { kind: c.kind, nowMs: c.nowMs, seenNonces: seen });
    if (c.replay) r = await verifyRelayAuth(params, b64(fromHex(ra.relayAuthKeyHex)), { kind: c.kind, nowMs: c.nowMs, seenNonces: seen });
    assert.equal(r.ok ? "ok" : r.reason, c.expect, c.name);
  }
});
