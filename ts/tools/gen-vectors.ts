// SPDX-License-Identifier: Apache-2.0
//
// Generates vectors/pinky-crypto-vectors.json: the vectors this repository adds for what the
// apps' own fixtures did not cover. Deterministic (all key material is SHA-256 of a label, all
// nonces fixed), so a re-run produces the same bytes.
//
//   node ts/tools/gen-vectors.ts           write the file
//   node ts/tools/gen-vectors.ts --check   exit 1 if the committed file differs
//
// It is produced by the TypeScript port (node:crypto), then asserted by the Swift (CryptoKit),
// Kotlin (Tink + javax.crypto) and TypeScript test suites. Before writing anything it checks
// itself against the apps' own Swift-generated fixture (vectors/interop-vectors-crypto.json),
// so the port cannot silently drift from the apps.
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import * as pc from "../src/pinkyCrypto.ts";
import { checkPayload } from "../src/keyInLink.ts";
import { argDigest, macMatches, verifyRelayAuth } from "../src/relayAuth.ts";

const vectorsDir = fileURLToPath(new URL("../../vectors/", import.meta.url));
const outPath = vectorsDir + "pinky-crypto-vectors.json";
const interop = JSON.parse(readFileSync(vectorsDir + "interop-vectors-crypto.json", "utf8"));

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const fromHex = (h: string) => Buffer.from(h, "hex");
const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64");
const seeded = (label: string, n = 32) => createHash("sha256").update(`pinky-crypto-vectors:${label}`).digest().subarray(0, n);
function must<T>(v: T | null | undefined, what: string): T {
  if (v === null || v === undefined) throw new Error(`generator: ${what}`);
  return v;
}
function assert(cond: unknown, what: string): asserts cond {
  if (!cond) throw new Error(`generator self-check failed: ${what}`);
}

// ── Self-check against the apps' fixture ────────────────────────────────────────────────────
const privA = fromHex(interop.keys.privateAHex);
const privB = fromHex(interop.keys.privateBHex);
const sessionKey = must(pc.deriveSharedSecret(privA, pc.publicKey(privB)), "fixture ECDH");
assert(b64(pc.publicKey(privA)) === interop.keys.publicABase64, "public key A");
assert(hex(sessionKey) === interop.keys.sessionKeyHex, "session key");
assert(pc.generatePairingID(pc.publicKey(privA), pc.publicKey(privB)) === interop.keys.pairingID, "pairing id");
assert(hex(pc.deriveRelayAuthKey(sessionKey)) === interop.keys.relayAuthKeyHex, "relay auth key");
assert(pc.deriveVerificationCode(sessionKey) === interop.keys.verificationCode, "verification code");
for (const g of interop.gcm) {
  assert(b64(pc.encryptWithNonce(Buffer.from(g.plaintext, "utf8"), sessionKey, fromHex(g.nonceHex))) === g.combinedBase64, "gcm fixture");
}
for (const r of interop.relayAuth) {
  assert(pc.relayAuthMAC(r.canonical, pc.deriveRelayAuthKey(sessionKey)) === r.macBase64, `relay fixture ${r.fn}`);
}

// ── 1. Key agreement ────────────────────────────────────────────────────────────────────────
async function agreement(name: string, a: Uint8Array, b: Uint8Array) {
  const pubA = pc.publicKey(a), pubB = pc.publicKey(b);
  const s = must(pc.deriveSharedSecret(a, pubB), name);
  assert(hex(s) === hex(must(pc.deriveSharedSecret(b, pubA), name)), `${name} symmetric`);
  return {
    name,
    privateAHex: hex(a), privateBHex: hex(b),
    publicABase64: b64(pubA), publicBBase64: b64(pubB),
    x25519SharedHex: hex(pc.x25519(a, pubB)),
    sessionKeyHex: hex(s),
    pairingID: pc.generatePairingID(pubA, pubB),
    relayAuthKeyHex: hex(pc.deriveRelayAuthKey(s)),
    verificationCode: pc.deriveVerificationCode(s),
    checkPayload: await checkPayload(s),
  };
}
const keyAgreement = [
  await agreement("app fixture keys A/B (interop-vectors-crypto.json)", privA, privB),
  await agreement("seeded keys 1/2", seeded("private-1"), seeded("private-2")),
  // Unclamped-looking scalars: X25519 clamps internally, every implementation must agree.
  await agreement("seeded keys with all high bits set", Buffer.from(seeded("private-3").map((x) => x | 0x87)), Buffer.from(seeded("private-4").map((x) => x | 0xf8))),
];

// Public keys every implementation must refuse (small-order points: the shared secret would be
// all zeros, i.e. known to anyone). deriveSharedSecret returns nil / null.
const lowOrderPublicKeys = [
  { name: "zero", publicKeyHex: "00".repeat(32) },
  { name: "one", publicKeyHex: "01" + "00".repeat(31) },
  { name: "order-8 point", publicKeyHex: "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800" },
  { name: "p - 1", publicKeyHex: "ec" + "ff".repeat(30) + "7f" },
];
for (const l of lowOrderPublicKeys) assert(pc.deriveSharedSecret(privA, fromHex(l.publicKeyHex)) === null, `low order ${l.name}`);

// ── 2. Pairing id (order independence, UNSIGNED byte order) ────────────────────────────────
const pk = (first: number, label: string) => Buffer.concat([Buffer.from([first]), seeded(label, 31)]);
const pairingId = [
  { name: "0x7f vs 0x80 first byte (a signed compare would order these the other way)", a: pk(0x7f, "pid-a"), b: pk(0x80, "pid-b") },
  { name: "0x00 vs 0xff first byte", a: pk(0xff, "pid-c"), b: pk(0x00, "pid-d") },
  { name: "equal except the last byte", a: Buffer.concat([seeded("pid-e", 31), Buffer.from([0x01])]), b: Buffer.concat([seeded("pid-e", 31), Buffer.from([0x81])]) },
].map((c) => {
  const id = pc.generatePairingID(c.a, c.b);
  assert(id === pc.generatePairingID(c.b, c.a), "pairing id order");
  return { name: c.name, aBase64: b64(c.a), bBase64: b64(c.b), pairingID: id };
});

// ── 3. Message encryption (AES-256-GCM, no AAD, nonce ‖ ciphertext ‖ tag) ───────────────────
const gcmCases = [
  { name: "empty message", plaintextHex: "", nonceHex: "000000000000000000000000" },
  { name: "chat envelope", plaintextHex: hex(Buffer.from(JSON.stringify({ text: "Running late, love you", senderMessageID: "9B2D6E1A-0000-4000-8000-000000000001" }), "utf8")), nonceHex: "0102030405060708090a0b0c" },
  { name: "UTF-8, right-to-left and emoji", plaintextHex: hex(Buffer.from("مرحبا — שלום — 你好 — 🌸💞", "utf8")), nonceHex: "ffffffffffffffffffffffff" },
  { name: "1000 bytes, not a block multiple", plaintextHex: hex(Buffer.concat(Array.from({ length: 32 }, (_, i) => seeded(`gcm-long-${i}`))).subarray(0, 1000)), nonceHex: "a0a1a2a3a4a5a6a7a8a9aaab" },
].map((c) => {
  const combined = pc.encryptWithNonce(fromHex(c.plaintextHex), sessionKey, fromHex(c.nonceHex));
  assert(hex(must(pc.decrypt(combined, sessionKey), "gcm open")) === c.plaintextHex, "gcm round trip");
  return { ...c, combinedBase64: b64(combined) };
});
const good = Buffer.from(gcmCases[1].combinedBase64, "base64");
const flip = (buf: Buffer, i: number) => { const c = Buffer.from(buf); c[i] ^= 0x01; return c; };
const gcmMustFail = [
  { name: "one ciphertext bit flipped", combinedBase64: b64(flip(good, 20)) },
  { name: "one tag bit flipped", combinedBase64: b64(flip(good, good.length - 1)) },
  { name: "one nonce bit flipped", combinedBase64: b64(flip(good, 0)) },
  { name: "tag cut off (27 bytes)", combinedBase64: b64(good.subarray(0, 27)) },
  { name: "nonce only", combinedBase64: b64(good.subarray(0, 12)) },
  { name: "empty", combinedBase64: "" },
  { name: "sealed under a different key", combinedBase64: b64(pc.encryptWithNonce(Buffer.from("hi"), seeded("other-key"), fromHex("0102030405060708090a0b0c"))) },
];
for (const f of gcmMustFail) assert(pc.decrypt(Buffer.from(f.combinedBase64, "base64"), sessionKey) === null, `gcm mustFail ${f.name}`);

// ── 4. Verification code (zero padding) ─────────────────────────────────────────────────────
const verificationCodes: { sessionKeyHex: string; code: string }[] = [{ sessionKeyHex: hex(sessionKey), code: pc.deriveVerificationCode(sessionKey) }];
for (let i = 0, padded = 0; padded < 2; i++) {
  const k = seeded(`verify-${i}`);
  const code = pc.deriveVerificationCode(k);
  if (code.startsWith("0")) { verificationCodes.push({ sessionKeyHex: hex(k), code }); padded++; }
  else if (verificationCodes.length < 3) verificationCodes.push({ sessionKeyHex: hex(k), code });
}

// ── 5. Relay authentication ─────────────────────────────────────────────────────────────────
const relayKey = pc.deriveRelayAuthKey(sessionKey);
const pid = interop.keys.pairingID as string;
type Helper = { name: string; args: unknown[] };
const relaySpecs: { fn: string; role: string | null; helper: Helper | null; input: string | null }[] = [
  { fn: "relay.sendMessage", role: "bloom", helper: { name: "sendMessage", args: ["chat", gcmCases[1].combinedBase64] }, input: `chat|${gcmCases[1].combinedBase64}` },
  { fn: "relay.markMessagesDelivered", role: null, helper: { name: "messageIds", args: [["k97b", "J12a", "k97a", "j12a"]] }, input: ["k97b", "J12a", "k97a", "j12a"].sort().join(",") },
  { fn: "relay.getRowStatus", role: "bond", helper: { name: "rowIds", args: [["r3", "r10", "r2"]] }, input: ["r3", "r10", "r2"].sort().join(",") },
  { fn: "relay.registerMediaBlob", role: "bloom", helper: { name: "storageId", args: ["kg2abc0000storage"] }, input: "kg2abc0000storage" },
  { fn: "relay.pollMessages", role: "bond", helper: null, input: null },
  { fn: "relay.clearPairing", role: null, helper: null, input: null },
  { fn: "media.startUpload", role: "bloom", helper: { name: "sealedSize", args: [2147483648 + 16 * 2048] }, input: String(2147483648 + 16 * 2048) },
  { fn: "media.presignParts", role: "bloom", helper: { name: "presignParts", args: ["m/0f/abc", [1, 2, 10]] }, input: "m/0f/abc|1,2,10" },
  { fn: "media.confirmDownloaded", role: "bond", helper: { name: "objectKey", args: ["m/0f/abc"] }, input: "m/0f/abc" },
  { fn: "calls.listCallLog", role: "bloom", helper: { name: "millis", args: [1765800000000] }, input: "1765800000000" },
  { fn: "push.registerDeviceToken", role: "bond", helper: { name: "registerDeviceToken", args: ["android", null, null, "fcm:token-1"] }, input: "android|||fcm:token-1" },
  { fn: "push.sendTogetherPush", role: "bloom", helper: { name: "togetherInvite", args: ["inv-7"] }, input: "inv-7" },
  { fn: "push.setTaskPushOptIn", role: "bond", helper: { name: "taskPushOptIn", args: [false] }, input: "0" },
  { fn: "push.setCheckinSchedule", role: "bloom", helper: { name: "checkinSchedule", args: [true, "America/São_Paulo", 0, 1230, 1320, 420] }, input: "1|America/São_Paulo|0|1230|1320|420" },
  { fn: "push.sendCallPush", role: "bloom", helper: { name: "callPush", args: ["CALL-9", "video"] }, input: "CALL-9|video" },
  { fn: "livekit.getCallToken", role: "bond", helper: { name: "callToken", args: ["CALL-9"] }, input: "CALL-9|audio" },
  { fn: "presence.getPartnerPresence", role: "bloom", helper: null, input: null },
];
const relayVectors = relaySpecs.map((s, i) => {
  const digest = s.input === null ? null : pc.sha256Hex(s.input);
  const authNonce = `5A1C0E7B-3D2F-4C6A-9B8E-${String(i).padStart(12, "0")}`;
  const authTs = 1765800000000 + i * 1000 + (i % 2 ? 7 : 0);
  const canonical = pc.relayCanonical(s.fn, pid, s.role, digest, authNonce, authTs);
  return { fn: s.fn, role: s.role, helper: s.helper, argDigestInput: s.input, argDigest: digest, authNonce, authTs, canonical, macBase64: pc.relayAuthMAC(canonical, relayKey) };
});
// The server's own digest helpers must agree where it has one.
assert((await argDigest.sendMessage("chat", gcmCases[1].combinedBase64)) === relayVectors[0].argDigest, "server sendMessage digest");
assert((await argDigest.messageIds(["k97b", "J12a", "k97a", "j12a"])) === relayVectors[1].argDigest, "server messageIds digest");
assert((await argDigest.storageId("kg2abc0000storage")) === relayVectors[3].argDigest, "server storageId digest");
assert((await argDigest.callToken("CALL-9", "audio")) === relayVectors[15].argDigest, "server callToken digest");
for (const v of relayVectors) assert(await macMatches(b64(relayKey), v.canonical, v.macBase64), `server accepts ${v.fn}`);

// Server-side decisions (TypeScript only: the apps sign, they do not verify). Base = vector 0.
const base = relayVectors[0];
const serverChecks = [
  { name: "accepted (mutation, on time)", kind: "mutation", nowMs: base.authTs + 90_000, change: {}, expect: "ok" },
  { name: "accepted (mutation, 90 s early clock)", kind: "mutation", nowMs: base.authTs - 90_000, change: {}, expect: "ok" },
  { name: "refused: 90.001 s old", kind: "mutation", nowMs: base.authTs + 90_001, change: {}, expect: "auth timestamp outside the allowed window" },
  { name: "query: no freshness window", kind: "query", nowMs: base.authTs + 86_400_000, change: {}, expect: "ok" },
  { name: "refused: role changed", kind: "mutation", nowMs: base.authTs, change: { role: "bond" }, expect: "HMAC mismatch" },
  { name: "refused: other function", kind: "mutation", nowMs: base.authTs, change: { fn: "relay.chatDelete" }, expect: "HMAC mismatch" },
  { name: "refused: ciphertext changed (digest)", kind: "mutation", nowMs: base.authTs, change: { argDigest: pc.sha256Hex("chat|AAAA") }, expect: "HMAC mismatch" },
  { name: "refused: timestamp changed by 1 ms", kind: "mutation", nowMs: base.authTs, change: { authTs: base.authTs + 1 }, expect: "HMAC mismatch" },
  { name: "refused: nonce changed", kind: "mutation", nowMs: base.authTs, change: { authNonce: base.authNonce.toLowerCase() }, expect: "HMAC mismatch" },
  { name: "refused: MAC missing", kind: "mutation", nowMs: base.authTs, change: { authMac: "" }, expect: "missing auth fields for a registered pairing" },
  { name: "refused: replayed nonce (second identical call)", kind: "mutation", nowMs: base.authTs, change: {}, replay: true, expect: "replayed nonce" },
];
for (const c of serverChecks) {
  const auth = { authTs: (c.change as any).authTs ?? base.authTs, authNonce: (c.change as any).authNonce ?? base.authNonce, authMac: (c.change as any).authMac ?? base.macBase64 };
  const params = { fn: (c.change as any).fn ?? base.fn, pairingId: pid, role: (c.change as any).role ?? base.role ?? undefined, argDigest: (c.change as any).argDigest ?? base.argDigest ?? undefined, auth };
  const seen = new Set<string>();
  let r = await verifyRelayAuth(params, b64(relayKey), { kind: c.kind as any, nowMs: c.nowMs, seenNonces: seen });
  if ((c as any).replay) r = await verifyRelayAuth(params, b64(relayKey), { kind: c.kind as any, nowMs: c.nowMs, seenNonces: seen });
  assert((r.ok ? "ok" : r.reason) === c.expect, `server check ${c.name}`);
}

// ── 6. Call fingerprint binding ─────────────────────────────────────────────────────────────
const fpBloom = "8F:2C:" + Array.from(seeded("fp-bloom", 30), (x) => x.toString(16).padStart(2, "0").toUpperCase()).join(":");
const fpAttacker = "11:22:" + Array.from(seeded("fp-attacker", 30), (x) => x.toString(16).padStart(2, "0").toUpperCase()).join(":");
const sdp = (fp: string) => `v=0\r\no=- 4611731400430051336 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=fingerprint:sha-256 ${fp}\r\na=setup:actpass\r\n`;
const callId = "C0FFEE00-1111-4222-8333-444455556666";
const macBloom = pc.callKeyExchangeMAC(Buffer.from(fpBloom, "utf8"), callId, "bloom", sessionKey);
const callMacs = [
  { publicValueUtf8: fpBloom, callId, role: "bloom", macBase64: macBloom },
  { publicValueUtf8: fpBloom, callId, role: "bond", macBase64: pc.callKeyExchangeMAC(Buffer.from(fpBloom, "utf8"), callId, "bond", sessionKey) },
  { publicValueUtf8: "", callId: "c", role: "bloom", macBase64: pc.callKeyExchangeMAC(Buffer.alloc(0), "c", "bloom", sessionKey) },
];
const valid = { callId, sdp: sdp(fpBloom), dtlsFingerprint: fpBloom, fingerprintMac: macBloom, senderRole: "bloom" };
const fingerprintChecks = [
  { name: "genuine offer from bloom, checked by bond", ownRole: "bond", signal: valid, expect: true },
  { name: "SDP fingerprint in lower case (compared case-insensitively)", ownRole: "bond", signal: { ...valid, sdp: sdp(fpBloom.toLowerCase()) }, expect: true },
  { name: "reflected back to its sender", ownRole: "bloom", signal: valid, expect: false },
  { name: "replayed into another call", ownRole: "bond", signal: { ...valid, callId: "C0FFEE00-1111-4222-8333-444455556667" }, expect: false },
  { name: "sender role relabelled", ownRole: "bond", signal: { ...valid, senderRole: "bl00m" }, expect: false },
  { name: "genuine fingerprint and MAC, attacker's SDP", ownRole: "bond", signal: { ...valid, sdp: sdp(fpAttacker) }, expect: false },
  { name: "attacker's fingerprint with the genuine MAC", ownRole: "bond", signal: { ...valid, sdp: sdp(fpAttacker), dtlsFingerprint: fpAttacker }, expect: false },
  { name: "MAC made under another pairing's key", ownRole: "bond", signal: { ...valid, fingerprintMac: pc.callKeyExchangeMAC(Buffer.from(fpBloom, "utf8"), callId, "bloom", seeded("other-pairing")) }, expect: false },
  { name: "MAC truncated to 16 bytes", ownRole: "bond", signal: { ...valid, fingerprintMac: b64(Buffer.from(macBloom, "base64").subarray(0, 16)) }, expect: false },
  { name: "no MAC", ownRole: "bond", signal: { ...valid, fingerprintMac: null }, expect: false },
  { name: "no fingerprint", ownRole: "bond", signal: { ...valid, dtlsFingerprint: null }, expect: false },
  { name: "no SDP", ownRole: "bond", signal: { ...valid, sdp: null }, expect: false },
  { name: "SDP without a sha-256 fingerprint", ownRole: "bond", signal: { ...valid, sdp: sdp(fpBloom).replace("sha-256", "sha-1") }, expect: false },
];
for (const c of fingerprintChecks) assert(pc.verifyFingerprint(c.signal as any, sessionKey, c.ownRole) === c.expect, `fingerprint check ${c.name}`);
const sdpFingerprints = [
  { name: "CRLF SDP", sdp: sdp(fpBloom), fingerprint: fpBloom },
  { name: "LF only, indented line", sdp: `v=0\n  a=fingerprint:sha-256 AA:BB  \n`, fingerprint: "AA:BB" },
  { name: "first sha-256 line wins", sdp: `a=fingerprint:sha-256 AA:01\r\na=fingerprint:sha-256 BB:02\r\n`, fingerprint: "AA:01" },
  { name: "empty value skipped, next line used", sdp: `a=fingerprint:sha-256 \r\na=fingerprint:sha-256 CC:03\r\n`, fingerprint: "CC:03" },
  { name: "sha-1 only", sdp: `a=fingerprint:sha-1 AA:BB\r\n`, fingerprint: null },
  { name: "no fingerprint", sdp: `v=0\r\ns=-\r\n`, fingerprint: null },
  { name: "empty SDP", sdp: ``, fingerprint: null },
];
for (const c of sdpFingerprints) assert(pc.fingerprintFromSdp(c.sdp) === c.fingerprint, `sdp ${c.name}`);

// Where the two apps' copies do NOT agree today. Each suite asserts its own platform's value, so
// a fix shows up as a failing test that asks for this entry to be removed. None of these lets a
// wrong key or a wrong fingerprint through; see vectors/README.md.
const knownDivergences = {
  sdpFingerprint: [
    { name: "attribute name not in lower case", sdp: `a=Fingerprint:SHA-256 AA:BB\r\n`, swift: "AA:BB", kotlin: "AA:BB", typescript: "AA:BB" },
  ],
  callKeyExchangeMacEncoding: [
    { name: "genuine MAC with its base64 padding removed", publicValueUtf8: fpBloom, callId, role: "bloom", macBase64: macBloom.replace(/=+$/, ""), swift: false, kotlin: false, typescript: false },
  ],
};
assert(pc.fingerprintFromSdp(knownDivergences.sdpFingerprint[0].sdp) === "AA:BB", "divergence ts sdp");
assert(!pc.verifyCallKeyExchangeMAC(macBloom.replace(/=+$/, ""), Buffer.from(fpBloom), callId, "bloom", sessionKey), "divergence ts mac");

const out = {
  meta: {
    description: "Vectors added by pinky-crypto for what the apps' own fixtures did not cover. Generated by ts/tools/gen-vectors.ts (node:crypto); asserted by the Swift, Kotlin and TypeScript suites. See vectors/README.md.",
    sessionKeyFrom: "interop-vectors-crypto.json keys A/B (sessionKeyHex)",
    hkdf: "HKDF-SHA256, info empty everywhere; salts: session 'PinkyBond-v1', relay auth 'PinkyBloom-RelayAuth-v1', verification code 'PinkyBond-Verify-v1', call key exchange 'PinkyBloom-CallKeyExchange-v1', check QR 'PinkyPair-Check-v1'",
  },
  sessionKeyHex: hex(sessionKey),
  keyAgreement,
  lowOrderPublicKeys,
  pairingId,
  gcm: { keyHex: hex(sessionKey), cases: gcmCases, mustFail: gcmMustFail },
  verificationCodes,
  relayAuth: { pairingId: pid, relayAuthKeyHex: hex(relayKey), vectors: relayVectors, serverChecks },
  callKeyExchange: { sessionKeyHex: hex(sessionKey), macs: callMacs, fingerprintChecks, sdpFingerprints },
  knownDivergences,
};
const text = JSON.stringify(out, null, 2) + "\n";
if (process.argv.includes("--check")) {
  let current = "";
  try { current = readFileSync(outPath, "utf8"); } catch { /* missing */ }
  if (current !== text) {
    console.error("vectors/pinky-crypto-vectors.json is out of date: run node ts/tools/gen-vectors.ts");
    process.exit(1);
  }
  console.log("pinky-crypto-vectors.json up to date");
} else {
  writeFileSync(outPath, text);
  console.log(`wrote ${outPath}`);
}
