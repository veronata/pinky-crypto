// SPDX-License-Identifier: Apache-2.0
// Regenerates vectors/psk-v2-vectors.json from the TypeScript reference (src/pskV2.ts).
//   node ts/tools/gen-psk-v2-vectors.ts          (add --check to compare instead of writing)
// K and the pairing id are the interop fixture's (Swift-generated, pinned by iOS and Android), and s
// is key-in-link-vectors.json's, so every input here is already cross-checked elsewhere.
import { readFileSync, writeFileSync } from "node:fs";
import { b64, b64url } from "../src/keyInLink.ts";
import {
  aad, bucket, checkPayloadWithSecret, confirmKey, confirmMac, confirmMessage, messageKey, pad, parseCheckScan, seal, sealPadded,
} from "../src/pskV2.ts";
import { runScenario, type Ctx } from "./psk-v2-scenario.ts";

const root = new URL("../../", import.meta.url);
const interop = JSON.parse(readFileSync(new URL("vectors/interop-vectors-crypto.json", root), "utf8"));
const kil = JSON.parse(readFileSync(new URL("vectors/key-in-link-vectors.json", root), "utf8"));
const fromHex = (h: string) => Uint8Array.from(h.match(/../g)!.map((x) => parseInt(x, 16)));
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const enc = new TextEncoder();

const K = fromHex(interop.keys.sessionKeyHex);
const pairingId: string = interop.keys.pairingID;
const s = fromHex(kil.cases[0].inPersonSecretHex);
const s2 = fromHex("e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
const K2 = await messageKey(K, s);
const nonce = fromHex("b0b1b2b3b4b5b6b7b8b9babb");

const derivation = [
  { name: "interop K, key-in-link s", sessionKeyHex: hex(K), secretHex: hex(s), ikmHex: hex(K) + hex(s) },
  { name: "interop K, second s", sessionKeyHex: hex(K), secretHex: hex(s2), ikmHex: hex(K) + hex(s2) },
];
const derivationOut = [];
for (const d of derivation) {
  const k2 = await messageKey(fromHex(d.sessionKeyHex), fromHex(d.secretHex));
  const ck = await confirmKey(k2);
  derivationOut.push({
    ...d, messageKeyHex: hex(k2), confirmKeyHex: hex(ck),
    confirm: await Promise.all(["bloom", "bond"].map(async (role) => ({
      senderRole: role,
      messageHex: hex(confirmMessage(pairingId, role)),
      mac: await confirmMac(fromHex(d.sessionKeyHex), fromHex(d.secretHex), pairingId, role),
    }))),
  });
}

const json = JSON.stringify({ text: "Hey love", senderMessageID: "5D3C6B2A-1111-2222-3333-444455556666" });
const envelopes = [];
const plains: [string, string, string, Uint8Array][] = [
  ["empty chat", "chat", "bloom", new Uint8Array(0)],
  ["chat JSON from bond", "chat", "bond", enc.encode(json)],
  ["UTF-8, RTL, emoji", "chat", "bloom", enc.encode("Interop check — привет 👋 שלום")],
  ["255 bytes: fills the 256 bucket exactly", "app_event", "bloom", new Uint8Array(255).fill(0x61)],
  ["256 bytes: next bucket", "snapshot", "bloom", new Uint8Array(256).fill(0x62)],
  ["ack", "ack", "bond", enc.encode("5D3C6B2A-1111-2222-3333-444455556666")],
  ["16384 bytes: first 16 KiB step", "media_chat", "bond", new Uint8Array(16384).fill(0x63)],
];
for (const [name, type, role, plain] of plains) {
  envelopes.push({
    name, messageType: type, senderRole: role, pairingId,
    plaintextHex: hex(plain), aadHex: hex(aad(type, role, pairingId)), paddedLength: pad(plain).length,
    nonceHex: hex(nonce), wire: await seal(K2, type, role, pairingId, plain, nonce),
  });
}
const base = envelopes[1];
const flip = (w: string, at: number) => {
  const raw = Uint8Array.from(atob(w.slice(3)), (c) => c.charCodeAt(0));
  raw[at] ^= 0x01;
  return "v2." + b64(raw);
};
const rawLen = Uint8Array.from(atob(base.wire.slice(3)), (c) => c.charCodeAt(0)).length;
const mustFail = [
  { name: "type relabelled by the server", messageType: "snapshot", senderRole: "bond", wire: base.wire },
  { name: "role relabelled (a reflected own message)", messageType: "chat", senderRole: "bloom", wire: base.wire },
  { name: "another pairing id", messageType: "chat", senderRole: "bond", pairingId: "00000000000000000000000000000000", wire: base.wire },
  { name: "nonce bit flipped", messageType: "chat", senderRole: "bond", wire: flip(base.wire, 0) },
  { name: "ciphertext bit flipped", messageType: "chat", senderRole: "bond", wire: flip(base.wire, 40) },
  { name: "tag bit flipped", messageType: "chat", senderRole: "bond", wire: flip(base.wire, rawLen - 1) },
  { name: "no v2. prefix (a v1 reader's view)", messageType: "chat", senderRole: "bond", wire: base.wire.slice(3) },
  { name: "truncated below nonce+256+tag", messageType: "chat", senderRole: "bond", wire: "v2." + b64(Uint8Array.from(atob(base.wire.slice(3)), (c) => c.charCodeAt(0)).slice(0, 12 + 255 + 16)) },
  { name: "wrong key (K instead of K2)", messageType: "chat", senderRole: "bond", wire: await seal(K, "chat", "bond", pairingId, enc.encode(json), nonce) },
  { name: "padding without 0x80", messageType: "chat", senderRole: "bond", wire: await sealPadded(K2, "chat", "bond", pairingId, new Uint8Array(256), nonce) },
  { name: "padding byte not 0x80", messageType: "chat", senderRole: "bond", wire: await sealPadded(K2, "chat", "bond", pairingId, (() => { const p = new Uint8Array(256); p[0] = 0x41; p[1] = 0x81; return p; })(), nonce) },
  { name: "base64 broken", messageType: "chat", senderRole: "bond", wire: "v2.!!!!" },
].map((m) => ({ pairingId, ...m }));

const buckets = [0, 1, 255, 256, 257, 1000, 16383, 16384, 16385, 40000].map((n) => ({ plaintextLength: n, paddedLength: bucket(n + 1) }));

const check = await checkPayloadWithSecret(K, s);
const checkScans = [];
for (const [name, text] of [
  ["check QR with s", check],
  ["check QR with s, surrounding whitespace", `  ${check}\n`],
  ["check QR without s (key-in-link's)", check.split("&")[0]],
  ["s not canonical (padding)", check + "="],
  ["s repeated", check + "&s=" + b64url(s)],
  ["s too short", check.split("&")[0] + "&s=" + b64url(s).slice(0, 42)],
  ["another pairing's check", "pinkypair-check:AAAAAAAAAAAAAAAAAAAAAA&s=" + b64url(s)],
  ["not a check code", "https://pinkybond.app/pair?session=x"],
] as const) {
  const r = await parseCheckScan(text, K);
  checkScans.push({ name, text, result: r.kind, secretHex: r.kind === "match" && r.secret ? hex(r.secret) : null });
}

// ── Scenarios ──
const ctx: Ctx = {
  sessionKeyHex: hex(K), pairingId, ownRole: "bloom", partnerRole: "bond",
  secrets: { A: hex(s), B: hex(s2), C: "a1".repeat(32) },
};
const MIN = 60_000;
const st = { op: "state" };
const scenarios: { name: string; note: string; start: string; steps: any[] }[] = [
  { name: "pairing secret: switch-over", note: "Both hold A from pairing. Confirm when the partner advertises psk_v2; switch sealing on its MAC; lock on its first v2 row; then K-only content is refused for good.", start: "empty", steps: [
    { op: "store", secret: "A", origin: "pairing" }, { ...st }, { op: "sealContent" },
    { op: "due", caps: false }, { op: "due", caps: true }, { op: "sealConfirm", secret: "A" }, { op: "markSent", secret: "A" },
    { op: "batch", rows: [{ wire: "v1", kind: "content" }] },
    { op: "confirm", secret: "A" }, { ...st }, { op: "sealContent" },
    { op: "batch", rows: [{ wire: "v1", kind: "content" }, { wire: "v2:A", kind: "content" }] }, { ...st },
    { op: "batch", rows: [{ wire: "v1", kind: "content" }, { wire: "v1", kind: "content", type: "ack" }, { wire: "v1", kind: "confirm" }] }, { ...st },
    { op: "sealContent" },
  ] },
  { name: "partner's v2 arrives before its confirmation", note: "A v2 row that opens under A is itself proof: seal under K2 and lock.", start: "empty", steps: [
    { op: "store", secret: "A", origin: "pairing" }, { op: "markSent", secret: "A" },
    { op: "batch", rows: [{ wire: "v2:A", kind: "content" }] }, { ...st }, { op: "sealContent" }, { op: "confirm", secret: "A" }, { ...st },
  ] },
  { name: "code pair, this phone scans", note: "A scanned secret is confirmed at once (the partner showed it). The confirmation goes under K: this phone does not seal under K2 yet.", start: "empty", steps: [
    { ...st }, { op: "store", secret: "A", origin: "scanned" }, { op: "due", caps: false }, { op: "sealConfirm", secret: "A" }, { op: "markSent", secret: "A" },
    { op: "sealContent" }, { op: "confirm", secret: "A" }, { op: "sealContent" }, { op: "batch", rows: [{ wire: "v2:A", kind: "confirm" }] }, { ...st },
  ] },
  { name: "code pair, this phone shows", note: "A shown secret is confirmed only in reply to the partner's MAC.", start: "empty", steps: [
    { op: "qr", now: 0, mint: "A" }, { op: "due", caps: true }, { op: "sealContent" },
    { op: "confirm", secret: "A", now: 2 * MIN }, { op: "sealConfirm", secret: "A" }, { op: "markSent", secret: "A" }, { ...st }, { op: "sealContent" },
    { op: "qr", now: 3 * MIN, mint: "B" }, { op: "forgetShown" }, { ...st },
  ] },
  { name: "shown secret expires", note: "Unconfirmed after 10 minutes: a late MAC is a mismatch, and the QR shows a fresh secret.", start: "empty", steps: [
    { op: "qr", now: 0, mint: "A" }, { op: "qr", now: 9 * MIN, mint: "B" }, { op: "confirm", secret: "A", now: 11 * MIN }, { ...st },
    { op: "qr", now: 11 * MIN, mint: "B" }, { ...st },
  ] },
  { name: "screenshot of the QR", note: "The shown secret is forgotten and the next QR carries a fresh one.", start: "empty", steps: [
    { op: "qr", now: 0, mint: "A" }, { op: "forgetShown" }, { ...st }, { op: "qr", now: MIN, mint: "B" }, { op: "confirm", secret: "A", now: MIN }, { ...st },
  ] },
  { name: "unproven pairing secret is not shown again", note: "The pairing QR's secret may have been opened in a browser (§7.1): until the partner proves it, the check QR carries a fresh one, and a late MAC for the old one is a mismatch.", start: "empty", steps: [
    { op: "store", secret: "A", origin: "pairing" }, { op: "markSent", secret: "A" }, { op: "qr", now: MIN, mint: "B" }, { ...st },
    { op: "confirm", secret: "A", now: 2 * MIN }, { ...st }, { op: "qr", now: 3 * MIN, mint: "C" }, { ...st },
  ] },
  { name: "relabelled and reflected rows", note: "A v2 row presented as another type, or sealed with this phone's own role, does not open.", start: "empty", steps: [
    { op: "store", secret: "A", origin: "pairing" }, { op: "confirm", secret: "A" },
    { op: "batch", rows: [{ wire: "v2:A", kind: "content", type: "chat", presentAs: "snapshot" }, { wire: "v2:A", kind: "content", sealRole: "self" }, { wire: "v2:C", kind: "content" }] },
    { ...st },
  ] },
  { name: "restored phone", note: "The backup said 'on the in-person key' but carries no key: nothing is sealed under K, v2 rows cannot be read, scan again. One scan restores it.", start: "restored", steps: [
    { ...st }, { op: "sealContent" }, { op: "batch", rows: [{ wire: "v2:A", kind: "content" }, { wire: "v1", kind: "content" }] }, { ...st },
    { op: "store", secret: "B", origin: "scanned" }, { op: "due", caps: false }, { op: "sealConfirm", secret: "B" }, { op: "markSent", secret: "B" },
    { op: "sealContent" }, { op: "batch", rows: [{ wire: "v2:B", kind: "confirm" }] }, { ...st },
  ] },
  { name: "restored phone shows its QR", note: "A restored phone mints the secret for its own QR; the partner's confirmation under K2 of it is the proof.", start: "restored", steps: [
    { op: "qr", now: 0, mint: "B" }, { op: "sealContent" }, { op: "due", caps: true },
    { op: "batch", rows: [{ wire: "v2:B", kind: "confirm" }] }, { op: "confirm", secret: "B", now: MIN }, { ...st }, { op: "sealContent" },
  ] },
  { name: "partner restored: rotate without ever using K", note: "Locked on A; the partner sends K-only (refused, partnerStale). This phone shows B (candidate); the partner's MAC for B arrives under K (allowed: a confirmation only) and promotes B. Old A rows still open.", start: "empty", steps: [
    { op: "store", secret: "A", origin: "pairing" }, { op: "confirm", secret: "A" }, { op: "batch", rows: [{ wire: "v2:A", kind: "content" }] },
    { op: "batch", rows: [{ wire: "v1", kind: "content" }] }, { ...st },
    { op: "qr", now: 0, mint: "B" }, { ...st }, { op: "sealContent" },
    { op: "batch", rows: [{ wire: "v1", kind: "confirm" }] }, { op: "confirm", secret: "B", now: MIN }, { ...st },
    { op: "sealContent" }, { op: "sealConfirm", secret: "B" },
    { op: "batch", rows: [{ wire: "v2:A", kind: "content" }, { wire: "v2:B", kind: "content" }] }, { ...st },
  ] },
  { name: "both locked, rotate by scanning", note: "The scanned secret waits as the candidate; its confirmation goes under K2(B); the partner's first B row promotes it.", start: "empty", steps: [
    { op: "store", secret: "A", origin: "pairing" }, { op: "confirm", secret: "A" }, { op: "batch", rows: [{ wire: "v2:A", kind: "content" }] },
    { op: "store", secret: "B", origin: "scanned" }, { op: "due", caps: false }, { op: "sealConfirm", secret: "B" }, { op: "markSent", secret: "B" }, { op: "sealContent" },
    { op: "batch", rows: [{ wire: "v2:B", kind: "confirm" }] }, { ...st }, { op: "sealContent" },
  ] },
  { name: "mismatched secrets", note: "Each phone holds a different secret: the MAC fails, nothing switches.", start: "empty", steps: [
    { op: "store", secret: "A", origin: "pairing" }, { op: "confirm", secret: "C" }, { ...st }, { op: "sealContent" },
  ] },
  { name: "no record: a v2 row", note: "A phone with no in-person key that receives v2 cannot read it and says scan again; it still seals under K (it never knew).", start: "empty", steps: [
    { op: "batch", rows: [{ wire: "v2:A", kind: "content" }, { wire: "v1", kind: "content" }] }, { ...st }, { op: "sealContent" },
  ] },
];
for (const sc of scenarios) {
  const errs = await runScenario(ctx, sc.start, sc.steps, true);
  if (errs.length) throw new Error(sc.name + ": " + errs.join("; "));
}

const out = {
  meta: {
    spec: "spec/PSK-V2-SPEC.md",
    reference: "ts/src/pskV2.ts",
    generator: "ts/tools/gen-psk-v2-vectors.ts (never edit by hand)",
    inputs: "K and pairingId = interop-vectors-crypto.json keys; s = key-in-link-vectors.json cases[0].inPersonSecretHex",
    encodings: "hex lowercase; mac = standard base64 with padding; wire = \"v2.\" + standard base64; checkScan s = base64url no padding",
  },
  constants: {
    pskSalt: "PinkyBond-v2-psk", confirmSalt: "PinkyBond-v2-confirm", confirmLabel: "PinkyBond-v2-confirm", aadLabel: "PinkyBond-v2",
    wirePrefix: "v2.", capability: "psk_v2", confirmKind: "psk_confirm", padMin: 256, padStep: 16384, shownTtlMillis: 600000,
  },
  derivation: derivationOut,
  envelopes: { messageKeyHex: hex(K2), cases: envelopes, mustFail },
  padding: buckets,
  checkQr: { sessionKeyHex: hex(K), secretHex: hex(s), payload: check, scans: checkScans },
  scenarioFormat: {
    context: "this phone is ownRole; the partner is partnerRole; secrets A/B/C are 32 bytes (hex)",
    start: "empty = no record; restored = send+lock+rescan, no secret (a backup said the pair was on the in-person key)",
    ops: {
      store: "storeSecret(secret, origin, now)",
      qr: "qrSecret(now, minted = secrets[mint]) → expect = name of the secret the QR carries",
      forgetShown: "forgetShown()",
      sealContent: "sealContent() → expect v1 | refuse | v2:<name>",
      sealConfirm: "sealConfirm(secret) → same",
      due: "confirmsDue(caps) → expect names",
      markSent: "markConfirmSent(secret)",
      confirm: "the partner's MAC for <secret> (partner role) → onConfirm(now, verify) → expect = name of the reply owed, or null",
      batch: "seal each row as the partner (v1 = K-only box; v2:<name> = K2(name)); type = row.type ?? (confirm ? app_event : chat); sealRole self = this phone's role; presentAs relabels the type; each row is classified (openRow) against the record as it was at the batch start, then afterRow is applied for every row in order → expect per row accept | refuse | drop",
      state: "expect = names of active/candidate/previous, the five flags, and status",
    },
  },
  context: ctx,
  scenarios,
};
const target = new URL("vectors/psk-v2-vectors.json", root);
const text = JSON.stringify(out, null, 2) + "\n";
if (process.argv.includes("--check")) {
  if (readFileSync(target, "utf8") !== text) { console.error("vectors/psk-v2-vectors.json is out of date"); process.exit(1); }
  console.log("vectors/psk-v2-vectors.json is up to date");
} else {
  writeFileSync(target, text);
  console.log("wrote vectors/psk-v2-vectors.json");
}
