// SPDX-License-Identifier: Apache-2.0
// Regenerates vectors/call-frame-vectors.json from the TypeScript reference (src/callFrames.ts).
//   node ts/tools/gen-call-frame-vectors.ts          (add --check to compare instead of writing)
// K is the session key of vectors/interop-vectors-crypto.json, and s is the in-person secret of
// vectors/key-in-link-vectors.json, so every input is already pinned by the Swift and Kotlin suites.
import { readFileSync, writeFileSync } from "node:fs";
import {
  CIPHER_INFO_ZERO_BYTES, CIPHER_KEY_BYTES, FRAME_CAPABILITY, FRAME_MODE_V1, FRAME_SALT, MAC_INFO, PIN_INFO,
  answerCarriesFrame, cipherKey, frameKey, frameMac, macKey, negotiate, offerCarriesFrame, pinTag, verifyFrameMac,
  type FrameMode, type NegotiationInput,
} from "../src/callFrames.ts";

const root = new URL("../../", import.meta.url);
const interop = JSON.parse(readFileSync(new URL("vectors/interop-vectors-crypto.json", root), "utf8"));
const kil = JSON.parse(readFileSync(new URL("vectors/key-in-link-vectors.json", root), "utf8"));
const fromHex = (h: string) => Uint8Array.from(h.match(/../g)!.map((x) => parseInt(x, 16)));
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

const K = fromHex(interop.keys.sessionKeyHex);
const sHex: string = kil.cases[0].inPersonSecretHex;
if (sHex.length !== 64) throw new Error("key-in-link vector s drifted");
const s = fromHex(sHex);
const otherS = fromHex("d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef");
const otherK = fromHex("0101010101010101010101010101010101010101010101010101010101010101");
const callIds = ["6F9619FF-8B86-D011-B42D-00C04FC964FF", "call-2"];
const fp = "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89";
const otherFp = "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF";

const keys = [];
for (const callId of callIds) {
  for (const role of ["bloom", "bond"]) {
    const fk = (await frameKey(K, s, callId, role))!;
    keys.push({ callId, senderRole: role, frameKeyHex: hex(fk), cipherKeyHex: hex(await cipherKey(fk)) });
  }
}

const macs = [];
for (const kind of ["offer", "answer"]) {
  for (const role of ["bloom", "bond"]) {
    macs.push({ kind, callId: callIds[0], senderRole: role, dtlsFingerprint: fp, frameMac: (await frameMac(K, s, kind, callIds[0], role, fp))! });
  }
}

// Receiver checks: ownRole is the receiver. Each must equal `expect` on every platform.
const good = macs[0]; // offer from bloom
const flip = (m: string) => (m[0] === "A" ? "B" : "A") + m.slice(1);
const checks = [
  { name: "genuine", mac: good.frameMac, kind: "offer", callId: callIds[0], senderRole: "bloom", ownRole: "bond", fp, s: sHex, k: interop.keys.sessionKeyHex, expect: true },
  { name: "wrong in-person secret", mac: good.frameMac, kind: "offer", callId: callIds[0], senderRole: "bloom", ownRole: "bond", fp, s: hex(otherS), k: interop.keys.sessionKeyHex, expect: false },
  { name: "wrong pairing key", mac: good.frameMac, kind: "offer", callId: callIds[0], senderRole: "bloom", ownRole: "bond", fp, s: sHex, k: hex(otherK), expect: false },
  { name: "reflected (claims our own role)", mac: good.frameMac, kind: "offer", callId: callIds[0], senderRole: "bloom", ownRole: "bloom", fp, s: sHex, k: interop.keys.sessionKeyHex, expect: false },
  { name: "relabelled role", mac: good.frameMac, kind: "offer", callId: callIds[0], senderRole: "bond", ownRole: "bloom", fp, s: sHex, k: interop.keys.sessionKeyHex, expect: false },
  { name: "replayed into another call", mac: good.frameMac, kind: "offer", callId: callIds[1], senderRole: "bloom", ownRole: "bond", fp, s: sHex, k: interop.keys.sessionKeyHex, expect: false },
  { name: "offer MAC presented as an answer", mac: good.frameMac, kind: "answer", callId: callIds[0], senderRole: "bloom", ownRole: "bond", fp, s: sHex, k: interop.keys.sessionKeyHex, expect: false },
  { name: "another DTLS fingerprint", mac: good.frameMac, kind: "offer", callId: callIds[0], senderRole: "bloom", ownRole: "bond", fp: otherFp, s: sHex, k: interop.keys.sessionKeyHex, expect: false },
  { name: "one character changed", mac: flip(good.frameMac), kind: "offer", callId: callIds[0], senderRole: "bloom", ownRole: "bond", fp, s: sHex, k: interop.keys.sessionKeyHex, expect: false },
  { name: "truncated", mac: good.frameMac.slice(0, 40), kind: "offer", callId: callIds[0], senderRole: "bloom", ownRole: "bond", fp, s: sHex, k: interop.keys.sessionKeyHex, expect: false },
  { name: "padding stripped (not canonical)", mac: good.frameMac.replace(/=+$/, ""), kind: "offer", callId: callIds[0], senderRole: "bloom", ownRole: "bond", fp, s: sHex, k: interop.keys.sessionKeyHex, expect: false },
  { name: "url-safe alphabet (not canonical)", mac: good.frameMac.replace(/\+/g, "-").replace(/\//g, "_"), kind: "offer", callId: callIds[0], senderRole: "bloom", ownRole: "bond", fp, s: sHex, k: interop.keys.sessionKeyHex, expect: good.frameMac.replace(/\+/g, "-").replace(/\//g, "_") === good.frameMac },
  { name: "empty", mac: "", kind: "offer", callId: callIds[0], senderRole: "bloom", ownRole: "bond", fp, s: sHex, k: interop.keys.sessionKeyHex, expect: false },
];
for (const c of checks) {
  const got = await verifyFrameMac(c.mac, fromHex(c.k), fromHex(c.s), c.kind, c.callId, c.senderRole, c.ownRole, c.fp);
  if (got !== c.expect) throw new Error(`check ${c.name}: reference says ${got}, table says ${c.expect}`);
}

// Inputs every platform must refuse to derive from (null / nil): wrong lengths, unknown role, empty call id.
const rejects = [
  { name: "s 31 bytes", k: interop.keys.sessionKeyHex, s: sHex.slice(2), callId: callIds[0], senderRole: "bloom" },
  { name: "s 33 bytes", k: interop.keys.sessionKeyHex, s: sHex + "00", callId: callIds[0], senderRole: "bloom" },
  { name: "K 16 bytes", k: interop.keys.sessionKeyHex.slice(0, 32), s: sHex, callId: callIds[0], senderRole: "bloom" },
  { name: "unknown role", k: interop.keys.sessionKeyHex, s: sHex, callId: callIds[0], senderRole: "coach" },
  { name: "empty call id", k: interop.keys.sessionKeyHex, s: sHex, callId: "", senderRole: "bond" },
];
for (const r of rejects) {
  if (await frameKey(fromHex(r.k), fromHex(r.s), r.callId, r.senderRole) !== null) throw new Error(`reject ${r.name} derived a key`);
}

// Negotiation scenarios: every combination that matters, outcome from the reference.
const scenarios: Array<NegotiationInput & { name: string; expect: string }> = [];
const add = (name: string, i: NegotiationInput) => {
  const o = negotiate(i);
  scenarios.push({ name, ...i, offered: i.offered ?? false, expect: "refuse" in o ? `refuse:${o.refuse}` : o.mode });
};
for (const mode of ["undecided", "frame", "plain"] as FrameMode[]) {
  for (const hasSecret of [true, false]) {
    for (const pinned of [false, true]) {
      if (pinned && !hasSecret) continue; // a pin is keyed by s: no s, no pin
      if (mode === "frame" && !hasSecret) continue; // frame mode needs the secret
      for (const frame of [FRAME_MODE_V1, null, "v9"]) {
        for (const macValid of frame === FRAME_MODE_V1 && hasSecret ? [true, false] : [false]) {
          add(`offer in ${mode}, secret=${hasSecret}, pinned=${pinned}, frame=${frame}, mac=${macValid}`,
            { hasSecret, pinned, mode, incoming: "offer", frame, macValid });
          for (const offered of [true, false]) {
            if (offered && !hasSecret) continue;
            if (offered !== offerCarriesFrame(mode, hasSecret)) continue; // what we would really have sent
            add(`answer in ${mode}, secret=${hasSecret}, pinned=${pinned}, offered=${offered}, frame=${frame}, mac=${macValid}`,
              { hasSecret, pinned, mode, incoming: "answer", offered, frame, macValid });
          }
        }
      }
    }
  }
}
const outgoing = [];
for (const mode of ["undecided", "frame", "plain"] as FrameMode[]) {
  for (const hasSecret of [true, false]) {
    outgoing.push({ mode, hasSecret, offer: offerCarriesFrame(mode, hasSecret), answer: answerCarriesFrame(mode) });
  }
}

const out = {
  spec: "spec/FORWARD-SECRECY-DESIGN.md §11 (call frame encryption); reference ts/src/callFrames.ts",
  salt: FRAME_SALT,
  capability: FRAME_CAPABILITY,
  frameField: FRAME_MODE_V1,
  macInfo: MAC_INFO,
  pinInfo: PIN_INFO,
  cipherKdf: "HKDF-SHA256(ikm = frameKey, salt = salt, info = cipherInfoZeroBytes zero bytes)",
  cipherInfoZeroBytes: CIPHER_INFO_ZERO_BYTES,
  cipher: "AES-256-GCM",
  cipherKeyBytes: CIPHER_KEY_BYTES,
  sessionKeyHex: interop.keys.sessionKeyHex,
  inPersonSecretHex: sHex,
  macKeyHex: hex((await macKey(K, s))!),
  pinTagHex: hex((await pinTag(K, s))!),
  pinTagOtherSecretHex: hex((await pinTag(K, otherS))!),
  frameKeys: keys,
  macs,
  macChecks: checks,
  rejects,
  outgoing,
  negotiation: scenarios,
};
const target = new URL("vectors/call-frame-vectors.json", root);
const text = JSON.stringify(out, null, 2) + "\n";
if (process.argv.includes("--check")) {
  if (readFileSync(target, "utf8") !== text) { console.error("vectors/call-frame-vectors.json is out of date"); process.exit(1); }
  console.log("vectors/call-frame-vectors.json is up to date");
} else {
  writeFileSync(target, text);
  console.log(`wrote ${keys.length} frame keys, ${macs.length} macs, ${checks.length} checks, ${rejects.length} rejects, ${scenarios.length} negotiation scenarios`);
}
