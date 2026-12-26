// SPDX-License-Identifier: Apache-2.0
// Runs one psk_v2 state-machine scenario from vectors/psk-v2-vectors.json against the TypeScript
// reference (src/pskV2.ts). The generator uses it to WRITE the expected results; the TS test
// uses it to check them. iOS (PskV2ScenarioTests) and Android (PskV2ScenarioTest) carry their own
// runner with the same semantics: README of the semantics is the "scenarioFormat" block of the JSON.
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import {
  afterRow, confirmMac, confirmsDue, emptyRecord, forgetShown, hexToBytes, markConfirmSent, messageKey, onConfirm,
  openRow, qrSecret, restoredRecord, seal, sealConfirm, sealContent, status, storeSecret, verifyConfirmMac,
  type PskRecord, type Received, type SealChoice,
} from "../src/pskV2.ts";

export type Ctx = { sessionKeyHex: string; pairingId: string; ownRole: string; partnerRole: string; secrets: Record<string, string> };

const enc = new TextEncoder();
const nameOf = (ctx: Ctx, hex: string | null | undefined) => (hex == null ? null : Object.keys(ctx.secrets).find((k) => ctx.secrets[k] === hex) ?? "?");
const choice = (ctx: Ctx, c: SealChoice) => (c.kind === "v2" ? `v2:${nameOf(ctx, c.s)}` : c.kind);

/** The existing v1 box: base64(nonce ‖ AES-256-GCM(K, nonce, plain, no AAD) ‖ tag). */
export function sealV1(key: Uint8Array, plain: Uint8Array): string {
  const nonce = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, nonce);
  const ct = Buffer.concat([c.update(plain), c.final()]);
  return Buffer.concat([nonce, ct, c.getAuthTag()]).toString("base64");
}
export function openV1(key: Uint8Array, wire: string): Uint8Array | null {
  try {
    const raw = Buffer.from(wire, "base64");
    if (raw.length < 28) return null;
    const d = createDecipheriv("aes-256-gcm", key, raw.subarray(0, 12));
    d.setAuthTag(raw.subarray(raw.length - 16));
    return new Uint8Array(Buffer.concat([d.update(raw.subarray(12, raw.length - 16)), d.final()]));
  } catch {
    return null;
  }
}
export const isConfirmPlain = (type: string, plain: Uint8Array): boolean => {
  if (type !== "app_event") return false;
  try { return JSON.parse(new TextDecoder().decode(plain)).kind === "psk_confirm"; } catch { return false; }
};

export function stateOf(ctx: Ctx, r: PskRecord) {
  return {
    active: nameOf(ctx, r.active?.s), candidate: nameOf(ctx, r.candidate?.s), previous: nameOf(ctx, r.previous),
    send: r.send, lock: r.lock, rescan: r.rescan, partnerStale: r.partnerStale, mismatch: r.mismatch, status: status(r),
  };
}

/** Runs `steps`; with `fill`, writes each step's `expect` from the reference instead of checking it. */
export async function runScenario(ctx: Ctx, start: string, steps: any[], fill: boolean): Promise<string[]> {
  const K = hexToBytes(ctx.sessionKeyHex);
  let rec = start === "restored" ? restoredRecord(ctx.pairingId) : emptyRecord(ctx.pairingId);
  const errors: string[] = [];
  const check = (i: number, step: any, got: unknown) => {
    if (fill) { step.expect = got; return; }
    if (JSON.stringify(got) !== JSON.stringify(step.expect)) errors.push(`step ${i} (${step.op}): want ${JSON.stringify(step.expect)}, got ${JSON.stringify(got)}`);
  };
  for (const [i, step] of steps.entries()) {
    switch (step.op) {
      case "store": rec = storeSecret(rec, ctx.secrets[step.secret], step.origin, step.now ?? 0); break;
      case "qr": { const r = qrSecret(rec, step.now ?? 0, ctx.secrets[step.mint]); rec = r.rec; check(i, step, nameOf(ctx, r.s)); break; }
      case "forgetShown": rec = forgetShown(rec); break;
      case "sealContent": check(i, step, choice(ctx, sealContent(rec))); break;
      case "sealConfirm": check(i, step, choice(ctx, sealConfirm(rec, ctx.secrets[step.secret]))); break;
      case "due": check(i, step, confirmsDue(rec, step.caps).map((s) => nameOf(ctx, s))); break;
      case "markSent": rec = markConfirmSent(rec, ctx.secrets[step.secret]); break;
      case "confirm": {
        // The partner's MAC for `secret`, verified with the partner's role, as the receiver does.
        const mac = await confirmMac(K, hexToBytes(ctx.secrets[step.secret]), ctx.pairingId, ctx.partnerRole);
        const verdicts = new Map<string, boolean>();
        for (const x of [rec.active, rec.candidate]) if (x) verdicts.set(x.s, await verifyConfirmMac(mac, K, hexToBytes(x.s), ctx.pairingId, ctx.partnerRole));
        const r = onConfirm(rec, step.now ?? 0, (s) => verdicts.get(s) === true);
        rec = r.rec;
        check(i, step, nameOf(ctx, r.reply));
        break;
      }
      case "batch": {
        const got: string[] = [];
        const rows: Received[] = [];
        for (const row of step.rows) {
          const type = row.type ?? (row.kind === "confirm" ? "app_event" : "chat");
          const plain = enc.encode(row.kind === "confirm" ? JSON.stringify({ kind: "psk_confirm", extra: { v: "1", mac: "x" } }) : JSON.stringify({ text: "hi" }));
          const sealRole = row.sealRole === "self" ? ctx.ownRole : ctx.partnerRole;
          const wire = row.wire === "v1"
            ? sealV1(K, plain)
            : await seal(await messageKey(K, hexToBytes(ctx.secrets[row.wire.slice(3)])), type, sealRole, ctx.pairingId, plain);
          const out = await openRow(rec, K, wire, row.presentAs ?? type, ctx.partnerRole, (w) => openV1(K, w), isConfirmPlain);
          got.push(out.result);
          if (out.row) rows.push(out.row);
        }
        for (const r of rows) rec = afterRow(rec, r);
        check(i, step, got);
        break;
      }
      case "state": check(i, step, stateOf(ctx, rec)); break;
      default: errors.push(`step ${i}: unknown op ${step.op}`);
    }
  }
  return errors;
}
