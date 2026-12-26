// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

export const vectorsDir = fileURLToPath(new URL("../../vectors/", import.meta.url));
export const load = (name: string) => JSON.parse(readFileSync(vectorsDir + name, "utf8"));
export const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
export const fromHex = (h: string) => Buffer.from(h, "hex");
export const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64");
export const fromB64 = (s: string) => Buffer.from(s, "base64");
