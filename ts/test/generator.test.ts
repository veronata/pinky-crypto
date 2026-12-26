// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

test("vectors/pinky-crypto-vectors.json is what the generator produces", () => {
  const gen = fileURLToPath(new URL("../tools/gen-vectors.ts", import.meta.url));
  const r = spawnSync(process.execPath, [gen, "--check"], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr + r.stdout);
});
