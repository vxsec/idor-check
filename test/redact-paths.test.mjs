import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

// Pull the masking helpers out of the script (it is one file with no exports).
const src = readFileSync(new URL("../idor-check.mjs", import.meta.url), "utf8");
const block = src.match(/const UUID = [^\n]*\n[^\n]*\n[^\n]*\n[^\n]*/)[0];
const { randomLooking } = new Function(block.replace(/const /g, "var ") + "; return { randomLooking };")();
const red = (t) => t.replace(/[A-Za-z0-9_\-+/=.]{24,}/g, (x) => (randomLooking(x) ? x.slice(0, 6) + "…" + x.slice(-4) : x));

test("app paths with a UUID stay readable in proof", () => {
  assert.equal(red("/api/build/projects/b5000000-0000-4000-8000-000000000002"), "/api/build/projects/b5000000-0000-4000-8000-000000000002");
  assert.equal(red("/api/clients/b3000000-0000-4000-8000-000000000002/brain"), "/api/clients/b3000000-0000-4000-8000-000000000002/brain");
});

test("key-like strings are still masked, even with slashes", () => {
  assert.notEqual(red("aB3/xY9k/Qw7eR2t/Zp4LmN8sV1u"), "aB3/xY9k/Qw7eR2t/Zp4LmN8sV1u");
  assert.notEqual(red("sk/live/9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c"), "sk/live/9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c");
  assert.notEqual(red("ABCDEFGH12345678abcdefgh1234"), "ABCDEFGH12345678abcdefgh1234");
});
