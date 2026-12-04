// Tests for scripts/check-unicode.mjs, with a sample file that contains the characters on purpose
// (scripts/fixtures/unicode-sample.txt, allow-listed). Run: node --test scripts/
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { checkFiles, findInvisible, readAllowlist } from "./check-unicode.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const SAMPLE = "scripts/fixtures/unicode-sample.txt";
const script = path.join(here, "check-unicode.mjs");

test("the sample file: every planted character is found, at the right line and column", () => {
  const found = findInvisible(fs.readFileSync(path.join(root, SAMPLE), "utf8")).map((p) => `${p.line}:${p.column}:${p.codePoint}`);
  assert.deepEqual(found, [
    "2:31:U+200B",
    "3:32:U+202E", "3:42:U+202C",
    "4:17:U+2066", "4:19:U+2069",
    "5:17:U+001B", "5:28:U+007F",
    "7:23:U+E0041",
  ]);
});

test("tab, newline, CRLF line endings, emoji with a variation selector and ordinary non-ASCII text are fine", () => {
  assert.deepEqual(findInvisible("a\tb\r\nc\nd❤️ é ü 日本 — “quotes”\r\n"), []);
});

test("the characters the check exists for: zero-width, bidi, BOM, soft hyphen, word joiner, separators, C0/C1 controls, a CR inside a line", () => {
  for (const ch of ["\u200b", "\u200c", "\u200d", "\u200e", "\u200f", "\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069", "\ufeff", "\u00ad", "\u2060", "\u2028", "\u2029", "\u0000", "\u0007", "\u001b", "\u007f", "\u0085", "\u{e0041}", "a\rb"]) {
    assert.equal(findInvisible(`x${ch}y`).length > 0, true, JSON.stringify(ch));
  }
});

test("the allow-list: the sample is listed; without that entry the sample fails; every entry needs a reason", () => {
  const allow = readAllowlist(path.join(root, ".unicode-allowlist"));
  assert.ok(allow.has(SAMPLE));
  assert.deepEqual(checkFiles([SAMPLE], root, allow), []);
  assert.equal(checkFiles([SAMPLE], root, new Map()).length, 8);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "unicode-"));
  fs.writeFileSync(path.join(dir, ".unicode-allowlist"), "some/file.txt\n");
  assert.throws(() => readAllowlist(path.join(dir, ".unicode-allowlist")), /needs a reason/);
});

test("the command: a file with a hidden character fails with its location; a clean file passes", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "unicode-"));
  fs.writeFileSync(path.join(dir, "bad.ts"), 'const ok = true;\nconst admin = "user\u202e // isAdmin\u2066";\n');
  fs.writeFileSync(path.join(dir, "good.ts"), "const s = \"\\u202e is written as an escape\";\n");
  const bad = spawnSync(process.execPath, [script, "bad.ts", "good.ts"], { cwd: dir, encoding: "utf8" });
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /bad\.ts:2:20: U\+202E/);
  assert.match(bad.stderr, /bad\.ts:2:32: U\+2066/);
  assert.doesNotMatch(bad.stderr, /good\.ts/);
  const good = spawnSync(process.execPath, [script, "good.ts"], { cwd: dir, encoding: "utf8" });
  assert.equal(good.status, 0, good.stderr);
});

test("the whole repository passes (the same check CI runs)", () => {
  const r = spawnSync(process.execPath, [script], { cwd: root, encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
});
