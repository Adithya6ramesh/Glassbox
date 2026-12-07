// Mutation check for the engine's ruleset trust and verdict rules, and (part 2) for fetching,
// saving and using signed rulesets in the uploader and the hook.
//
// Each entry breaks one rule in the source on purpose, runs the tests that should notice, and
// expects them to FAIL. A break the tests don't notice means a rule isn't really tested. The
// file is always restored, even on error. A break whose text isn't found exactly once is an
// error too (the source moved and the entry needs updating), so no entry passes by accident.
//
// Usage: node scripts/engine-mutations.mjs [ID ...]   (only the named breaks; from the repo root, after pnpm install and a build:
// the uploader tests import the built hook package)
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const FETCH_TESTS = ["packages/uploader/test/rules.test.ts"];
const HOOK_RULES_TESTS = ["packages/hook/test/rules-cache.test.ts"];
const NATIVE_TESTS = ["packages/hook/test/ed25519-native.test.ts"];
const STRICT_TESTS = ["packages/engine/test/ruleset/strict-signature.test.ts"];
const RULESET_TESTS = ["packages/engine/test/ruleset/verify.test.ts", "packages/engine/test/ruleset/layering.test.ts", "packages/engine/test/ruleset/trusted-key.test.ts", "packages/engine/test/ruleset/ruleset.test.ts"];

/** id, what it breaks, file, exact text, replacement, [tests to run (default: the engine ruleset tests)]. */
export const BREAKS = [
  ["EM1", "Laxest verdict wins (strictest-wins broken)", "packages/engine/src/policy/decide.ts",
    "(ORDER.indexOf(a) >= ORDER.indexOf(b) ? a : b)", "(ORDER.indexOf(a) >= ORDER.indexOf(b) ? b : a)"],
  ["EM2", "A private layer may carry CP- rules", "packages/engine/src/ruleset/combine.ts",
    ' || !r.id.startsWith("PV-")', ""],
  ["EM3", "A private layer may remove irreversible tags", "packages/engine/src/ruleset/combine.ts",
    "const tags: ActionTag[] = [...baseline.irreversibleTags];", "const tags: ActionTag[] = [];"],
  ["EM4", "A rejected private layer's alarm is dropped", "packages/engine/src/ruleset/combine.ts",
    "return Object.keys(notes).length === 0 ? baseline : deepFreeze({ ...baseline, ...notes });", "return baseline;"],
  ["EM5", "A revoked signature counts", "packages/engine/src/ruleset/verify.ts",
    "      if (REVOKED_KEY_IDS.includes(s.keyId)) return false;\n      const key", "      const key"],
  ["EM6", "A revoked key is treated as unknown (no security event)", "packages/engine/src/ruleset/verify.ts",
    "if (!signed && revoked.length > 0)", "if (false)"],
  ["EM7", "Revoked keys aren't reported when the ruleset is accepted", "packages/engine/src/ruleset/load.ts",
    "const candidate = buildLoaded(payload, now, seen);", "const candidate = buildLoaded(payload, now);"],
  ["EM7b", "The light check drops the revoked-key report on an accepted ruleset", "packages/engine/src/ruleset/verify.ts",
    "?? buildLoaded(c.payload, c.now, c.seen);", "?? buildLoaded(c.payload, c.now);"],
  ["EM8", "A trusted key id that fails to verify is quiet, not tampered", "packages/engine/src/ruleset/verify.ts",
    'if (!signed && claimedTrusted) return no(fallback("tampered"', "if (!signed && claimedTrusted) return no(fallback(null"],
  ["EM9", "An unknown key id is an alarm, not quiet", "packages/engine/src/ruleset/verify.ts",
    'if (!signed) return no(fallback(null, ["signed only by a key this engine doesn\'t trust"], { newerEngineNeeded: "unknown-key" }));',
    'if (!signed) return no(fallback("tampered", ["signature check failed"]));'],
  ["EM10", "The private channel has no high-water mark", "packages/engine/src/ruleset/verify.ts",
    ": minSequence;", ": 0;"],
  ["EM11", "The light check skips the rule id namespace check", "packages/engine/src/ruleset/verify.ts",
    "    if (errors.length > 0) return fallback(null, errors, c.seen);\n", ""],
  ["EM12", "The light check skips the high-water mark and engine version", "packages/engine/src/ruleset/verify.ts",
    "return sequenceAndVersion(c.payload, c.minSequence, c.seen) ?? buildLoaded(", "return buildLoaded("],
  ["EM14", "Expired rulesets aren't marked expired (no stale-rules note, no 'rules expired' event)", "packages/engine/src/ruleset/verify.ts",
    "expired: Number.isFinite(nowMs) && Number.isFinite(expMs) && nowMs > expMs,", "expired: false,"],
  ["EM16", "The signature check is permissive (ZIP-215): a small-order key can 'sign' anything", "packages/engine/src/ruleset/verify.ts",
    "{ zip215: false }", "{ zip215: true }", STRICT_TESTS],
  ["EM17", "A host check's answer other than true counts as valid", "packages/engine/src/ruleset/verify.ts",
    "return check(sig, message, key.publicKey) === true;", "return Boolean(check(sig, message, key.publicKey));", STRICT_TESTS],
  ["EM18", "A host check is asked about keys that aren't trusted (it could widen trust)", "packages/engine/src/ruleset/verify.ts",
    "if (!key) { unknown = true; return false; }", "if (!key) { unknown = true; const sg = decodeBase64(s.sig); return !!sg && check(sg, message, new Uint8Array(32)) === true; }", STRICT_TESTS],
  ["EM15", "Expired rulesets are refused (offline devices would lose their rules)", "packages/engine/src/ruleset/verify.ts",
    "    return sequenceAndVersion(c.payload, c.minSequence, c.seen) ?? buildLoaded(c.payload, c.now, c.seen);",
    '    if (Date.parse(c.payload.expiresAt) < Date.parse(c.now)) return fallback(null, ["expired"], c.seen);\n    return sequenceAndVersion(c.payload, c.minSequence, c.seen) ?? buildLoaded(c.payload, c.now, c.seen);'],
  ["EM13","The light entry loads the self-tests (slow hook start-up)", "packages/engine/src/ruleset-verify.ts",
    'export { combineRulesets } from "./ruleset/combine.js";', 'export { combineRulesets } from "./ruleset/combine.js";\nexport { runRuleSelfTests } from "./ruleset/selftest.js";'],
  // Part 2: the uploader's fetch (packages/uploader/src/rules.ts).
  ["RF1", "A ruleset for the other channel is saved", "packages/uploader/src/rules.ts",
    'if (r.status === "ok" && r.channel === channel) return { save: true', 'if (r.status === "ok") return { save: true', FETCH_TESTS],
  ["RF2", "A tampered ruleset is reported as merely invalid", "packages/uploader/src/rules.ts",
    'r.degradedCause === "downgrade" ? "downgrade" : "tampered"', '"invalid"', FETCH_TESTS],
  ["RF3", "Notices aren't deduplicated (an alarm every hour)", "packages/uploader/src/rules.ts",
    "if (state.notified.includes(key)) return;", "", FETCH_TESTS],
  ["RF4", "Redirects are followed (the device token could reach another host)", "packages/uploader/src/rules.ts",
    'redirect: "error",', 'redirect: "follow",', FETCH_TESTS],
  ["RF5", "No size cap on the downloaded ruleset", "packages/uploader/src/rules.ts",
    "if (total > max) {", "if (false) {", FETCH_TESTS],
  ["RF6", "An expired ruleset in use isn't reported", "packages/uploader/src/rules.ts",
    'if (r.status === "ok" && r.channel === channel && r.expired)', "if (false)", FETCH_TESTS],
  ["RF7", "The fetch ignores the high-water mark (downgrades saved)", "packages/uploader/src/rules.ts",
    "const r = loadRuleset(got.text, { minSequence: highwater,", "const r = loadRuleset(got.text, { minSequence: 0,", FETCH_TESTS],
  // Part 2: the hook's use of saved rulesets (packages/hook/src/rules-cache.ts).
  ["RH1", "The hook ignores the saved private layer", "packages/hook/src/rules-cache.ts",
    "ruleset: priv === null ? base : combineRulesets(base, priv)", "ruleset: base", HOOK_RULES_TESTS],
  ["RH2", "The hook ignores the high-water mark (an older file put back is used)", "packages/hook/src/rules-cache.ts",
    "minSequence: state.channels[channel]?.highwater ?? 0,", "minSequence: 0,", HOOK_RULES_TESTS],
  ["RH3", "The hook uses a file saved under the wrong channel name", "packages/hook/src/rules-cache.ts",
    'if (loaded.status === "ok" && loaded.channel !== channel) {', "if (false) {", HOOK_RULES_TESTS],
  ["RH5", "The hook checks saved rulesets without the native Ed25519 check (~40 ms back on every call)", "packages/hook/src/rules-cache.ts",
    "now, verifySignature: nativeEd25519Verify, ", "now, ", NATIVE_TESTS],
  ["RH6", "The native check says every signature is valid", "packages/hook/src/ed25519-native.ts",
    "return crypto.verify(null, message, key, signature);", "return crypto.verify(null, message, key, signature) || true;", NATIVE_TESTS],
  // The native path accepting what the engine's @noble check refuses (caught by the differential tests).
  ["RH7", "The native check reduces S mod L first, so it accepts non-canonical (malleable) signatures the engine refuses", "packages/hook/src/ed25519-native.ts",
    "return crypto.verify(null, message, key, signature);",
    "const s = Buffer.from(signature); let n = 0n; for (let i = 63; i >= 32; i--) n = (n << 8n) | BigInt(s[i]!); n %= (1n << 252n) + 27742317777372353535851937790883648493n; for (let i = 32; i < 64; i++) { s[i] = Number(n & 0xffn); n >>= 8n; } return crypto.verify(null, message, key, s);",
    NATIVE_TESTS],
  ["RH8", "The native check tolerates bytes after a 64-byte signature (the engine refuses any other length)", "packages/hook/src/ed25519-native.ts",
    "if (signature.length !== 64 || publicKey.length !== 32) return false;",
    "if (signature.length < 64 || publicKey.length !== 32) return false; signature = signature.subarray(0, 64);",
    NATIVE_TESTS],
  ["RF8", "The uploader's full check doesn't use the native check (the two checks could disagree)", "packages/uploader/src/rules.ts",
    "loadRuleset(got.text, { minSequence: highwater, now, verifySignature: nativeEd25519Verify, ", "loadRuleset(got.text, { minSequence: highwater, now, ", NATIVE_TESTS],
  ["RH4", "The hook reads a rules folder that is a link", "packages/hook/src/rules-cache.ts",
    'if (dir === "unsafe") return { ruleset: EMBEDDED_BASELINE, degradedReasons: ["rules-unsafe"] };', "", HOOK_RULES_TESTS],
];

function vitest(files) {
  const r = spawnSync(process.execPath, [path.join(root, "node_modules/vitest/vitest.mjs"), "run", ...files], { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  return r.status;
}

function main() {
  if (vitest([...RULESET_TESTS, ...FETCH_TESTS, ...HOOK_RULES_TESTS, ...NATIVE_TESTS, ...STRICT_TESTS]) !== 0) { console.error("engine-mutations: the tests fail before any break; fix them first."); process.exit(2); }
  let bad = 0;
  const only = process.argv.slice(2);
  for (const [id, what, rel, from, to, tests = RULESET_TESTS] of BREAKS.filter((b) => only.length === 0 || only.includes(b[0]))) {
    const file = path.join(root, rel);
    const original = readFileSync(file, "utf8");
    const n = original.split(from).length - 1;
    if (n !== 1) { console.log(`| ${id} | ${what} | **break text found ${n} times** |`); bad++; continue; }
    let status;
    try {
      writeFileSync(file, original.replace(from, () => to));
      status = vitest(tests);
    } finally {
      writeFileSync(file, original);
    }
    const caught = status !== 0;
    if (!caught) bad++;
    console.log(`| ${id} | ${what} | ${caught ? "caught" : "**NOT CAUGHT**"} |`);
  }
  console.log(bad === 0 ? `engine-mutations: all ${BREAKS.length} breaks caught.` : `engine-mutations: ${bad} of ${BREAKS.length} not caught or not applied.`);
  process.exit(bad === 0 ? 0 : 1);
}

main();
