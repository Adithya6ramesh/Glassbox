// Mutation check for the engine's ruleset trust and verdict rules.
//
// Each entry breaks one rule in the source on purpose, runs the tests that should notice, and
// expects them to FAIL. A break the tests don't notice means a rule isn't really tested. The
// file is always restored, even on error. A break whose text isn't found exactly once is an
// error too (the source moved and the entry needs updating), so no entry passes by accident.
//
// Usage: node scripts/engine-mutations.mjs        (from the repo root, after pnpm install)
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const RULESET_TESTS = ["packages/engine/test/ruleset/verify.test.ts", "packages/engine/test/ruleset/layering.test.ts", "packages/engine/test/ruleset/trusted-key.test.ts", "packages/engine/test/ruleset/ruleset.test.ts"];

/** id, what it breaks, file, exact text, replacement. */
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
  ["EM15", "Expired rulesets are refused (offline devices would lose their rules)", "packages/engine/src/ruleset/verify.ts",
    "    return sequenceAndVersion(c.payload, c.minSequence, c.seen) ?? buildLoaded(c.payload, c.now, c.seen);",
    '    if (Date.parse(c.payload.expiresAt) < Date.parse(c.now)) return fallback(null, ["expired"], c.seen);\n    return sequenceAndVersion(c.payload, c.minSequence, c.seen) ?? buildLoaded(c.payload, c.now, c.seen);'],
  ["EM13","The light entry loads the self-tests (slow hook start-up)", "packages/engine/src/ruleset-verify.ts",
    'export { combineRulesets } from "./ruleset/combine.js";', 'export { combineRulesets } from "./ruleset/combine.js";\nexport { runRuleSelfTests } from "./ruleset/selftest.js";'],
];

function vitest(files) {
  const r = spawnSync(process.execPath, [path.join(root, "node_modules/vitest/vitest.mjs"), "run", ...files], { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  return r.status;
}

function main() {
  if (vitest(RULESET_TESTS) !== 0) { console.error("engine-mutations: the tests fail before any break; fix them first."); process.exit(2); }
  let bad = 0;
  for (const [id, what, rel, from, to] of BREAKS) {
    const file = path.join(root, rel);
    const original = readFileSync(file, "utf8");
    const n = original.split(from).length - 1;
    if (n !== 1) { console.log(`| ${id} | ${what} | **break text found ${n} times** |`); bad++; continue; }
    let status;
    try {
      writeFileSync(file, original.replace(from, () => to));
      status = vitest(RULESET_TESTS);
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
