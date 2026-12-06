import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

// GLASSBOX_HOOK_TARGET=bundle runs the whole suite against the built bundle (CI and the release
// workflow): every test's import of ../src/index.js resolves to dist/bundle-lib/index.mjs, and
// main.test.ts starts dist/bundle/main.mjs. Build it first: pnpm --filter @glassbox-ai/hook run bundle.
const bundle = process.env["GLASSBOX_HOOK_TARGET"] === "bundle";
// GLASSBOX_HOOK_RULES=saved runs the whole suite again with a saved, signed copy of the baseline in
// every test home (test/helpers.ts): the decisions must be the same with and without saved rules.
const saved = process.env["GLASSBOX_HOOK_RULES"] === "saved";
// GLASSBOX_HOOK_COMPARE=1 runs only the timing comparisons (test/**/*.compare.ts, RT-HOOK-26): their
// own non-gating CI job in hook-timing.yml. Every other run leaves them out (owner decision
// 2026-12-06): deterministic checks gate, timing comparisons are reported.
const compare = process.env["GLASSBOX_HOOK_COMPARE"] === "1";
// Not with saved rules (owner decision 2026-12-06).
if (compare && saved) throw new Error("GLASSBOX_HOOK_COMPARE=1 doesn't run with GLASSBOX_HOOK_RULES=saved");
const name = compare
  ? `hook (timing comparison${bundle ? ", bundle" : ""})`
  : `hook${bundle || saved ? ` (${[bundle ? "bundle" : "", saved ? "saved rules" : ""].filter(Boolean).join(", ")})` : ""}`;

export default defineConfig({
  resolve: {
    alias: bundle ? [{ find: /^\.\.\/src\/index\.js$/, replacement: fileURLToPath(new URL("./dist/bundle-lib/index.mjs", import.meta.url)) }] : [],
  },
  test: {
    name,
    include: compare ? ["test/**/*.compare.ts"] : ["test/**/*.test.ts"],
    exclude: saved ? ["test/rules-cache.test.ts", "**/node_modules/**"] : ["**/node_modules/**"],
    setupFiles: ["../../vitest.seed.ts"],
    // main.test.ts starts real hook processes.
    testTimeout: 20_000,
  },
});
