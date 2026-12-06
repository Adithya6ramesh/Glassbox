import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

// GLASSBOX_HOOK_TARGET=bundle runs the whole suite against the built bundle (CI and the release
// workflow): every test's import of ../src/index.js resolves to dist/bundle-lib/index.mjs, and
// main.test.ts starts dist/bundle/main.mjs. Build it first: pnpm --filter @glassbox-ai/hook run bundle.
const bundle = process.env["GLASSBOX_HOOK_TARGET"] === "bundle";
// GLASSBOX_HOOK_RULES=saved runs the whole suite again with a saved, signed copy of the baseline in
// every test home (test/helpers.ts): the decisions must be the same with and without saved rules.
const saved = process.env["GLASSBOX_HOOK_RULES"] === "saved";
const name = `hook${bundle || saved ? ` (${[bundle ? "bundle" : "", saved ? "saved rules" : ""].filter(Boolean).join(", ")})` : ""}`;

export default defineConfig({
  resolve: {
    alias: bundle ? [{ find: /^\.\.\/src\/index\.js$/, replacement: fileURLToPath(new URL("./dist/bundle-lib/index.mjs", import.meta.url)) }] : [],
  },
  test: {
    name,
    include: ["test/**/*.test.ts"],
    exclude: saved ? ["test/rules-cache.test.ts", "**/node_modules/**"] : ["**/node_modules/**"],
    setupFiles: ["../../vitest.seed.ts"],
    // main.test.ts starts real hook processes.
    testTimeout: 20_000,
  },
});
