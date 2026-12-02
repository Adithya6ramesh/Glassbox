// The three self-contained bundles that ship in the plugin package (built in CI only: rolldown's
// native binary is blocked by Application Control on the owner's machine). Only Node built-ins
// stay external. Then: node scripts/package.mjs --bundles dist-bundle --out pack
import { builtinModules } from "node:module";
import { defineConfig } from "rolldown";

const builtins = new Set([...builtinModules, ...builtinModules.map((m) => `node:${m}`)]);
const build = (name, input) => ({
  input: { [name]: input },
  platform: "node",
  external: (id) => builtins.has(id),
  output: { dir: "dist-bundle", format: "esm", entryFileNames: "[name].mjs", minify: true, sourcemap: false, codeSplitting: false },
});

export default defineConfig([
  build("hook", "../hook/dist/main.js"),
  build("uploader", "../uploader/dist/main.js"),
  build("cli", "dist/cli.js"),
]);
