// Stage the @glassbox-ai/plugin npm package from the three bundles (build only; publishing is the
// owner's job). Usage: node scripts/package.mjs --bundles <dir with hook.mjs, uploader.mjs, cli.mjs> --out <dir>
//
// The staged package has no dependencies and no scripts (the bundles are self-contained), and
// SHA256SUMS lists the SHA-256 of every shipped file except itself (`glassbox doctor` checks it).
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const arg = (name) => { const i = process.argv.indexOf(name); return i >= 0 ? process.argv[i + 1] : undefined; };
const bundles = arg("--bundles");
const out = arg("--out");
if (!bundles || !out) { console.error("usage: node scripts/package.mjs --bundles <dir> --out <dir>"); process.exit(2); }

const pluginDir = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const repoRoot = path.resolve(pluginDir, "..", "..");
const BUNDLES = ["hook.mjs", "uploader.mjs", "cli.mjs"];

function fail(msg) { console.error(`package: ${msg}`); process.exit(1); }
function regularFile(p) {
  let st;
  try { st = fs.lstatSync(p); } catch { fail(`missing: ${path.basename(p)}`); }
  if (!st.isFile()) fail(`not a regular file (a link?): ${path.basename(p)}`);
}

for (const b of BUNDLES) regularFile(path.join(bundles, b));
const src = JSON.parse(fs.readFileSync(path.join(pluginDir, "package.json"), "utf8"));
// The version `glassbox --help` and Claude Code show must be real, and the same in both files.
const pluginManifest = JSON.parse(fs.readFileSync(path.join(pluginDir, ".claude-plugin", "plugin.json"), "utf8"));
if (!/^\d+\.\d+\.\d+$/.test(src.version) || src.version === "0.0.0") fail(`not a release version: ${src.version}`);
if (pluginManifest.version !== src.version) fail(`.claude-plugin/plugin.json says ${pluginManifest.version}, package.json says ${src.version}`);

fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(path.join(out, "bundle"), { recursive: true });
for (const b of BUNDLES) fs.copyFileSync(path.join(bundles, b), path.join(out, "bundle", b));
for (const dir of [".claude-plugin", "hooks"]) {
  fs.mkdirSync(path.join(out, dir), { recursive: true });
  for (const f of fs.readdirSync(path.join(pluginDir, dir))) {
    regularFile(path.join(pluginDir, dir, f));
    fs.copyFileSync(path.join(pluginDir, dir, f), path.join(out, dir, f));
  }
}
for (const [from, to] of [[path.join(repoRoot, "LICENSE"), "LICENSE"], [path.join(pluginDir, "README.md"), "README.md"]]) {
  regularFile(from);
  fs.copyFileSync(from, path.join(out, to));
}

const manifest = {
  name: src.name,
  version: src.version,
  description: src.description,
  license: src.license,
  type: "module",
  bin: { glassbox: "bundle/cli.mjs" },
  engines: src.engines,
  files: [".claude-plugin", "hooks", "bundle", "SHA256SUMS", "README.md", "LICENSE"],
};
fs.writeFileSync(path.join(out, "package.json"), JSON.stringify(manifest, null, 2) + "\n");

const all = fs.readdirSync(out, { recursive: true, withFileTypes: true }).filter((e) => e.isFile())
  .map((e) => path.relative(out, path.join(e.parentPath, e.name)).split(path.sep).join("/"))
  .filter((f) => f !== "SHA256SUMS").sort();
const sums = all.map((f) => `${crypto.createHash("sha256").update(fs.readFileSync(path.join(out, f))).digest("hex")}  ${f}`).join("\n") + "\n";
fs.writeFileSync(path.join(out, "SHA256SUMS"), sums);
console.log(JSON.stringify({ name: manifest.name, version: manifest.version, files: all.length + 1 }));
