// Packaging the plugin (build only, never published from here): scripts/package.mjs stages the npm
// package from the three bundles, with a clean manifest and SHA256SUMS over every shipped file.
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const SCRIPT = fileURLToPath(new URL("../scripts/package.mjs", import.meta.url));
const PLUGIN = fileURLToPath(new URL("..", import.meta.url));

function bundles(extra: (dir: string) => void = () => undefined) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "gbx-bundles-"));
  for (const n of ["hook.mjs", "uploader.mjs", "cli.mjs"]) fs.writeFileSync(path.join(dir, n), `// ${n}\n`);
  extra(dir);
  return dir;
}
function pack(bundleDir: string) {
  const out = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "gbx-pack-")), "pack");
  const r = spawnSync(process.execPath, [SCRIPT, "--bundles", bundleDir, "--out", out], { cwd: PLUGIN, encoding: "utf8" });
  return { out, ...r };
}
const files = (dir: string): string[] =>
  fs.readdirSync(dir, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => path.relative(dir, path.join(e.parentPath, e.name)).split(path.sep).join("/")).sort();

describe("plugin package", () => {
  it("stages exactly the plugin files and the three bundles", () => {
    const r = pack(bundles());
    expect(r.status, r.stderr).toBe(0);
    expect(files(r.out)).toEqual([
      ".claude-plugin/marketplace.json", ".claude-plugin/plugin.json", "LICENSE", "README.md", "SHA256SUMS",
      "bundle/cli.mjs", "bundle/hook.mjs", "bundle/uploader.mjs", "hooks/hooks.json", "package.json",
    ]);
  });

  it("RT-PKG-1: the manifest has no dependencies and no install scripts; the CLI is the bundle", () => {
    const r = pack(bundles());
    const m = JSON.parse(fs.readFileSync(path.join(r.out, "package.json"), "utf8")) as Record<string, unknown>;
    expect(m["name"]).toBe("@glassbox-ai/plugin");
    expect(m["private"]).toBeUndefined();
    expect(m["dependencies"]).toBeUndefined();
    expect(m["devDependencies"]).toBeUndefined();
    expect(m["scripts"]).toBeUndefined();
    expect(m["bin"]).toEqual({ glassbox: "bundle/cli.mjs" });
    const src = JSON.parse(fs.readFileSync(path.join(PLUGIN, "package.json"), "utf8")) as { version: string };
    expect(m["version"]).toBe(src.version);
  });

  it("RT-PKG-2: SHA256SUMS covers every shipped file (except itself), with correct hashes and no '..'", () => {
    const r = pack(bundles());
    const lines = fs.readFileSync(path.join(r.out, "SHA256SUMS"), "utf8").trim().split("\n");
    const listed = lines.map((l) => { const [h, f] = l.split(/ {2}/); return { h, f: f ?? "" }; });
    expect(listed.map((x) => x.f).sort()).toEqual(files(r.out).filter((f) => f !== "SHA256SUMS"));
    for (const { h, f } of listed) {
      expect(f).not.toMatch(/(^|\/)\.\.(\/|$)/);
      expect(crypto.createHash("sha256").update(fs.readFileSync(path.join(r.out, f))).digest("hex"), f).toBe(h);
    }
  });

  it("RT-PKG-3: a missing bundle fails the build; extra files next to the bundles aren't shipped", () => {
    const missing = bundles((d) => fs.rmSync(path.join(d, "uploader.mjs")));
    expect(pack(missing).status).not.toBe(0);
    const extra = pack(bundles((d) => fs.writeFileSync(path.join(d, "evil.mjs"), "x")));
    expect(extra.status).toBe(0);
    expect(files(extra.out)).not.toContain("bundle/evil.mjs");
  });

  it.runIf(process.platform !== "win32")("RT-PKG-4: a bundle that is a link is refused (the package could ship a file from elsewhere)", () => {
    const d = bundles((dir) => { fs.rmSync(path.join(dir, "cli.mjs")); fs.symlinkSync("/etc/hostname", path.join(dir, "cli.mjs")); });
    expect(pack(d).status).not.toBe(0);
  });

  it("the hooks.json shipped points at the shipped bundles", () => {
    const r = pack(bundles());
    const hooks = fs.readFileSync(path.join(r.out, "hooks", "hooks.json"), "utf8");
    for (const m of hooks.matchAll(/\$\{CLAUDE_PLUGIN_ROOT\}\/([^"\\]+)/g)) expect(fs.existsSync(path.join(r.out, m[1]!)), m[1]).toBe(true);
  });
});
