// Smoke test of a staged plugin package (CI, Linux and Windows): SHA256SUMS matches, the CLI
// starts, the hook allows a harmless Read and denies an edit of Claude Code's settings, and the
// uploader kick exits quietly. Usage: node scripts/smoke.mjs <pack dir>
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const pack = path.resolve(process.argv[2] ?? "pack");
const fail = (msg) => { console.error(`smoke: ${msg}`); process.exit(1); };
const node = (args, input = "") => spawnSync(process.execPath, args, { input, encoding: "utf8", timeout: 30_000, cwd: pack });

for (const line of fs.readFileSync(path.join(pack, "SHA256SUMS"), "utf8").trim().split("\n")) {
  const [hash, file] = line.split("  ");
  const actual = crypto.createHash("sha256").update(fs.readFileSync(path.join(pack, file))).digest("hex");
  if (actual !== hash) fail(`SHA256SUMS mismatch: ${file}`);
}
const version = node([path.join("bundle", "cli.mjs"), "--version"]);
if (version.status !== 0 || !/^\d+\.\d+\.\d+/.test(version.stdout)) fail("the CLI didn't start");
const expected = JSON.parse(fs.readFileSync(path.join(pack, "package.json"), "utf8")).version;
if (version.stdout.trim() !== expected) fail(`the CLI says ${version.stdout.trim()}, the package is ${expected}`);
const help = node([path.join("bundle", "cli.mjs"), "--help"]);
if (help.status !== 0 || help.stdout.split("\n")[0] !== `glassbox ${expected}`) fail("help doesn't show the package version");

const home = fs.mkdtempSync(path.join(os.tmpdir(), "gbx-smoke-"));
const call = (tool_name, tool_input) => node([path.join("bundle", "hook.mjs"), "pre", "--home", home], JSON.stringify({
  session_id: "00000000-0000-4000-8000-0000000000f1", transcript_path: "", cwd: home, hook_event_name: "PreToolUse", tool_name, tool_input, tool_use_id: "toolu_smoke",
}));
const read = call("Read", { file_path: path.join(home, "x.txt") });
if (read.status !== 0 || read.stdout !== "") fail(`the hook didn't allow a Read (exit ${read.status})`);
const write = call("Write", { file_path: path.join(home, ".claude", "settings.json"), content: "{}" });
if (write.status !== 0 || !write.stdout.includes('"permissionDecision":"deny"')) fail("the hook didn't deny a settings edit");
const kick = node([path.join("bundle", "uploader.mjs"), "kick", "--home", home], "{}");
if (kick.status !== 0 || kick.stdout !== "") fail("the uploader kick wasn't quiet");
fs.rmSync(home, { recursive: true, force: true });
console.log("smoke: ok");
