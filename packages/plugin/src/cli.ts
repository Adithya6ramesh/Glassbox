#!/usr/bin/env node
// glassbox: the CLI. Read-only: status, tail, doctor, version, help. Everything else changes
// protection and goes through the second lock (human.ts); the engine denies it to the agent.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline/promises";
import { fileURLToPath } from "node:url";
import { doctorCommand, hardenedCommand, installCommand, loginCommand, logoutCommand, modeCommand, statusCommand, tailCommand, uninstallCommand, type Deps } from "./commands.js";
import { readAncestors } from "./process-tree.js";
import { confirmSettingsCommand, restoreSettingsCommand, type CliCtx } from "./settings-commands.js";

const PROMPT_TIMEOUT_MS = 120_000;
const pluginDir = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const pkg = JSON.parse(fs.readFileSync(path.join(pluginDir, "package.json"), "utf8")) as { version: string };
const platform = process.platform === "win32" ? "win32" : process.platform === "darwin" ? "darwin" : "linux";

const USAGE = `glassbox ${pkg.version}

  glassbox install [--hardened]     install the plugin for Claude Code (--hardened: managed-settings steps)
  glassbox confirm-settings         review and approve settings changes (ends strict mode)
  glassbox restore-settings [file]  put back the last approved version of a settings file
  glassbox status                   what Glassbox is doing on this computer
  glassbox tail [-n 30]             recent activity, from local records
  glassbox doctor [--fix]           check (and fix) the installation
  glassbox mode autopilot|balanced|strict
  glassbox login [--server URL]     connect this computer to your Glassbox account
  glassbox logout                   disconnect it
  glassbox uninstall
`;

async function prompt(text: string): Promise<string | null> {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
  try {
    return await rl.question(text, { signal: AbortSignal.timeout(PROMPT_TIMEOUT_MS) });
  } catch {
    return null;
  } finally {
    rl.close();
  }
}

function claude(args: string[]): { status: number; stdout: string; stderr: string } {
  // On Windows `claude` may be a .cmd shim, which needs a shell; refuse arguments it would expand.
  if (platform === "win32" && args.some((a) => /["%^&|<>]/.test(a))) return { status: 1, stdout: "", stderr: "an argument contains a character cmd.exe would interpret" };
  const r = platform === "win32"
    ? spawnSync(`claude ${args.map((a) => `"${a}"`).join(" ")}`, { shell: true, encoding: "utf8", timeout: 120_000, windowsHide: true })
    : spawnSync("claude", args, { encoding: "utf8", timeout: 120_000 });
  return { status: r.status ?? 1, stdout: r.stdout ?? "", stderr: r.stderr ?? (r.error ? String(r.error.message) : "") };
}

const homeDir = os.homedir();
const ctx: CliCtx = {
  hook: { homeDir, glassboxHome: path.join(homeDir, ".glassbox"), platform, claudeConfigDir: process.env["CLAUDE_CONFIG_DIR"] || undefined },
  projectRoot: process.cwd(),
  procEnv: process.env,
  stdinIsTTY: process.stdin.isTTY === true,
  stdoutIsTTY: process.stdout.isTTY === true,
  ancestors: () => readAncestors(),
  write: (s) => { process.stdout.write(s); },
  prompt,
};
const deps: Deps = {
  claude, fetch, sleep: (ms) => new Promise((r) => setTimeout(r, ms)), now: () => Date.now(),
  pluginDir, deviceName: os.hostname(), pluginVersion: pkg.version,
};

async function main(argv: string[]): Promise<number> {
  const [sub = "help", ...rest] = argv;
  const flag = (f: string) => rest.includes(f);
  const value = (f: string) => { const i = rest.indexOf(f); return i >= 0 ? rest[i + 1] : undefined; };
  switch (sub) {
    case "install": return flag("--hardened") ? hardenedCommand(ctx, deps) : installCommand(ctx, deps);
    case "uninstall": return uninstallCommand(ctx, deps);
    case "confirm-settings": return confirmSettingsCommand(ctx);
    case "restore-settings": return restoreSettingsCommand(ctx, rest.find((a) => !a.startsWith("-")));
    case "status": return statusCommand(ctx);
    case "tail": return tailCommand(ctx, Math.min(500, Math.max(1, Number(value("-n") ?? 30) || 30)));
    case "doctor": return doctorCommand(ctx, deps, flag("--fix"));
    case "mode": return modeCommand(ctx, rest[0] ?? "");
    case "login": return loginCommand(ctx, deps, value("--server"));
    case "logout": return logoutCommand(ctx, deps);
    case "version": case "--version": case "-v": case "-V": process.stdout.write(`${pkg.version}\n`); return 0;
    case "help": case "--help": case "-h": process.stdout.write(USAGE); return 0;
    default: process.stdout.write(USAGE); return 2;
  }
}

main(process.argv.slice(2)).then((code) => process.exit(code), (e: unknown) => {
  process.stderr.write(`glassbox: ${e instanceof Error ? e.message : String(e)}\n`);
  process.exit(1);
});
