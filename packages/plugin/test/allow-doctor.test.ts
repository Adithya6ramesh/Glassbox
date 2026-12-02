// glassbox allow --last [--session], doctor's hook health check (a crashing hook blocks even Read
// with the `*` matcher), and "no full paths in any message".
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { runHook, type HookEnv } from "@glassbox-ai/hook";
import { allowCommand, doctorCommand, hardenedCommand, hookHealth, statusCommand, type Deps } from "../src/commands.js";
import { shortPath } from "../src/display.js";
import { confirmSettingsCommand, restoreSettingsCommand, type CliCtx } from "../src/settings-commands.js";

const SID = "00000000-0000-4000-8000-0000000000e1";
const plat = (): "win32" | "darwin" | "linux" => (process.platform === "win32" ? "win32" : process.platform === "darwin" ? "darwin" : "linux");

function setup() {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "gbx-allow-")));
  const homeDir = path.join(root, "home");
  const project = path.join(homeDir, "proj");
  fs.mkdirSync(project, { recursive: true });
  const hook: HookEnv = { homeDir, glassboxHome: path.join(homeDir, ".glassbox"), platform: plat(), managedSettingsPaths: [] };
  const call = (command: string, session = SID) => {
    const id = `toolu_${Math.random().toString(36).slice(2, 14)}`;
    const base = { session_id: session, transcript_path: "", cwd: project, tool_name: "Bash", tool_input: { command, description: "t" }, tool_use_id: id };
    const r = runHook("pre", JSON.stringify({ ...base, hook_event_name: "PreToolUse" }), hook);
    const d = r.stdout ? (JSON.parse(r.stdout) as { hookSpecificOutput?: { permissionDecision?: string } }).hookSpecificOutput?.permissionDecision : undefined;
    if (d === "ask") runHook("post", JSON.stringify({ ...base, hook_event_name: "PostToolUse", tool_response: { stdout: "", stderr: "", interrupted: false }, duration_ms: 1 }), hook);
    return d;
  };
  const start = (session = SID) => runHook("session-start", JSON.stringify({ session_id: session, transcript_path: "", cwd: project, hook_event_name: "SessionStart", source: "startup", model: "x" }), hook);
  fs.mkdirSync(hook.glassboxHome, { recursive: true });
  fs.writeFileSync(path.join(hook.glassboxHome, "config.json"), JSON.stringify({ mode: "strict" }));
  return { root, homeDir, project, hook, call, start };
}

function ctx(s: ReturnType<typeof setup>, over: Partial<CliCtx> & { typed?: (string | null)[] } = {}): CliCtx & { out: string } {
  const typed = [...(over.typed ?? ["K7MQ2X"])];
  const c = {
    hook: s.hook, projectRoot: s.project, procEnv: {}, stdinIsTTY: true, stdoutIsTTY: true, ancestors: () => [], randomCode: () => "K7MQ2X", out: "",
    write: (t: string) => { c.out += t; },
    prompt: async (t: string) => { c.out += t; return typed.length ? (typed.shift() ?? null) : null; },
    ...over,
  };
  return c;
}
const now = { now: () => Date.now() };
const CURL = "curl -s https://example.com";

describe("glassbox allow --last", () => {
  it("remembers the last approved action for this project: Glassbox stops asking about it here", async () => {
    const s = setup();
    s.start();
    expect(s.call(CURL)).toBe("ask"); // asked, approved, ran
    const c = ctx(s);
    expect(await allowCommand(c, now, false)).toBe(0);
    expect(c.out).toMatch(/The last action you approved: Bash curl -s, in project proj/);
    expect(c.out).toMatch(/won't ask about actions like this in project proj again/);
    expect(s.call(CURL)).toBeUndefined();
    const rules = JSON.parse(fs.readFileSync(path.join(s.hook.glassboxHome, "remembered.json"), "utf8")) as { actionTag: string }[];
    expect(rules.map((r) => r.actionTag)).toContain("net.egress");
  });

  it("--session: only for that session; another session still asks; the grant ends with the session", async () => {
    const s = setup();
    s.start();
    expect(s.call(CURL)).toBe("ask");
    expect(await allowCommand(ctx(s), now, true)).toBe(0);
    expect(s.call(CURL)).toBeUndefined();
    const other = "00000000-0000-4000-8000-0000000000e2";
    s.start(other);
    expect(s.call(CURL, other)).toBe("ask");
    runHook("session-end", JSON.stringify({ session_id: SID, transcript_path: "", cwd: s.project, hook_event_name: "SessionEnd", reason: "other" }), s.hook);
    expect(s.call(CURL)).toBe("ask");
  });

  it("RT-CLI-28: allow needs the confirmation step; without it nothing is remembered", async () => {
    const s = setup();
    s.start();
    s.call(CURL);
    for (const over of [{ stdinIsTTY: false }, { procEnv: { CLAUDECODE: "1" } }, { typed: [null] }]) {
      expect(await allowCommand(ctx(s, over), now, false)).toBe(1);
    }
    expect(fs.existsSync(path.join(s.hook.glassboxHome, "remembered.json"))).toBe(false);
    expect(s.call(CURL)).toBe("ask");
  });

  it("RT-CLI-29: the riskiest kinds of action are never remembered (hard floor)", async () => {
    const s = setup();
    s.start();
    expect(s.call("git push --force origin main")).toBe("ask");
    const c = ctx(s);
    await allowCommand(c, now, false);
    const rules = fs.existsSync(path.join(s.hook.glassboxHome, "remembered.json")) ? (JSON.parse(fs.readFileSync(path.join(s.hook.glassboxHome, "remembered.json"), "utf8")) as { actionTag: string }[]) : [];
    expect(rules.map((r) => r.actionTag)).not.toContain("vcs.force-push");
    expect(s.call("git push --force origin main")).toBe("ask");
  });

  it("nothing approved yet: says so", async () => {
    const s = setup();
    const c = ctx(s);
    expect(await allowCommand(c, now, false)).toBe(0);
    expect(c.out).toMatch(/no recent action you approved/);
  });
});

describe("doctor: is the Glassbox check (hook) working?", () => {
  const realNode: Deps["node"] = (args, input, timeoutMs) => {
    const r = spawnSync(process.execPath, args, { input, encoding: "utf8", timeout: timeoutMs });
    const timedOut = (r.error as NodeJS.ErrnoException | undefined)?.code === "ETIMEDOUT";
    return { status: timedOut ? null : r.status, stdout: r.stdout ?? "", timedOut };
  };
  const withBundle = (body: string | null) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "gbx-plugin-"));
    if (body !== null) { fs.mkdirSync(path.join(dir, "bundle")); fs.writeFileSync(path.join(dir, "bundle", "hook.mjs"), body); }
    return { pluginDir: dir, node: realNode } as unknown as Deps;
  };

  it("RT-CLI-30: crashing, missing, too slow or nonsense output are all reported, each plainly", () => {
    expect(hookHealth(withBundle("process.stdin.resume(); process.stdin.on('end', () => process.exit(0));"))).toBe("ok");
    expect(hookHealth(withBundle(`process.stdin.resume(); process.stdin.on('end', () => { process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: "x" } })); });`))).toBe("ok");
    expect(hookHealth(withBundle("throw new Error('boom')"))).toBe("crash");
    expect(hookHealth(withBundle(null))).toBe("missing");
    expect(hookHealth(withBundle("process.stdout.write('{not json')"))).toBe("output");
    expect(hookHealth(withBundle("setInterval(() => {}, 1000)"))).toBe("slow");
  }, 60_000);

  it("a broken hook says that Claude Code blocks every action, even reading files, and what to run", async () => {
    const s = setup();
    const base = withBundle("throw new Error('boom')");
    const d: Deps = {
      ...base,
      claude: (args) => (args[0] === "--version" ? { status: 0, stdout: "2.1.332 (Claude Code)", stderr: "" } : { status: 0, stdout: JSON.stringify([{ id: "glassbox@glassbox-ai", enabled: true }]), stderr: "" }),
      node: (args, input, t) => (args[0] === "--version" ? { status: 0, stdout: "v24.11.0", timedOut: false } : base.node(args, input, t)),
      fetch, sleep: async () => undefined, now: () => 0, deviceName: "x", pluginVersion: "0.0.0",
    };
    const c = ctx(s);
    expect(await doctorCommand(c, d, false)).toBe(1);
    expect(c.out).toMatch(/!!\s+Glassbox check: didn't work when tested \(it stopped with an error\)\. While it's broken, Claude Code blocks every action, even reading files\. Run:\s+glassbox install/);
  }, 60_000);

  it("Node.js missing or too old on the PATH the hooks use is reported", async () => {
    const s = setup();
    const d = {
      ...withBundle("process.stdin.resume(); process.stdin.on('end', () => process.exit(0));"),
      claude: () => ({ status: 0, stdout: "2.1.332", stderr: "" }),
      node: (args: string[]) => (args[0] === "--version" ? { status: 0, stdout: "v18.0.0", timedOut: false } : { status: 0, stdout: "", timedOut: false }),
    } as unknown as Deps;
    const c = ctx(s);
    await doctorCommand(c, d, false);
    expect(c.out).toMatch(/!!\s+Node\.js: Node\.js 24\.11\.0 or newer wasn't found/);
  });
});

describe("shortPath: file names in messages", () => {
  it("project files → ./…, home files → ~/…, anything else → …/name; never a full path", () => {
    const home = path.join(os.tmpdir(), "u-home");
    const proj = path.join(home, "work", "proj");
    expect(shortPath(path.join(proj, ".claude", "settings.local.json"), home, proj)).toBe("./.claude/settings.local.json");
    expect(shortPath(path.join(home, ".claude", "settings.json"), home, proj)).toBe("~/.claude/settings.json");
    expect(shortPath(path.join(os.tmpdir(), "elsewhere", "managed-settings.json"), home, proj)).toBe("…/managed-settings.json");
    // A folder whose name starts like the home folder isn't inside it.
    expect(shortPath(path.join(`${home}-evil`, "x.json"), home, proj)).toBe("…/x.json");
  });
});

describe("RT-CLI-31: no message shows a full path (home folder, project folder, temp folder)", () => {
  it("across the commands that print file names", async () => {
    const s = setup();
    const local = path.join(s.project, ".claude", "settings.local.json");
    fs.mkdirSync(path.dirname(local), { recursive: true });
    fs.writeFileSync(local, JSON.stringify({ model: "a" }));
    s.start();
    fs.writeFileSync(local, JSON.stringify({ model: "a", apiKeyHelper: "/k" }));
    s.call("ls");
    const outs: string[] = [];
    for (const run of [
      async (c: CliCtx) => confirmSettingsCommand(c),
      async (c: CliCtx) => restoreSettingsCommand(c),
      async (c: CliCtx) => restoreSettingsCommand(c, "no-such-file.json"),
      async (c: CliCtx) => statusCommand(c),
      async (c: CliCtx) => hardenedCommand(c),
    ]) {
      const c = ctx(s, { typed: [null] });
      await run(c);
      outs.push(c.out);
    }
    const all = outs.join("\n");
    expect(all).toContain("./.claude/settings.local.json");
    for (const p of [s.root, s.homeDir, s.project, os.tmpdir()]) expect(all, p).not.toContain(p);
    expect(all).not.toMatch(/[A-Za-z]:[\\/]Users[\\/]/);
  });
});
