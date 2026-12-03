// The other glassbox commands (Phase 2 Step 3): install [--hardened], uninstall, login, logout,
// mode, status, tail, doctor [--fix]. Protection-changing ones go through the second lock.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import * as v from "valibot";
import { listSettingsReviews, readSettingsFile, settingsFiles, approveIfUnchanged, parseSettingsBytes, hasSettingsSnapshot } from "@glassbox-ai/hook";
import { isPlainRecord, PairPollResponse, PairStartResponse, ServerUrl, SpoolEvent, type PairStartRequest } from "@glassbox-ai/protocol";
import { checkOwnerOnly, makeOwnerOnly } from "./acl.js";
import { shown } from "./display.js";
import { confirmHuman } from "./human.js";
import { messages } from "./messages.js";
import { firstRunSummary, type CliCtx } from "./settings-commands.js";

export const PLUGIN_ID = "glassbox@glassbox-ai";
export const MARKETPLACE = "glassbox-ai";
export const MIN_CLAUDE_CODE = "2.1.295";

export interface Deps {
  /** Run the `claude` CLI with these arguments (no shell features). */
  claude: (args: string[]) => { status: number; stdout: string; stderr: string };
  fetch: typeof fetch;
  sleep: (ms: number) => Promise<void>;
  now: () => number;
  /** The installed plugin package folder (holds .claude-plugin/ and hooks/). */
  pluginDir: string;
  deviceName: string;
  pluginVersion: string;
}

const human = (c: CliCtx, cmd: string) => confirmHuman({ ...c, env: c.procEnv }, cmd);
const gb = (c: CliCtx, ...p: string[]) => path.join(c.hook.glassboxHome, ...p);

function readJsonFile(file: string): Record<string, unknown> {
  try {
    const v0: unknown = JSON.parse(fs.readFileSync(file, "utf8"));
    return isPlainRecord(v0) ? v0 : {};
  } catch {
    return {};
  }
}
function writeOwnerFile(file: string, text: string): void {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  fs.writeFileSync(tmp, text, { flag: "wx", mode: 0o600 });
  fs.renameSync(tmp, file);
}

/** "2.1.332 (Claude Code)" ≥ min? */
export function versionAtLeast(out: string, min: string): boolean {
  const m = /(\d+)\.(\d+)\.(\d+)/.exec(out);
  if (!m) return false;
  const a = [Number(m[1]), Number(m[2]), Number(m[3])];
  const b = min.split(".").map(Number);
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return (a[i] ?? 0) > (b[i] ?? 0);
  return true;
}

// ── install ────────────────────────────────────────────────────────────────────────────────

/** The user settings file Claude Code reads (CLAUDE_CONFIG_DIR respected). */
const userSettings = (c: CliCtx) => path.join(c.hook.claudeConfigDir ?? path.join(c.hook.homeDir, ".claude"), "settings.json");

/** The marketplace entry with auto-update off, as written to user (or managed) settings. */
export const marketplaceEntry = (dir: string) => ({ source: { source: "directory", path: dir }, autoUpdate: false });

export async function installCommand(c: CliCtx, d: Deps): Promise<number> {
  const ver = d.claude(["--version"]);
  if (ver.status !== 0 || !versionAtLeast(ver.stdout, MIN_CLAUDE_CODE)) { c.write(messages.installNeedsClaude(MIN_CLAUDE_CODE)); return 1; }

  // Show everything first, confirm once.
  c.write(messages.installPlan(shown(d.pluginDir, 300)));
  const settingsPath = userSettings(c);
  const before = (() => { try { return readSettingsFile(settingsPath); } catch { return null; } })();
  const files = settingsFiles(c.hook, c.projectRoot);
  const shownFiles = files.map((f) => ({ f, bytes: (() => { try { return readSettingsFile(f.path); } catch { return "unreadable" as const; } })() }));
  const summary = await firstRunSummary(c, "install", true);
  if (summary === "declined") return 1;
  if (summary === "nothing" && !(await human(c, "install")).ok) return 1;

  // 1. ~/.glassbox, owner-only.
  makeOwnerOnly(c.hook.glassboxHome, c.hook.platform);
  c.write(messages.installStep("Created ~/.glassbox, readable only by you."));
  // 2. The plugin, from this package's folder (read in place), at user scope.
  for (const args of [["plugin", "marketplace", "add", d.pluginDir, "--scope", "user"], ["plugin", "install", PLUGIN_ID, "--scope", "user"]]) {
    const r = d.claude(args);
    if (r.status !== 0) { c.write(messages.installFailed(`claude ${args.slice(0, 3).join(" ")} failed: ${shown(r.stderr || r.stdout, 300)}`)); return 1; }
  }
  c.write(messages.installStep("Installed the Glassbox plugin for Claude Code (all your projects)."));
  // 3. Auto-update off for the Glassbox marketplace (it wins over the /plugin toggle).
  const cur = (() => { try { const b = readSettingsFile(settingsPath); return b ? (parseSettingsBytes(b).ok ? (parseSettingsBytes(b) as { value: Record<string, unknown> }).value : null) : {}; } catch { return null; } })();
  if (cur === null) { c.write(messages.installFailed("your Claude Code user settings file can't be read as JSON")); return 1; }
  if (before) writeOwnerFile(gb(c, "backups", `settings.json.${new Date(d.now()).toISOString().replace(/[:.]/g, "-")}`), before.toString("utf8"));
  const markets = isPlainRecord(cur["extraKnownMarketplaces"]) ? cur["extraKnownMarketplaces"] : {};
  const next = { ...cur, extraKnownMarketplaces: { ...markets, [MARKETPLACE]: marketplaceEntry(d.pluginDir) } };
  const nextBytes = Buffer.from(JSON.stringify(next, null, 2) + "\n");
  fs.mkdirSync(path.dirname(settingsPath), { recursive: true });
  fs.writeFileSync(settingsPath, nextBytes);
  c.write(messages.autoUpdateOff());
  // 4. The first snapshot: what the user saw, plus exactly the two keys install added.
  for (const { f, bytes } of shownFiles) {
    if (bytes === "unreadable") continue;
    if (f.path === settingsPath) {
      const after = readSettingsFile(settingsPath);
      const expected: Record<string, unknown> = { ...(cur ?? {}), extraKnownMarketplaces: next.extraKnownMarketplaces };
      const got = after ? parseSettingsBytes(after) : { ok: false as const };
      const onlyOurs = got.ok && JSON.stringify(sortKeys({ ...got.value, enabledPlugins: undefined })) === JSON.stringify(sortKeys({ ...expected, enabledPlugins: undefined }))
        && isPlainRecord(got.value["enabledPlugins"]) && Object.entries(got.value["enabledPlugins"]).every(([k, val]) => k === PLUGIN_ID || (isPlainRecord(expected["enabledPlugins"]) && expected["enabledPlugins"][k] === val));
      if (onlyOurs && after) approveIfUnchanged(c.hook, settingsPath, after);
      else c.write(messages.installSettingsMoved());
    } else {
      approveIfUnchanged(c.hook, f.path, bytes);
    }
  }
  c.write(messages.installDone());
  c.write(messages.hardenedTip());
  return 0;
}

function sortKeys(x: unknown): unknown {
  if (Array.isArray(x)) return x.map(sortKeys);
  if (!isPlainRecord(x)) return x;
  const o: Record<string, unknown> = {};
  for (const k of Object.keys(x).sort()) if (x[k] !== undefined) o[k] = sortKeys(x[k]);
  return o;
}

// ── install --hardened: managed settings the user installs as administrator ────────────────

export const MANAGED_PLUGIN_DIR: Record<"win32" | "darwin" | "linux", string> = {
  win32: "C:\\Program Files\\ClaudeCode\\plugins\\glassbox",
  darwin: "/Library/Application Support/ClaudeCode/plugins/glassbox",
  linux: "/opt/glassbox/plugin",
};
export const MANAGED_DROPIN: Record<"win32" | "darwin" | "linux", string> = {
  win32: "C:\\Program Files\\ClaudeCode\\managed-settings.d\\50-glassbox.json",
  darwin: "/Library/Application Support/ClaudeCode/managed-settings.d/50-glassbox.json",
  linux: "/etc/claude-code/managed-settings.d/50-glassbox.json",
};

/** The managed-settings drop-in: Glassbox force-enabled from a folder only an administrator can change, auto-update off. */
export function managedSettings(platform: "win32" | "darwin" | "linux"): Record<string, unknown> {
  return {
    enabledPlugins: { [PLUGIN_ID]: true },
    extraKnownMarketplaces: { [MARKETPLACE]: marketplaceEntry(MANAGED_PLUGIN_DIR[platform]) },
  };
}

/** The exact commands the user runs as administrator (Glassbox never elevates itself). */
export function hardenedSteps(platform: "win32" | "darwin" | "linux", pluginDir: string, generated: string): string[] {
  const dir = MANAGED_PLUGIN_DIR[platform];
  const drop = MANAGED_DROPIN[platform];
  if (platform === "win32") {
    return [
      "Open PowerShell as Administrator (right-click > Run as administrator), then run:",
      `New-Item -ItemType Directory -Force "${path.win32.dirname(drop)}" | Out-Null`,
      `robocopy "${pluginDir}" "${dir}" /MIR /NFL /NDL /NJH /NJS`,
      `Copy-Item -LiteralPath "${generated}" -Destination "${drop}" -Force`,
      `icacls "${dir}" /reset /t /q`,
      `icacls "${drop}"`,
      "Check the last output: only Administrators, SYSTEM and TrustedInstaller may have (F) or (M); Users must have (RX) or (R) only.",
      "Then, in a normal terminal:  claude plugin list --json   (glassbox@glassbox-ai shows \"enabled\": true)  and  glassbox doctor",
    ];
  }
  const owner = platform === "darwin" ? "root:wheel" : "root:root";
  return [
    "In a terminal, run (you'll be asked for your password):",
    `sudo mkdir -p "${path.posix.dirname(drop)}" "${dir}"`,
    `sudo cp -R "${pluginDir}/." "${dir}/"`,
    `sudo chown -R ${owner} "${dir}" && sudo chmod -R go-w "${dir}"`,
    `sudo install -m 644 -o ${owner.split(":")[0]} -g ${owner.split(":")[1]} "${generated}" "${drop}"`,
    `ls -l "${drop}"   (owner root, mode -rw-r--r--)`,
    "Then:  claude plugin list --json   (glassbox@glassbox-ai shows \"enabled\": true)  and  glassbox doctor",
  ];
}

export async function hardenedCommand(c: CliCtx, d: Deps): Promise<number> {
  const platform = c.hook.platform;
  const generated = gb(c, "hardened", "50-glassbox.json");
  writeOwnerFile(generated, JSON.stringify(managedSettings(platform), null, 2) + "\n");
  makeOwnerOnly(c.hook.glassboxHome, platform);
  c.write(messages.hardenedIntro(shown(generated, 300)));
  for (const line of hardenedSteps(platform, d.pluginDir, generated)) c.write(`  ${line}\n`);
  c.write(messages.hardenedNotes());
  return 0;
}

// ── login / logout ─────────────────────────────────────────────────────────────────────────

async function postJson(d: Deps, url: string, body: unknown, token?: string): Promise<{ status: number; json: unknown }> {
  const r = await d.fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(body),
    redirect: "error",
    signal: AbortSignal.timeout(30_000),
  });
  let json: unknown;
  try { json = await r.json(); } catch { json = null; }
  return { status: r.status, json };
}

export async function loginCommand(c: CliCtx, d: Deps, serverArg?: string): Promise<number> {
  const cfg = readJsonFile(gb(c, "config.json"));
  const server = (serverArg ?? cfg["server"]) as unknown;
  if (!v.is(ServerUrl, server)) { c.write(messages.loginFailed("give the server address with --server https://…")); return 1; }
  if (!(await human(c, "login")).ok) return 1;
  const base = server.replace(/\/+$/, "");
  const req: PairStartRequest = { deviceName: d.deviceName.replace(/[\u0000-\u001f\u007f]/g, "").slice(0, 64) || "computer", platform: c.hook.platform, pluginVersion: d.pluginVersion };
  let start: v.InferOutput<typeof PairStartResponse>;
  try {
    const r = await postJson(d, `${base}/api/v1/devices/pair/start`, req);
    const p = v.safeParse(PairStartResponse, r.json);
    if (r.status !== 200 || !p.success) { c.write(messages.loginFailed(`the server answered ${r.status}`)); return 1; }
    start = p.output;
  } catch {
    c.write(messages.loginFailed("the server can't be reached"));
    return 1;
  }
  c.write(messages.loginCode(start.userCode, shown(start.verificationUri, 300)));
  let interval = start.interval * 1000;
  const deadline = d.now() + start.expiresIn * 1000;
  while (d.now() < deadline) {
    await d.sleep(interval);
    let r: { status: number; json: unknown };
    try { r = await postJson(d, `${base}/api/v1/devices/pair/poll`, { deviceCode: start.deviceCode }); } catch { continue; }
    const p = v.safeParse(PairPollResponse, r.json);
    if (!p.success) continue;
    const res = p.output;
    if ("status" in res) {
      makeOwnerOnly(c.hook.glassboxHome, c.hook.platform);
      writeOwnerFile(gb(c, "device.key"), res.deviceToken);
      writeOwnerFile(gb(c, "config.json"), JSON.stringify({ ...cfg, server: base, deviceId: res.deviceId }, null, 2) + "\n");
      fs.rmSync(gb(c, "revoked.json"), { force: true });
      makeOwnerOnly(c.hook.glassboxHome, c.hook.platform);
      c.write(messages.loginDone(shown(req.deviceName, 64)));
      return 0;
    }
    if (res.error === "authorization_pending") continue;
    if (res.error === "slow_down") { interval += 5000; continue; }
    c.write(res.error === "access_denied" ? messages.loginDenied() : messages.loginExpired());
    return 1;
  }
  c.write(messages.loginExpired());
  return 1;
}

export async function logoutCommand(c: CliCtx, d: Deps): Promise<number> {
  const keyFile = gb(c, "device.key");
  if (!fs.existsSync(keyFile)) { c.write(messages.notLoggedIn()); return 0; }
  if (!(await human(c, "logout")).ok) return 1;
  const token = fs.readFileSync(keyFile, "utf8").trim();
  const server = readJsonFile(gb(c, "config.json"))["server"];
  let serverOk = false;
  if (v.is(ServerUrl, server)) {
    try { serverOk = (await postJson(d, `${server.replace(/\/+$/, "")}/api/v1/devices/revoke`, {}, token)).status === 200; } catch { serverOk = false; }
  }
  fs.rmSync(keyFile, { force: true });
  c.write(messages.logoutDone(serverOk));
  return 0;
}

// ── mode / status / tail ───────────────────────────────────────────────────────────────────

export async function modeCommand(c: CliCtx, mode: string): Promise<number> {
  if (!["autopilot", "balanced", "strict"].includes(mode)) { c.write(messages.modeUsage()); return 2; }
  if (!(await human(c, `mode ${mode}`)).ok) return 1;
  const cfg = readJsonFile(gb(c, "config.json"));
  writeOwnerFile(gb(c, "config.json"), JSON.stringify({ ...cfg, mode }, null, 2) + "\n");
  c.write(messages.modeSet(mode));
  return 0;
}

const countFiles = (dir: string, ext: string) => { try { return fs.readdirSync(dir).filter((n) => n.endsWith(ext)).length; } catch { return 0; } };

export function statusCommand(c: CliCtx): number {
  const cfg = readJsonFile(gb(c, "config.json"));
  const loggedIn = fs.existsSync(gb(c, "device.key"));
  const revoked = fs.existsSync(gb(c, "revoked.json"));
  const reviews = listSettingsReviews(c.hook, c.projectRoot);
  const dropped = readJsonFile(gb(c, "spool", "dropped.json"))["count"];
  let lastUpload = "never";
  try {
    const lines = fs.readFileSync(gb(c, "logs", "uploader.log"), "utf8").trim().split("\n").reverse();
    const sent = lines.map((l) => { try { return JSON.parse(l) as Record<string, unknown>; } catch { return {}; } }).find((e) => e["event"] === "sent");
    if (sent && typeof sent["ts"] === "string") lastUpload = sent["ts"];
  } catch { /* none */ }
  const rows: [string, string][] = [
    ["Mode", typeof cfg["mode"] === "string" ? cfg["mode"] : "balanced"],
    ["Connected", revoked ? "no (this computer was disconnected on the website)" : loggedIn ? `yes (${shown(cfg["server"] ?? "", 120)})` : "no"],
    ["Strict mode", reviews.unsafe ? "yes (review records can't be trusted)" : reviews.reviews.length > 0 ? `yes: ${reviews.reviews.length} settings change(s) waiting for  glassbox confirm-settings` : "no"],
    ["Waiting to upload", `${countFiles(gb(c, "spool"), ".jsonl")} file(s) in the spool, ${countFiles(gb(c, "outbox"), ".json")} batch(es) ready`],
    ["Dropped (spool full)", String(typeof dropped === "number" ? dropped : 0)],
    ["Last upload", lastUpload],
  ];
  for (const [k, val] of rows) c.write(`${k.padEnd(22)} ${val}\n`);
  return 0;
}

/** Plain local lines from the redacted summary fields (the server's sentences are private). */
export function tailLines(home: string, n = 30): string[] {
  const events: v.InferOutput<typeof SpoolEvent>[] = [];
  for (const dir of ["spool", "outbox"]) {
    let names: string[];
    try { names = fs.readdirSync(path.join(home, dir)).filter((x) => x.endsWith(".jsonl") || x.endsWith(".json")); } catch { continue; }
    for (const name of names.sort().slice(-200)) {
      let text = "";
      try { text = fs.readFileSync(path.join(home, dir, name), "utf8"); } catch { continue; }
      const raw: unknown[] = dir === "outbox" ? ((): unknown[] => { try { const b: unknown = JSON.parse(text); return isPlainRecord(b) && Array.isArray(b["events"]) ? b["events"] : []; } catch { return []; } })()
        : text.split("\n").filter(Boolean).map((l) => { try { return JSON.parse(l) as unknown; } catch { return null; } });
      for (const r of raw) { const p = v.safeParse(SpoolEvent, r); if (p.success) events.push(p.output); }
    }
  }
  events.sort((a, b) => a.ts.localeCompare(b.ts));
  return events.slice(-n).map((e) => {
    const time = e.ts.slice(11, 19);
    const what = e.summary.cmd ?? e.summary.path ?? e.summary.host ?? e.summary.toolName ?? "";
    const tool = e.tool?.name ?? e.kind;
    const result = e.outcome ?? e.appliedAs ?? e.verdict ?? "";
    return `${time}  ${shown(tool, 30).padEnd(12)} ${shown(what, 80)}${result ? `  → ${shown(result, 30)}` : ""}`;
  });
}

export function tailCommand(c: CliCtx, n = 30): number {
  for (const line of tailLines(c.hook.glassboxHome, n)) c.write(`${line}\n`);
  return 0;
}

// ── doctor / uninstall ─────────────────────────────────────────────────────────────────────

export interface DoctorCheck { ok: boolean; label: string; detail: string }

export function doctorChecks(c: CliCtx, d: Deps): DoctorCheck[] {
  const checks: DoctorCheck[] = [];
  const ver = d.claude(["--version"]);
  const verOk = ver.status === 0 && versionAtLeast(ver.stdout, MIN_CLAUDE_CODE);
  checks.push({ ok: verOk, label: "Claude Code version", detail: verOk ? shown(ver.stdout.trim(), 60) : `partially protected: Claude Code ${MIN_CLAUDE_CODE} or later is needed so a crashed check blocks the action` });
  const list = d.claude(["plugin", "list", "--json"]);
  let enabled: boolean;
  try {
    const arr: unknown = JSON.parse(list.stdout);
    enabled = Array.isArray(arr) && arr.some((p) => isPlainRecord(p) && p["id"] === PLUGIN_ID && p["enabled"] === true);
  } catch { enabled = false; }
  checks.push({ ok: enabled, label: "Glassbox plugin", detail: enabled ? "installed and enabled" : "not installed or turned off: run  glassbox install" });
  let acl: { ownerOnly: boolean; problems: string[] };
  try { acl = checkOwnerOnly(c.hook.glassboxHome, c.hook.platform); } catch { acl = { ownerOnly: false, problems: ["couldn't be checked"] }; }
  checks.push({ ok: acl.ownerOnly, label: "~/.glassbox permissions", detail: acl.ownerOnly ? "only you can read or change it" : `${acl.problems.slice(0, 3).map((p) => shown(p, 200)).join("; ")}: run  glassbox doctor --fix` });
  const unapproved = settingsFiles(c.hook, c.projectRoot).filter((f) => fs.existsSync(f.path) && !hasSettingsSnapshot(c.hook, f.path));
  checks.push({ ok: unapproved.length === 0, label: "Settings approved", detail: unapproved.length === 0 ? "every settings file has an approved version" : `${unapproved.length} file(s) not approved yet: run  glassbox doctor --fix` });
  const reviews = listSettingsReviews(c.hook, c.projectRoot);
  checks.push({ ok: !reviews.unsafe && reviews.reviews.length === 0, label: "Strict mode", detail: reviews.reviews.length === 0 && !reviews.unsafe ? "off" : "on: run  glassbox confirm-settings" });
  checks.push({ ok: !fs.existsSync(gb(c, "revoked.json")), label: "Connection", detail: fs.existsSync(gb(c, "revoked.json")) ? "this computer was disconnected on the website: run  glassbox login" : fs.existsSync(gb(c, "device.key")) ? "connected" : "not connected (optional)" });
  const sums = path.join(d.pluginDir, "SHA256SUMS");
  if (fs.existsSync(sums)) {
    const bad: string[] = [];
    for (const line of fs.readFileSync(sums, "utf8").split("\n")) {
      const m = /^([0-9a-f]{64}) [ *](.+)$/.exec(line.trim());
      if (!m) continue;
      const rel = m[2] as string;
      const file = path.resolve(d.pluginDir, rel);
      if (!file.startsWith(path.resolve(d.pluginDir) + path.sep)) { bad.push(rel); continue; }
      try { if (crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex") !== m[1]) bad.push(rel); } catch { bad.push(rel); }
    }
    checks.push({ ok: bad.length === 0, label: "Plugin files", detail: bad.length === 0 ? "match SHA256SUMS (the list itself is only as trustworthy as where you installed from)" : `changed since install: ${bad.slice(0, 5).map((b) => shown(b, 100)).join(", ")}` });
  }
  return checks;
}

export async function doctorCommand(c: CliCtx, d: Deps, fix: boolean): Promise<number> {
  const checks = doctorChecks(c, d);
  for (const ch of checks) c.write(`${ch.ok ? "ok " : "!! "} ${ch.label.padEnd(24)} ${ch.detail}\n`);
  if (!fix) return checks.every((ch) => ch.ok) ? 0 : 1;
  // Tightening permissions is harmless whoever asks; approving settings goes through the second lock.
  makeOwnerOnly(c.hook.glassboxHome, c.hook.platform);
  c.write(messages.installStep("Made ~/.glassbox readable only by you."));
  const r = await firstRunSummary(c, "doctor --fix");
  return r === "declined" ? 1 : 0;
}

export async function uninstallCommand(c: CliCtx, d: Deps): Promise<number> {
  if (!(await human(c, "uninstall")).ok) return 1;
  for (const args of [["plugin", "uninstall", PLUGIN_ID, "--scope", "user"], ["plugin", "marketplace", "remove", MARKETPLACE]]) d.claude(args);
  const sp = userSettings(c);
  try {
    const b = readSettingsFile(sp);
    const p = b ? parseSettingsBytes(b) : null;
    if (p?.ok && isPlainRecord(p.value["extraKnownMarketplaces"]) && Object.hasOwn(p.value["extraKnownMarketplaces"], MARKETPLACE)) {
      const markets = Object.fromEntries(Object.entries(p.value["extraKnownMarketplaces"]).filter(([k]) => k !== MARKETPLACE));
      fs.writeFileSync(sp, JSON.stringify({ ...p.value, extraKnownMarketplaces: markets }, null, 2) + "\n");
    }
  } catch { /* leave it */ }
  if (fs.existsSync(gb(c, "device.key"))) await logoutAfterHuman(c, d);
  c.write(messages.uninstallDone(shown(c.hook.glassboxHome, 300)));
  return 0;
}

async function logoutAfterHuman(c: CliCtx, d: Deps): Promise<void> {
  const keyFile = gb(c, "device.key");
  const token = fs.readFileSync(keyFile, "utf8").trim();
  const server = readJsonFile(gb(c, "config.json"))["server"];
  if (v.is(ServerUrl, server)) {
    try { await postJson(d, `${server.replace(/\/+$/, "")}/api/v1/devices/revoke`, {}, token); } catch { /* best effort */ }
  }
  fs.rmSync(keyFile, { force: true });
}
