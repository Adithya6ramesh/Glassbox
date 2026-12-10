// The other glassbox commands (Phase 2 Step 3): install [--hardened], uninstall, login, logout,
// mode, allow, status, tail, doctor [--fix]. Protection-changing ones go through the confirmation
// step (human.ts). All wording is in messages.ts; file names are shortened (never full paths).
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import * as v from "valibot";
import { HARD_FLOOR_TAGS, type ActionTag } from "@glassbox-ai/engine";
import { approveIfUnchanged, hasSettingsSnapshot, loadSavedRules, RULES_LOG_FILE, rulesDir, rulesFile, listSettingsReviews, parseSettingsBytes, readLastApproved, readSettingsFile, setAsideUntrustedSettingsState, settingsFiles } from "@glassbox-ai/hook";
import { isPlainRecord, PairPollResponse, PairStartResponse, PreToolUseOutput, RulesLogEntry, ServerUrl, SpoolEvent, type PairStartRequest } from "@glassbox-ai/protocol";
import { HISTORY_FILE, readHistory } from "@glassbox-ai/uploader";
import { checkOwnerOnly, makeOwnerOnly } from "./acl.js";
import { shown } from "./display.js";
import { confirmHuman } from "./human.js";
import { messages } from "./messages.js";
import { firstRunSummary, type CliCtx } from "./settings-commands.js";

export const PLUGIN_ID = "glassbox@glassbox-ai";
export const MARKETPLACE = "glassbox-ai";
export const MIN_CLAUDE_CODE = "2.1.295";
export const MIN_NODE = "24.11.0";

export interface Deps {
  /** Run the `claude` CLI with these arguments (no shell features). */
  claude: (args: string[]) => { status: number; stdout: string; stderr: string };
  /** Run `node` as the hooks do (from PATH), with stdin; never throws. */
  node: (args: string[], input: string, timeoutMs: number) => { status: number | null; stdout: string; timedOut: boolean };
  fetch: typeof fetch;
  sleep: (ms: number) => Promise<void>;
  now: () => number;
  /** The installed plugin package folder (holds .claude-plugin/, hooks/ and bundle/). */
  pluginDir: string;
  deviceName: string;
  pluginVersion: string;
}

const human = (c: CliCtx, cmd: string) => confirmHuman({ ...c, env: c.procEnv }, cmd);
const gb = (c: CliCtx, ...p: string[]) => path.join(c.hook.glassboxHome, ...p);
const CONTROL = /[\u0000-\u001f\u007f]/g;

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
function sortKeys(x: unknown): unknown {
  if (Array.isArray(x)) return x.map(sortKeys);
  if (!isPlainRecord(x)) return x;
  const o: Record<string, unknown> = {};
  for (const k of Object.keys(x).sort()) if (x[k] !== undefined) o[k] = sortKeys(x[k]);
  return o;
}

/** "2.1.332 (Claude Code)" / "v24.11.0" ≥ min? */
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

/** The marketplace entry with automatic updates off (written to user or managed settings). */
export const marketplaceEntry = (dir: string) => ({ source: { source: "directory", path: dir }, autoUpdate: false });

export async function installCommand(c: CliCtx, d: Deps): Promise<number> {
  const ver = d.claude(["--version"]);
  if (ver.status !== 0 || !versionAtLeast(ver.stdout, MIN_CLAUDE_CODE)) { c.write(messages.installNeedsClaude(MIN_CLAUDE_CODE)); return 1; }

  // Show everything first, confirm once.
  c.write(messages.installPlan());
  const settingsPath = userSettings(c);
  const shownFiles = settingsFiles(c.hook, c.projectRoot).map((f) => ({ f, bytes: (() => { try { return readSettingsFile(f.path); } catch { return "unreadable" as const; } })() }));
  const summary = await firstRunSummary(c, "install", true);
  if (summary === "declined") return 1;
  if (summary === "nothing" && !(await human(c, "install")).ok) return 1;

  makeOwnerOnly(c.hook.glassboxHome, c.hook.platform);
  c.write(messages.installFolderDone());
  for (const args of [["plugin", "marketplace", "add", d.pluginDir, "--scope", "user"], ["plugin", "install", PLUGIN_ID, "--scope", "user"]]) {
    if (d.claude(args).status !== 0) { c.write(messages.installFailed()); return 1; }
  }
  c.write(messages.installPluginDone());

  // Automatic updates off for the Glassbox marketplace (this setting wins over the /plugin toggle).
  let before: Buffer | null;
  let cur: Record<string, unknown>;
  try {
    before = readSettingsFile(settingsPath);
    const p = before ? parseSettingsBytes(before) : { ok: true as const, value: {} };
    if (!p.ok) throw new Error("invalid");
    cur = p.value;
  } catch {
    c.write(messages.installSettingsUnreadable());
    return 1;
  }
  if (before) writeOwnerFile(gb(c, "backups", `settings.json.${new Date(d.now()).toISOString().replace(/[:.]/g, "-")}`), before.toString("utf8"));
  const markets = isPlainRecord(cur["extraKnownMarketplaces"]) ? cur["extraKnownMarketplaces"] : {};
  const next: Record<string, unknown> = { ...cur, extraKnownMarketplaces: { ...markets, [MARKETPLACE]: marketplaceEntry(d.pluginDir) } };
  fs.mkdirSync(path.dirname(settingsPath), { recursive: true });
  fs.writeFileSync(settingsPath, JSON.stringify(next, null, 2) + "\n");
  c.write(messages.autoUpdateOff());

  // The first approved version: exactly what the user saw, plus the keys install added.
  for (const { f, bytes } of shownFiles) {
    if (bytes === "unreadable") continue;
    if (f.path !== settingsPath) { approveIfUnchanged(c.hook, f.path, bytes); continue; }
    const after = readSettingsFile(settingsPath);
    const got = after ? parseSettingsBytes(after) : { ok: false as const };
    const plugins = got.ok && isPlainRecord(got.value["enabledPlugins"]) ? got.value["enabledPlugins"] : {};
    const expectedPlugins = isPlainRecord(next["enabledPlugins"]) ? next["enabledPlugins"] : {};
    const onlyOurs = got.ok
      && JSON.stringify(sortKeys({ ...got.value, enabledPlugins: undefined })) === JSON.stringify(sortKeys({ ...next, enabledPlugins: undefined }))
      && Object.entries(plugins).every(([k, val]) => k === PLUGIN_ID || expectedPlugins[k] === val);
    if (onlyOurs && after) approveIfUnchanged(c.hook, settingsPath, after);
    else c.write(messages.installSettingsMoved());
  }
  c.write(messages.installDone());
  c.write(messages.hardenedTip());
  return 0;
}

// ── install --hardened: managed settings an administrator installs ─────────────────────────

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

/** The managed-settings drop-in: Glassbox switched on for everyone, from an admin-only folder, no automatic updates. */
export function managedSettings(platform: "win32" | "darwin" | "linux"): Record<string, unknown> {
  return {
    enabledPlugins: { [PLUGIN_ID]: true },
    extraKnownMarketplaces: { [MARKETPLACE]: marketplaceEntry(MANAGED_PLUGIN_DIR[platform]) },
  };
}

/**
 * The exact commands an administrator runs. They name the user's files through $HOME /
 * $env:USERPROFILE and the npm folder through `npm root -g`, so no full path is printed.
 */
export function hardenedSteps(platform: "win32" | "darwin" | "linux"): string[] {
  const dir = MANAGED_PLUGIN_DIR[platform];
  const drop = MANAGED_DROPIN[platform];
  if (platform === "win32") {
    return [
      "Open PowerShell as administrator (right-click it, then Run as administrator), and run:",
      `New-Item -ItemType Directory -Force "${path.win32.dirname(drop)}" | Out-Null`,
      `robocopy "$(npm root -g)\\@glassbox-ai\\plugin" "${dir}" /MIR /NFL /NDL /NJH /NJS`,
      `Copy-Item -LiteralPath "$env:USERPROFILE\\.glassbox\\hardened\\50-glassbox.json" -Destination "${drop}" -Force`,
      `icacls "${dir}" /reset /t /q`,
      `icacls "${drop}"`,
      "In the last output, only Administrators, SYSTEM and TrustedInstaller may have (F) or (M); Users may have (RX) or (R) only.",
      "Then, in a normal terminal:  glassbox doctor",
    ];
  }
  const [owner, group] = platform === "darwin" ? ["root", "wheel"] : ["root", "root"];
  return [
    "In a terminal, run (you'll be asked for your password):",
    `sudo mkdir -p "${path.posix.dirname(drop)}" "${dir}"`,
    `sudo cp -R "$(npm root -g)/@glassbox-ai/plugin/." "${dir}/"`,
    `sudo chown -R ${owner}:${group} "${dir}" && sudo chmod -R go-w "${dir}"`,
    `sudo install -m 644 -o ${owner} -g ${group} "$HOME/.glassbox/hardened/50-glassbox.json" "${drop}"`,
    `ls -l "${drop}"   (the owner should be ${owner} and the mode -rw-r--r--)`,
    "Then:  glassbox doctor",
  ];
}

export function hardenedCommand(c: CliCtx): number {
  const platform = c.hook.platform;
  writeOwnerFile(gb(c, "hardened", "50-glassbox.json"), JSON.stringify(managedSettings(platform), null, 2) + "\n");
  makeOwnerOnly(c.hook.glassboxHome, platform);
  c.write(messages.hardenedIntro("~/.glassbox/hardened/50-glassbox.json"));
  for (const line of hardenedSteps(platform)) c.write(`  ${line}\n`);
  c.write(messages.hardenedNotes());
  return 0;
}

// ── login / logout ─────────────────────────────────────────────────────────────────────────

async function postJson(d: Deps, url: string, body: unknown, token?: string): Promise<{ status: number; json: unknown }> {
  const r = await d.fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(body),
    redirect: "error", // never follow: a redirect could send the pairing or the token elsewhere
    signal: AbortSignal.timeout(30_000),
  });
  let json: unknown;
  try { json = await r.json(); } catch { json = null; }
  return { status: r.status, json };
}

export async function loginCommand(c: CliCtx, d: Deps, serverArg?: string): Promise<number> {
  const cfg = readJsonFile(gb(c, "config.json"));
  const server = (serverArg ?? cfg["server"]) as unknown;
  if (!v.is(ServerUrl, server)) { c.write(messages.loginNoServer()); return 1; }
  if (!(await human(c, "login")).ok) return 1;
  const base = server.replace(/\/+$/, "");
  const req: PairStartRequest = { deviceName: d.deviceName.replace(CONTROL, "").slice(0, 64) || "computer", platform: c.hook.platform, pluginVersion: d.pluginVersion };
  let start: v.InferOutput<typeof PairStartResponse>;
  try {
    const r = await postJson(d, `${base}/api/v1/devices/pair/start`, req);
    const p = v.safeParse(PairStartResponse, r.json);
    if (r.status !== 200 || !p.success) { c.write(messages.loginServerError(r.status)); return 1; }
    start = p.output;
  } catch {
    c.write(messages.loginUnreachable());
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
      // The account joined is remembered for `status`; a name from an earlier login never lingers.
      const rest = Object.fromEntries(Object.entries(cfg).filter(([k]) => k !== "accountName"));
      writeOwnerFile(gb(c, "config.json"), JSON.stringify({ ...rest, server: base, deviceId: res.deviceId, ...(res.accountName ? { accountName: res.accountName } : {}) }, null, 2) + "\n");
      fs.rmSync(gb(c, "revoked.json"), { force: true });
      makeOwnerOnly(c.hook.glassboxHome, c.hook.platform);
      c.write(res.accountName ? messages.loginDoneAccount(shown(res.accountName, 64), shown(req.deviceName, 64)) : messages.loginDone(shown(req.deviceName, 64)));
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

async function revokeAndDelete(c: CliCtx, d: Deps): Promise<boolean> {
  const keyFile = gb(c, "device.key");
  const token = fs.readFileSync(keyFile, "utf8").trim();
  const server = readJsonFile(gb(c, "config.json"))["server"];
  let ok = false;
  if (v.is(ServerUrl, server)) {
    try { ok = (await postJson(d, `${server.replace(/\/+$/, "")}/api/v1/devices/revoke`, {}, token)).status === 200; } catch { ok = false; }
  }
  fs.rmSync(keyFile, { force: true });
  return ok;
}

export async function logoutCommand(c: CliCtx, d: Deps): Promise<number> {
  if (!fs.existsSync(gb(c, "device.key"))) { c.write(messages.notLoggedIn()); return 0; }
  if (!(await human(c, "logout")).ok) return 1;
  c.write(messages.logoutDone(await revokeAndDelete(c, d)));
  return 0;
}

// ── mode ───────────────────────────────────────────────────────────────────────────────────

export async function modeCommand(c: CliCtx, mode: string): Promise<number> {
  if (!["autopilot", "balanced", "strict"].includes(mode)) { c.write(messages.modeUsage()); return 2; }
  if (!(await human(c, `mode ${mode}`)).ok) return 1;
  const cfg = readJsonFile(gb(c, "config.json"));
  writeOwnerFile(gb(c, "config.json"), JSON.stringify({ ...cfg, mode }, null, 2) + "\n");
  c.write(messages.modeSet(mode));
  return 0;
}

// ── allow --last [--session] ───────────────────────────────────────────────────────────────

const FLOOR: ReadonlySet<string> = new Set(HARD_FLOOR_TAGS);

function ago(atIso: string, nowMs: number): string {
  const t = Date.parse(atIso);
  if (Number.isNaN(t)) return "earlier";
  const m = Math.max(0, Math.round((nowMs - t) / 60_000));
  if (m < 1) return "just now";
  if (m < 60) return `${m} minute${m === 1 ? "" : "s"} ago`;
  const h = Math.round(m / 60);
  return h < 48 ? `${h} hour${h === 1 ? "" : "s"} ago` : `${Math.round(m / 1440)} days ago`;
}

const sessionFolder = (c: CliCtx, sessionId: string) =>
  gb(c, "sessions", /^[A-Za-z0-9_-]{1,128}$/.test(sessionId) ? sessionId : `h${crypto.createHash("sha256").update(sessionId).digest("hex").slice(0, 40)}`);

function readArray(file: string): Record<string, unknown>[] {
  try {
    const x: unknown = JSON.parse(fs.readFileSync(file, "utf8"));
    return Array.isArray(x) ? x.filter(isPlainRecord) : [];
  } catch {
    return [];
  }
}

function dedupe(xs: Record<string, unknown>[], key: (x: Record<string, unknown>) => string): Record<string, unknown>[] {
  const seen = new Set<string>();
  return xs.filter((x) => { const k = key(x); if (seen.has(k)) return false; seen.add(k); return true; });
}

/** `glassbox allow --last [--session]`: stop asking about actions like the last one the user approved. */
export async function allowCommand(c: CliCtx, d: Pick<Deps, "now">, session: boolean): Promise<number> {
  const last = readLastApproved(c.hook.glassboxHome);
  if (!last) { c.write(messages.allowNothing()); return 0; }
  const rawWhat = last.summary["cmd"] ?? last.summary["path"] ?? last.summary["host"];
  const project = shown(last.projectLabel || "this project", 64);
  c.write(messages.allowShow(shown(last.toolName, 64), typeof rawWhat === "string" ? shown(rawWhat, 80) : "", project, ago(last.at, d.now())));
  const liftable = last.actionTags.filter((t) => !FLOOR.has(t));
  if (liftable.length === 0) { c.write(messages.allowOnlyRisky()); return 0; }
  const dir = sessionFolder(c, last.sessionId);
  if (session && !fs.existsSync(dir)) { c.write(messages.allowSessionGone()); return 0; }
  c.write(session ? messages.allowWillSession() : messages.allowWillProject(project));
  if (liftable.length < last.actionTags.length) c.write(messages.allowStillAsks());
  if (!(await human(c, session ? "allow --last --session" : "allow --last")).ok) return 1;

  const createdAt = new Date(d.now()).toISOString();
  if (session) {
    const file = path.join(dir, "grants.json");
    const add = liftable.map((actionTag: ActionTag) => ({ sessionId: last.sessionId, serverId: last.serverId, toolName: last.toolName, actionTag, createdAt }));
    writeOwnerFile(file, JSON.stringify(dedupe([...readArray(file), ...add], (g) => `${String(g["sessionId"])}|${String(g["serverId"])}|${String(g["toolName"])}|${String(g["actionTag"])}`).slice(-200)));
    c.write(messages.allowDoneSession());
  } else {
    const file = gb(c, "remembered.json");
    const add = liftable.map((actionTag: ActionTag) => ({ projectIdHash: last.projectIdHash, serverId: last.serverId, toolName: last.toolName, actionTag, createdAt }));
    writeOwnerFile(file, JSON.stringify(dedupe([...readArray(file), ...add], (r) => `${String(r["projectIdHash"])}|${String(r["serverId"])}|${String(r["toolName"])}|${String(r["actionTag"])}`).slice(-1000)));
    c.write(messages.allowDoneProject(project));
  }
  makeOwnerOnly(c.hook.glassboxHome, c.hook.platform);
  return 0;
}

// ── status / tail ──────────────────────────────────────────────────────────────────────────

const countFiles = (dir: string, ext: string) => { try { return fs.readdirSync(dir).filter((n) => n.endsWith(ext)).length; } catch { return 0; } };

export function statusCommand(c: CliCtx): number {
  const S = messages.status;
  const cfg = readJsonFile(gb(c, "config.json"));
  const reviews = listSettingsReviews(c.hook, c.projectRoot);
  const dropped = readJsonFile(gb(c, "spool", "dropped.json"))["count"];
  let lastSent = S.never;
  try {
    const lines = fs.readFileSync(gb(c, "logs", "uploader.log"), "utf8").trim().split("\n").reverse();
    const sent = lines.map((l) => { try { return JSON.parse(l) as Record<string, unknown>; } catch { return {}; } }).find((e) => e["event"] === "sent");
    if (sent && typeof sent["ts"] === "string") lastSent = shown(sent["ts"], 40);
  } catch { /* none */ }
  const rows: [string, string][] = [
    [S.mode, typeof cfg["mode"] === "string" ? shown(cfg["mode"], 20) : "balanced"],
    [S.account, fs.existsSync(gb(c, "revoked.json")) ? S.disconnected : !fs.existsSync(gb(c, "device.key")) ? S.no
      : typeof cfg["accountName"] === "string" && cfg["accountName"] !== "" ? S.yesAccount(shown(cfg["accountName"], 64)) : S.yes],
    [S.asking, reviews.unsafe ? S.askingUntrusted : reviews.reviews.length > 0 ? S.askingBecause(reviews.reviews.length) : S.no],
    [S.waiting, S.waitingCount(countFiles(gb(c, "spool"), ".jsonl"), countFiles(gb(c, "outbox"), ".json"))],
    [S.lost, String(typeof dropped === "number" ? dropped : 0)],
    [S.lastSent, lastSent],
  ];
  const width = Math.max(...rows.map(([k]) => k.length));
  for (const [k, val] of rows) c.write(`${k.padEnd(width)}  ${val}\n`);
  return 0;
}

/** Plain local lines from the redacted summary fields (the server's sentences are private). */
/** A rules notice in plain words (channel names: "baseline" and "your account's"). */
export function rulesNoticeText(e: { channel: string; outcome: keyof typeof messages.rulesNotice; sequence?: number | undefined; keyIds?: string[] | undefined }): string {
  const ch = e.channel === "private" ? "your account's" : "baseline";
  const text = messages.rulesNotice[e.outcome](ch, e.sequence === undefined ? "" : ` (#${e.sequence})`, (e.keyIds ?? []).join(", "));
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** ~/.glassbox/rules/log.jsonl (written by the uploader), newest last. A link is never read. */
export function rulesLog(home: string): v.InferOutput<typeof RulesLogEntry>[] {
  const file = path.join(rulesDir(home), RULES_LOG_FILE);
  try {
    const st = fs.lstatSync(file);
    if (!st.isFile() || st.size > 1024 * 1024 || fs.lstatSync(rulesDir(home)).isSymbolicLink()) return [];
  } catch { return []; }
  const out: v.InferOutput<typeof RulesLogEntry>[] = [];
  for (const l of fs.readFileSync(file, "utf8").split("\n")) {
    if (!l.trim()) continue;
    try { const p = v.safeParse(RulesLogEntry, JSON.parse(l)); if (p.success) out.push(p.output); } catch { /* skip */ }
  }
  return out;
}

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
  // Events already sent: the local history (F-1; same metadata, no content). One line per eventId.
  const seen = new Set<string>();
  const all = [...readHistory(home), ...events].filter((e) => !seen.has(e.eventId) && (seen.add(e.eventId), true));
  // Rules notices come from the rules log (it keeps them after they are sent); their spooled copies are skipped.
  const rows: { ts: string; line: string }[] = rulesLog(home).map((r) => ({ ts: r.ts, line: `${r.ts.slice(11, 19)}  ${"rules".padEnd(12)} ${shown(rulesNoticeText(r), 200)}` }));
  for (const e of all) if (e.kind !== "rules" && e.kind !== "heartbeat") rows.push({ ts: e.ts, line: eventLine(e) });
  rows.sort((a, b) => a.ts.localeCompare(b.ts));
  return rows.slice(-n).map((r) => r.line);
}

function eventLine(e: v.InferOutput<typeof SpoolEvent>): string {
  const what = e.summary.cmd ?? e.summary.path ?? e.summary.host ?? e.summary.toolName ?? "";
  const result = e.outcome ?? e.appliedAs ?? e.verdict ?? "";
  return `${e.ts.slice(11, 19)}  ${shown(e.tool?.name ?? e.kind, 30).padEnd(12)} ${shown(what, 80)}${result ? `  → ${shown(result, 30)}` : ""}`;
}

export function tailCommand(c: CliCtx, n = 30): number {
  for (const line of tailLines(c.hook.glassboxHome, n)) c.write(`${line}\n`);
  return 0;
}

// ── doctor ─────────────────────────────────────────────────────────────────────────────────

export interface DoctorCheck { ok: boolean; label: string; detail: string }

/**
 * Run the installed hook the way Claude Code does (node from PATH), with a harmless Read request
 * in a throwaway folder. With the `*` matcher and onFailure "block", a hook that crashes makes
 * Claude Code block every tool, even Read, so this is the first thing to know.
 */
export function hookHealth(d: Deps): "ok" | "missing" | "crash" | "slow" | "output" {
  const bundle = path.join(d.pluginDir, "bundle", "hook.mjs");
  if (!fs.existsSync(bundle)) return "missing";
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "glassbox-doctor-"));
  try {
    const payload = {
      session_id: "00000000-0000-4000-8000-00000000d0c7", transcript_path: "", cwd: tmp, hook_event_name: "PreToolUse",
      tool_name: "Read", tool_input: { file_path: path.join(tmp, "x.txt") }, tool_use_id: "toolu_glassboxdoctor",
    };
    const r = d.node([bundle, "pre", "--home", tmp], JSON.stringify(payload), 10_000);
    if (r.timedOut) return "slow";
    if (r.status !== 0) return "crash";
    if (r.stdout.trim() === "") return "ok";
    try {
      return v.is(PreToolUseOutput, JSON.parse(r.stdout)) ? "ok" : "output";
    } catch {
      return "output";
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

export function doctorChecks(c: CliCtx, d: Deps): DoctorCheck[] {
  const D = messages.doctor;
  const checks: DoctorCheck[] = [];
  const add = (ok: boolean, label: string, detail: string) => { checks.push({ ok, label, detail }); };

  const ver = d.claude(["--version"]);
  const verOk = ver.status === 0 && versionAtLeast(ver.stdout, MIN_CLAUDE_CODE);
  add(verOk, D.claudeLabel, verOk ? D.claudeOk(shown(/(\d+\.\d+\.\d+)/.exec(ver.stdout)?.[1] ?? "", 20)) : D.claudeOld(MIN_CLAUDE_CODE));

  let enabled: boolean;
  try {
    const arr: unknown = JSON.parse(d.claude(["plugin", "list", "--json"]).stdout);
    enabled = Array.isArray(arr) && arr.some((p) => isPlainRecord(p) && p["id"] === PLUGIN_ID && p["enabled"] === true);
  } catch { enabled = false; }
  add(enabled, D.pluginLabel, enabled ? D.pluginOk : D.pluginOff);

  const nodeV = d.node(["--version"], "", 10_000);
  const nodeOk = nodeV.status === 0 && versionAtLeast(nodeV.stdout, MIN_NODE);
  add(nodeOk, D.nodeLabel, nodeOk ? D.nodeOk(shown(nodeV.stdout.trim(), 20)) : D.nodeMissing(MIN_NODE));

  const health = hookHealth(d);
  const why = { missing: D.hookWhyMissing, crash: D.hookWhyCrash, slow: D.hookWhySlow, output: D.hookWhyOutput } as const;
  add(health === "ok", D.hookLabel, health === "ok" ? D.hookOk : D.hookBroken(why[health]));

  let folderOk: boolean;
  try { folderOk = checkOwnerOnly(c.hook.glassboxHome, c.hook.platform).ownerOnly; } catch { folderOk = false; }
  add(folderOk, D.folderLabel, folderOk ? D.folderOk : D.folderBad);

  const unapproved = settingsFiles(c.hook, c.projectRoot).filter((f) => fs.existsSync(f.path) && !hasSettingsSnapshot(c.hook, f.path)).length;
  add(unapproved === 0, D.approvedLabel, unapproved === 0 ? D.approvedOk : D.approvedMissing(unapproved));

  const reviews = listSettingsReviews(c.hook, c.projectRoot);
  const quiet = !reviews.unsafe && reviews.reviews.length === 0;
  add(quiet, D.reviewLabel, quiet ? D.reviewOk : D.reviewWaiting);

  add(...rulesCheck(c.hook.glassboxHome));

  const revoked = fs.existsSync(gb(c, "revoked.json"));
  add(!revoked, D.accountLabel, revoked ? D.accountRevoked : fs.existsSync(gb(c, "device.key")) ? D.accountConnected : D.accountNone);

  const sums = path.join(d.pluginDir, "SHA256SUMS");
  if (fs.existsSync(sums)) {
    const bad: string[] = [];
    const root = path.resolve(d.pluginDir);
    for (const line of fs.readFileSync(sums, "utf8").split("\n")) {
      const m = /^([0-9a-f]{64}) [ *](.+)$/.exec(line.trim());
      if (!m) continue;
      const rel = m[2] as string;
      const file = path.resolve(root, rel);
      if (!file.startsWith(root + path.sep)) { bad.push(rel); continue; }
      try { if (crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex") !== m[1]) bad.push(rel); } catch { bad.push(rel); }
    }
    add(bad.length === 0, D.filesLabel, bad.length === 0 ? D.filesOk : D.filesChanged(bad.length, bad.slice(0, 5).map((b) => shown(b, 100)).join(", ")));
  }
  return checks;
}

/** The doctor's rules line: which rules are in use, and the last notice per channel if it needs attention. */
export function rulesCheck(home: string, nowMs = Date.now()): [boolean, string, string] {
  const D = messages.doctor;
  const saved = loadSavedRules(home, new Date(nowMs).toISOString());
  if (saved.ruleset.protectionDegraded || saved.degradedReasons.some((r) => r !== "rules-refused")) return [false, D.rulesLabel, D.rulesBroken];
  const log = rulesLog(home);
  const latest = new Map<string, (typeof log)[number]>();
  for (const e of log) latest.set(e.channel, e);
  const parts: string[] = [];
  const r = saved.ruleset;
  const downloaded = ["baseline", "private"].some((ch) => fs.existsSync(rulesFile(home, ch as "baseline")));
  parts.push(downloaded ? D.rulesInUse(r.version, r.privateLayer?.sequence ?? null) : D.rulesBuiltIn);
  if (r.expired) parts.push(D.rulesExpired);
  let ok = true;
  for (const e of latest.values()) {
    if (e.outcome === "updated" || e.outcome === "expired") continue;
    if (e.outcome === "tampered" || e.outcome === "revoked-key" || e.outcome === "downgrade") ok = false;
    parts.push(D.rulesLast(rulesNoticeText(e)));
  }
  return [ok, D.rulesLabel, shown(parts.join("; "), 600)];
}

export async function doctorCommand(c: CliCtx, d: Deps, fix: boolean): Promise<number> {
  const D = messages.doctor;
  const checks = doctorChecks(c, d);
  for (const ch of checks) c.write(ch.ok ? D.ok(ch.label, ch.detail) : D.bad(ch.label, ch.detail));
  c.write(checks.every((ch) => ch.ok) ? D.allGood() : D.fixThese());
  if (!fix) return checks.every((ch) => ch.ok) ? 0 : 1;
  // --fix only does safe things, and never approves settings: that is confirm-settings' job
  // (shown first, then the confirmation step). Each fix says what it did.
  const fixed: string[] = [];
  let ownerOnly: boolean;
  try { ownerOnly = checkOwnerOnly(c.hook.glassboxHome, c.hook.platform).ownerOnly; } catch { ownerOnly = false; }
  if (!ownerOnly) { makeOwnerOnly(c.hook.glassboxHome, c.hook.platform); fixed.push(D.fixFolderDone()); }
  const aside = setAsideUntrustedSettingsState(c.hook);
  if (aside === "set-aside") fixed.push(messages.reviewUnsafe());
  if (aside === "failed") fixed.push(messages.reviewUnsafeStuck());
  const leftovers = removeLeftoverTempFiles(c.hook.glassboxHome, d.now());
  if (leftovers > 0) fixed.push(D.fixTempFiles(leftovers));
  c.write(fixed.length > 0 ? fixed.join("") : D.fixNothing());
  const reviews = listSettingsReviews(c.hook, c.projectRoot);
  const unapproved = settingsFiles(c.hook, c.projectRoot).some((f) => fs.existsSync(f.path) && !hasSettingsSnapshot(c.hook, f.path));
  if (aside !== "set-aside" && (reviews.unsafe || reviews.reviews.length > 0 || unapproved)) c.write(D.fixNotApproved());
  return 0;
}

/**
 * Remove half-written files Glassbox left behind when a save was interrupted (`*.tmp`, older than
 * ten minutes so a save in progress is never touched), in Glassbox's folder and its settings
 * record. Regular files only; links are never followed.
 */
export function removeLeftoverTempFiles(home: string, nowMs: number): number {
  let n = 0;
  for (const dir of [home, ...["approved", "seen", "review", "blocked", "changes"].map((x) => path.join(home, "settings", x))]) {
    let names: string[];
    try { names = fs.readdirSync(dir).filter((x) => x.endsWith(".tmp")); } catch { continue; }
    for (const name of names) {
      const file = path.join(dir, name);
      try {
        const st = fs.lstatSync(file);
        if (!st.isFile() || nowMs - st.mtimeMs < 10 * 60_000) continue;
        fs.unlinkSync(file);
        n++;
      } catch { /* gone already */ }
    }
  }
  return n;
}

// ── uninstall ──────────────────────────────────────────────────────────────────────────────

export async function uninstallCommand(c: CliCtx, d: Deps): Promise<number> {
  if (!(await human(c, "uninstall")).ok) return 1;
  for (const args of [["plugin", "uninstall", PLUGIN_ID, "--scope", "user"], ["plugin", "marketplace", "remove", MARKETPLACE]]) d.claude(args);
  const settingsPath = userSettings(c);
  try {
    const b = readSettingsFile(settingsPath);
    const p = b ? parseSettingsBytes(b) : null;
    if (p?.ok && isPlainRecord(p.value["extraKnownMarketplaces"]) && Object.hasOwn(p.value["extraKnownMarketplaces"], MARKETPLACE)) {
      const markets = Object.fromEntries(Object.entries(p.value["extraKnownMarketplaces"]).filter(([k]) => k !== MARKETPLACE));
      fs.writeFileSync(settingsPath, JSON.stringify({ ...p.value, extraKnownMarketplaces: markets }, null, 2) + "\n");
    }
  } catch { /* leave it */ }
  if (fs.existsSync(gb(c, "device.key"))) await revokeAndDelete(c, d);
  fs.rmSync(gb(c, HISTORY_FILE), { force: true }); // the local history of sent events (a link is removed, never followed)
  c.write(messages.uninstallDone());
  return 0;
}
