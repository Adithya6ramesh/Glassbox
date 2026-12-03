// confirm-settings, restore-settings and the first-run security summary (Phase 2 Step 3).
// Each shows the user what it is about to approve or restore, confirms with the second lock
// (human.ts), and then acts only on exactly the bytes it showed (a file swapped meanwhile is not
// approved or overwritten).
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  approvedSettingsBytes, approveIfUnchanged, hasSettingsSnapshot, listSettingsReviews, parseSettingsBytes, readSettingsFile, settingsFiles,
  type HookEnv, type SettingsFile,
} from "@glassbox-ai/hook";
import { isPlainRecord } from "@glassbox-ai/protocol";
import { shortPath, shown } from "./display.js";
import { confirmHuman, type HumanCheckEnv } from "./human.js";
import { messages } from "./messages.js";
import { securitySummary } from "./summary.js";

export interface CliCtx extends Omit<HumanCheckEnv, "env"> {
  hook: HookEnv;
  projectRoot: string;
  /** The process environment (for the second lock's agent markers). */
  procEnv: Readonly<Record<string, string | undefined>>;
}

const SCOPE: Record<string, string> = { user: "User", project: "Project", local: "Local project", managed: "Managed" };
const human = (c: CliCtx, cmd: string) => confirmHuman({ ...c, env: c.procEnv }, cmd);
/** A file name for messages: ./… or ~/…, never the full path. */
export const sp = (c: CliCtx, file: string) => shortPath(file, c.hook.homeDir, c.projectRoot, c.hook.platform !== "linux");

function readNow(file: string): Buffer | null | "unreadable" {
  try {
    return readSettingsFile(file);
  } catch {
    return "unreadable";
  }
}

function writeSummary(c: CliCtx, f: SettingsFile, bytes: Buffer | null | "unreadable"): boolean {
  c.write(messages.summaryLevel(SCOPE[f.scope] ?? f.scope, sp(c, f.path)));
  if (bytes === "unreadable" || (bytes !== null && !parseSettingsBytes(bytes).ok)) {
    c.write(messages.summaryItem("!", messages.unreadableSettings()));
    return true;
  }
  if (bytes === null) { c.write(messages.summaryItem("  File", messages.label.deleted)); return false; }
  const p = parseSettingsBytes(bytes);
  const items = p.ok ? securitySummary(p.value) : [];
  if (items.length === 0) c.write(messages.summaryNothing());
  for (const it of items) c.write(messages.summaryItem(`${it.danger ? "! " : "  "}${it.label}`, it.value));
  return items.some((i) => i.danger);
}

/** `glassbox confirm-settings`: approve the settings changes that put sessions in strict mode. */
export async function confirmSettingsCommand(c: CliCtx): Promise<number> {
  const { reviews, unsafe } = listSettingsReviews(c.hook, c.projectRoot);
  if (unsafe) { c.write(messages.reviewUnsafe()); return 1; }
  if (reviews.length === 0) { c.write(messages.reviewNothing()); return 0; }
  c.write(messages.reviewIntro(reviews.length));
  const shownBytes = new Map<string, Buffer | null | "unreadable">();
  for (const r of reviews) {
    const bytes = readNow(r.path);
    shownBytes.set(r.path, bytes);
    c.write(messages.reviewFile(SCOPE[r.scope] ?? r.scope, sp(c, r.path)));
    if (r.changedKeys.length > 0) c.write(messages.reviewChanged(r.changedKeys.map((k) => shown(k, 128)).join(", ")));
    if (r.blockedEarlier) c.write(messages.reviewBlockedEarlier());
    writeSummary(c, { scope: r.scope, path: r.path }, bytes);
  }
  c.write(messages.summaryDangerNote());
  c.write(messages.reviewAdvice());
  if (!(await human(c, "confirm-settings")).ok) return 1;
  let n = 0;
  for (const r of reviews) {
    const b = shownBytes.get(r.path);
    if (b === undefined || b === "unreadable") continue;
    const res = approveIfUnchanged(c.hook, r.path, b);
    if (res === "approved") n++;
    else c.write(messages.changedWhileConfirming(sp(c, r.path)));
  }
  c.write(messages.reviewConfirmed(n));
  return n === reviews.length ? 0 : 1;
}

/** The first-run security summary: every settings file without an approved snapshot. */
export async function firstRunSummary(c: CliCtx, cmd: string, all = false): Promise<"approved" | "nothing" | "declined"> {
  const files = settingsFiles(c.hook, c.projectRoot).filter((f) => all || !hasSettingsSnapshot(c.hook, f.path));
  const present = files.map((f) => ({ f, bytes: readNow(f.path) })).filter((x) => x.bytes !== null);
  if (present.length === 0) return "nothing";
  c.write(messages.summaryIntro());
  let danger = false;
  for (const { f, bytes } of present) danger = writeSummary(c, f, bytes) || danger;
  if (danger) c.write(messages.summaryDangerNote());
  if (!(await human(c, cmd)).ok) { c.write(messages.summaryNotApproved()); return "declined"; }
  let ok = true;
  for (const { f, bytes } of present) {
    if (bytes === "unreadable") { ok = false; continue; }
    if (approveIfUnchanged(c.hook, f.path, bytes) !== "approved") { ok = false; c.write(messages.changedWhileConfirming(sp(c, f.path))); }
  }
  c.write(ok ? messages.summaryApproved() : messages.summaryNotApproved());
  return ok ? "approved" : "declined";
}

// ── restore-settings ───────────────────────────────────────────────────────────────────────

const parse = (b: Buffer | null): Record<string, unknown> => {
  if (b === null) return {};
  const p = parseSettingsBytes(b);
  return p.ok ? p.value : {};
};

/** Key-level differences, with values (shown locally only, masked and escaped). */
export function settingsDiff(current: Record<string, unknown>, approved: Record<string, unknown>): string[] {
  const lines: string[] = [];
  const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);
  const keys = [...new Set([...Object.keys(current), ...Object.keys(approved)])].sort();
  for (const k of keys) {
    const a = Object.hasOwn(current, k) ? current[k] : undefined;
    const b = Object.hasOwn(approved, k) ? approved[k] : undefined;
    if (same(a, b)) continue;
    if (isPlainRecord(a) && isPlainRecord(b)) {
      for (const sub of [...new Set([...Object.keys(a), ...Object.keys(b)])].sort()) {
        const x = Object.hasOwn(a, sub) ? a[sub] : undefined;
        const y = Object.hasOwn(b, sub) ? b[sub] : undefined;
        if (same(x, y)) continue;
        const name = shown(`${k}.${sub}`, 128);
        if (x !== undefined) lines.push(`  - ${name} = ${shown(x)}`);
        if (y !== undefined) lines.push(`  + ${name} = ${shown(y)}`);
      }
      continue;
    }
    if (a !== undefined) lines.push(`  - ${shown(k, 128)} = ${shown(a)}`);
    if (b !== undefined) lines.push(`  + ${shown(k, 128)} = ${shown(b)}`);
  }
  return lines.slice(0, 400);
}

const samePath = (c: CliCtx, a: string, b: string) => {
  const n = (p: string) => (c.hook.platform === "linux" ? path.resolve(p) : path.resolve(p).toLowerCase());
  return n(a) === n(b);
};

/** `glassbox restore-settings [file]`: put back the last approved version of a settings file. */
export async function restoreSettingsCommand(c: CliCtx, fileArg?: string): Promise<number> {
  const candidates = settingsFiles(c.hook, c.projectRoot).filter((f) => f.scope !== "managed");
  let target: SettingsFile | undefined;
  if (fileArg !== undefined) {
    target = candidates.find((f) => samePath(c, f.path, path.resolve(c.projectRoot, fileArg)));
    if (!target) { c.write(messages.restoreNoSnapshot(sp(c, path.resolve(c.projectRoot, fileArg)))); return 1; }
  } else {
    const differing = candidates.filter((f) => {
      const appr = approvedSettingsBytes(c.hook, f.path);
      const cur = readNow(f.path);
      return appr !== null && !(cur instanceof Buffer && cur.equals(appr));
    });
    if (differing.length > 1) { c.write(messages.restorePick(sp(c, (differing[0] as SettingsFile).path), differing.map((f) => `  ${sp(c, f.path)}\n`).join(""))); return 2; }
    target = differing[0];
    if (!target) { c.write(messages.reviewNothing()); return 0; }
  }
  const approved = approvedSettingsBytes(c.hook, target.path);
  if (approved === null) { c.write(messages.restoreNoSnapshot(sp(c, target.path))); return 1; }
  const before = readNow(target.path);
  if (before instanceof Buffer && before.equals(approved)) { c.write(messages.restoreSame(sp(c, target.path))); return 0; }

  c.write(messages.restoreIntro(sp(c, target.path)));
  for (const line of settingsDiff(parse(before instanceof Buffer ? before : null), parse(approved))) c.write(`${line}\n`);
  if (!(await human(c, "restore-settings")).ok) return 1;

  // Only overwrite what was shown: if the file changed meanwhile, stop.
  const now = readNow(target.path);
  const unchanged = (now === null && before === null) || (now instanceof Buffer && before instanceof Buffer && now.equals(before));
  if (!unchanged) { c.write(messages.changedWhileConfirming(sp(c, target.path))); return 1; }
  writeSettingsFile(target.path, approved);
  approveIfUnchanged(c.hook, target.path, approved);
  c.write(messages.restoreDone(sp(c, target.path)));
  return 0;
}

/** Write a settings file whole (temp file in the same folder, then rename), keeping its mode. */
function writeSettingsFile(file: string, bytes: Buffer): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  let mode = 0o600;
  try {
    mode = fs.statSync(file).mode & 0o777;
  } catch {
    // new file
  }
  const tmp = path.join(path.dirname(file), `.${path.basename(file)}.${crypto.randomBytes(4).toString("hex")}.tmp`);
  fs.writeFileSync(tmp, bytes, { flag: "wx", mode });
  fs.renameSync(tmp, file);
}
