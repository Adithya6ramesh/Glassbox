// Turn evidence at Stop: the turn's tool calls, counted from Claude Code's transcript, and how
// many of them this hook never checked. Only the two counts leave this file.
//
// The transcript format isn't a documented interface. What is relied on (checked against a live
// capture): one JSON object per line; the user's prompt is a line with type "user" and a string
// message.content; tool calls are content blocks { type: "tool_use", id } in "assistant" lines;
// results are { type: "tool_result", tool_use_id } in "user" lines; subagent lines carry
// isSidechain: true. Anything else (no file, a file outside Claude Code's projects folder, a link,
// no prompt line) is "unreadable": no guess is made, and the server never treats it as evidence.
import fs from "node:fs";
import path from "node:path";
import type { HookEnv } from "./context.js";
import { safeId } from "./store.js";

export interface TurnCounts { toolUses: number; unchecked: number; transcript: "read" | "unreadable" }

const UNREADABLE: TurnCounts = { toolUses: 0, unchecked: 0, transcript: "unreadable" };
const TAIL_BYTES = 4 * 1024 * 1024;
const MAX_COUNT = 100_000;

const isRecord = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);

/** The transcript file, if it is a regular file inside Claude Code's projects folder (no links anywhere). */
function transcriptFile(p: unknown, env: HookEnv): string | null {
  if (typeof p !== "string" || p === "" || !path.isAbsolute(p) || !p.endsWith(".jsonl")) return null;
  const projects = path.resolve(env.claudeConfigDir ?? path.join(env.homeDir, ".claude"), "projects");
  const fold = (s: string) => (env.platform === "linux" ? s : s.toLowerCase());
  const resolved = path.resolve(p);
  if (!fold(resolved).startsWith(fold(projects) + path.sep)) return null;
  try {
    const st = fs.lstatSync(resolved);
    if (!st.isFile()) return null; // a link is not a file here
    if (fold(fs.realpathSync.native(resolved)) !== fold(path.join(fs.realpathSync.native(projects), path.relative(projects, resolved)))) return null;
  } catch {
    return null;
  }
  return resolved;
}

/** The last TAIL_BYTES of the file, starting at a whole line. */
function tail(file: string): string | null {
  let fd: number;
  try { fd = fs.openSync(file, "r"); } catch { return null; }
  try {
    const size = fs.fstatSync(fd).size;
    const start = Math.max(0, size - TAIL_BYTES);
    const buf = Buffer.alloc(size - start);
    let n = 0;
    while (n < buf.length) {
      const r = fs.readSync(fd, buf, n, buf.length - n, start + n);
      if (r === 0) break;
      n += r;
    }
    let text = buf.subarray(0, n).toString("utf8");
    if (start > 0) text = text.slice(text.indexOf("\n") + 1);
    return text;
  } catch {
    return null;
  } finally {
    fs.closeSync(fd);
  }
}

export function turnCounts(transcriptPath: unknown, env: HookEnv, checked: ReadonlySet<string>): TurnCounts {
  try {
    const file = transcriptFile(transcriptPath, env);
    if (!file) return UNREADABLE;
    const text = tail(file);
    if (text === null) return UNREADABLE;
    const lines: Record<string, unknown>[] = [];
    for (const raw of text.split("\n")) {
      if (raw.trim() === "") continue;
      try { const o: unknown = JSON.parse(raw); if (isRecord(o)) lines.push(o); } catch { /* skip a line we can't parse */ }
    }
    const isPrompt = (o: Record<string, unknown>) => o["type"] === "user" && o["isSidechain"] !== true && isRecord(o["message"]) && typeof o["message"]["content"] === "string";
    let start = -1;
    for (let i = lines.length - 1; i >= 0; i--) if (isPrompt(lines[i] as Record<string, unknown>)) { start = i; break; }
    if (start < 0) return UNREADABLE;
    const ids = new Set<string>();
    for (const o of lines.slice(start + 1)) {
      if (o["isSidechain"] === true || !isRecord(o["message"]) || !Array.isArray(o["message"]["content"])) continue;
      for (const b of o["message"]["content"] as unknown[]) {
        if (!isRecord(b)) continue;
        if (b["type"] === "tool_use" && typeof b["id"] === "string") ids.add(b["id"]);
        if (b["type"] === "tool_result" && typeof b["tool_use_id"] === "string") ids.add(b["tool_use_id"]);
      }
      if (ids.size >= MAX_COUNT) break;
    }
    let unchecked = 0;
    for (const id of ids) if (!checked.has(safeId(id))) unchecked++; // the store keeps ids as safeId(id)
    return { toolUses: ids.size, unchecked, transcript: "read" };
  } catch {
    return UNREADABLE;
  }
}
