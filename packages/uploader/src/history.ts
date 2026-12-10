// A local history of the events this computer has uploaded, for `glassbox tail` (Step 5 finding
// F-1: once a computer is paired, sent events leave the spool and outbox, so `tail` showed nothing).
//
//   ~/.glassbox/history.jsonl   one event per line, the same redacted metadata that was uploaded
//
// - What happened only: heartbeats aren't kept (one a minute would push out everything else),
//   nor rules notices (`tail` reads those from rules/log.jsonl).
// - Never opt-in content: `content` is removed before anything is written (and again when read).
// - At most the last 500 events or 7 days, whichever is smaller; pruned on every write, when the
//   uploader starts, and again when read. Events dated more than a day in the future are dropped.
// - Owner-only: written whole (temp file, then rename) with mode 600 inside the owner-only
//   ~/.glassbox; never through a link or into another user's file (state.ts). The engine denies the
//   agent any write, edit or removal under ~/.glassbox (self-protection).
// - Never blocks an upload: a problem with this file is logged (no content) and skipped.
// - Removed by `glassbox uninstall`.
import path from "node:path";
import * as v from "valibot";
import { LIMITS, SpoolEvent } from "@glassbox-ai/protocol";
import { log, readText, writeAtomic } from "./state.js";

export const HISTORY_FILE = "history.jsonl";
export const HISTORY_MAX_EVENTS = 500;
export const HISTORY_MAX_AGE_MS = 7 * 24 * 3600_000;
const FUTURE_SKEW_MS = 24 * 3600_000;
const NOT_KEPT: ReadonlySet<string> = new Set(["heartbeat", "rules"]);
/** 500 events at the protocol's size limit, plus room; anything larger isn't read. */
const HISTORY_MAX_BYTES = HISTORY_MAX_EVENTS * LIMITS.eventBytes + 1024 * 1024;

export type HistoryEvent = v.InferOutput<typeof SpoolEvent>;

/** The event as kept: validated, without opt-in content or the upload's deviceSeq. Null if invalid. */
function asKept(raw: unknown): HistoryEvent | null {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return null;
  const rest: Record<string, unknown> = { ...(raw as Record<string, unknown>) };
  delete rest["content"];
  delete rest["deviceSeq"];
  const p = v.safeParse(SpoolEvent, rest);
  return p.success && !NOT_KEPT.has(p.output.kind) ? p.output : null;
}

/** Keep the newest events within the window, at most 500, oldest first, one per eventId. */
function prune(events: HistoryEvent[], now: number): HistoryEvent[] {
  const seen = new Set<string>();
  const kept: HistoryEvent[] = [];
  for (const e of events) {
    const t = Date.parse(e.ts);
    if (!Number.isFinite(t) || t < now - HISTORY_MAX_AGE_MS || t > now + FUTURE_SKEW_MS) continue;
    if (seen.has(e.eventId)) continue;
    seen.add(e.eventId);
    kept.push(e);
  }
  kept.sort((a, b) => a.ts.localeCompare(b.ts) || a.eventId.localeCompare(b.eventId));
  return kept.slice(-HISTORY_MAX_EVENTS);
}

function parse(text: string): HistoryEvent[] {
  const out: HistoryEvent[] = [];
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    let raw: unknown;
    try { raw = JSON.parse(line); } catch { continue; }
    const e = asKept(raw);
    if (e) out.push(e);
  }
  return out;
}

/** The kept history, pruned, for `glassbox tail`. Empty if missing, unreadable, too large, a link or another user's file. */
export function readHistory(home: string, now = Date.now()): HistoryEvent[] {
  try {
    const text = readText(path.join(home, HISTORY_FILE), HISTORY_MAX_BYTES);
    return text === null ? [] : prune(parse(text), now);
  } catch {
    return [];
  }
}

/**
 * Add uploaded events to the history and prune it (no events: prune only, writing only if
 * something changed). Never throws: a problem is logged and the history is left as it was.
 */
export function keepHistory(home: string, uploaded: readonly unknown[], now = Date.now()): void {
  const file = path.join(home, HISTORY_FILE);
  try {
    const text = readText(file, HISTORY_MAX_BYTES);
    const before = text === null ? [] : parse(text);
    const added = uploaded.map(asKept).filter((e): e is HistoryEvent => e !== null);
    const after = prune([...before, ...added], now);
    if (text === null && after.length === 0) return;
    const out = after.map((e) => JSON.stringify(e)).join("\n") + (after.length ? "\n" : "");
    if (out === text) return;
    writeAtomic(file, out);
  } catch (e) {
    log(home, { event: "history-skipped", reason: e instanceof Error ? e.message.slice(0, 80) : "error" });
  }
}
