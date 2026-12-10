// The batch uploader (plan §1, §2.2, §3, §6.3, §6.5).
//
//   spool/*.jsonl  (hook)  ──fill──▶  outbox/<seq>.json (deviceSeq assigned)  ──send──▶  POST /api/v1/events
//
// One uploader per machine (uploader.lock, O_EXCL; stale after 10 min or when its process is gone).
// Every spool line is re-validated with the protocol schema and redacted again before it can be
// sent (defence in depth: the hook already did both). The device token is read only here, only
// into the Authorization header; redirects are never followed, so it can't be sent elsewhere.
// A batch keeps its eventIds and deviceSeqs across retries (the server dedupes by eventId).
import fs from "node:fs";
import path from "node:path";
import * as v from "valibot";
import { ENGINE_VERSION, redact, type TrustedKey } from "@glassbox-ai/engine";
import { eventSessionId, HOOK_VERSION, ulid } from "@glassbox-ai/hook";
import { DeviceToken, EventBatch, EventBatchResponse, isPlainRecord, LIMITS, ServerUrl, SpoolEvent } from "@glassbox-ai/protocol";
import { keepHistory } from "./history.js";
import { refreshRules, RULES_EVERY_MS } from "./rules.js";
import { check, ensureDir, log, readJson, readText, removeFile, UnsafeState, writeAtomic } from "./state.js";

export const BATCH_MAX_EVENTS = LIMITS.batchEvents;
export const BATCH_MAX_BYTES = LIMITS.batchBytes;
/** A lock not refreshed for this long belongs to a dead or stuck uploader. */
export const LOCK_STALE_MS = 10 * 60_000;
export const RETRY_AFTER_MAX_MS = 3600_000;
const BACKOFF_MIN_MS = 5_000;
const BACKOFF_MAX_MS = 5 * 60_000;
/** Consecutive failed sends before this run gives up (the next kick tries again). */
const MAX_FAILURES = 8;
const REQUEST_TIMEOUT_MS = 30_000;
/** Spool files read per round (bounded memory). */
const FILES_PER_ROUND = 200;

export interface UploaderEnv {
  glassboxHome: string;
  /** Default: the global fetch. */
  fetch?: typeof fetch;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  /** Heartbeat interval while a session is active (60 s). */
  heartbeatMs?: number;
  /** A session counts as active if its folder changed this recently (10 min). */
  activeWindowMs?: number;
  /** Exit after this long with nothing to send and no active session (10 min). */
  idleExitMs?: number;
  /** How often to look at the spool while running (5 s). */
  pollMs?: number;
  /** How often to ask for new rules while a session is active (1 h; the first time straight away). */
  rulesEveryMs?: number;
  /** Tests only: keys to trust for fetched rulesets instead of the engine's embedded ones. */
  trustedKeys?: readonly TrustedKey[];
  /** Tests only: the engine version sent when fetching rules. */
  engineVersion?: string;
}

export type UploaderStatus = "done" | "locked" | "not-logged-in" | "bad-config" | "revoked" | "unsafe-state" | "retry-later";
export interface UploaderResult { status: UploaderStatus; sent: number; invalid: number }

type SendResult = { kind: "ok" } | { kind: "revoked" } | { kind: "retry"; afterMs?: number };

export async function runUploader(env: UploaderEnv): Promise<UploaderResult> {
  const home = env.glassboxHome;
  const now = env.now ?? (() => Date.now());
  const sleep = env.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const fetchFn = env.fetch ?? fetch;
  const heartbeatMs = env.heartbeatMs ?? 60_000;
  const activeWindowMs = env.activeWindowMs ?? 10 * 60_000;
  const idleExitMs = env.idleExitMs ?? 10 * 60_000;
  const pollMs = env.pollMs ?? 5_000;
  const result: UploaderResult = { status: "done", sent: 0, invalid: 0 };

  let lockHeld = false;
  const lockFile = path.join(home, "uploader.lock");
  try {
    // ── Configuration ──
    const cfg = readJson(path.join(home, "config.json"));
    const token = readText(path.join(home, "device.key"), 4096)?.trim() ?? "";
    if (token === "") return { ...result, status: "not-logged-in" };
    const server = isPlainRecord(cfg) ? cfg["server"] : undefined;
    if (!v.is(ServerUrl, server) || !v.is(DeviceToken, token)) return { ...result, status: "bad-config" };
    if (check(path.join(home, "revoked.json"), "file") === "ok") return { ...result, status: "revoked" };
    const url = `${server.replace(/\/+$/, "")}/api/v1/events`;

    // ── Lock ──
    if (!acquireLock(lockFile, now)) return { ...result, status: "locked" };
    lockHeld = true;
    const refresh = () => { try { fs.utimesSync(lockFile, now() / 1000, now() / 1000); } catch { /* re-checked next round */ } };
    const sleepRefreshing = async (ms: number) => {
      for (let left = ms; left > 0; left -= 60_000) { await sleep(Math.min(left, 60_000)); refresh(); }
    };

    keepHistory(home, [], now()); // prune: old events go even when nothing new is sent
    let backoff = 0;
    let failures = 0;
    let lastBusy = now();
    let nextBeat = now();
    let nextRules = now();
    for (;;) {
      refresh();
      result.invalid += fillOutbox(home);
      const sent = await sendOutbox(home, url, token, fetchFn, result, now);
      if (sent.kind === "revoked") {
        writeAtomic(path.join(home, "revoked.json"), JSON.stringify({ at: new Date(now()).toISOString() }));
        log(home, { event: "revoked" });
        return { ...result, status: "revoked" };
      }
      if (sent.kind === "retry") {
        failures++;
        if (failures >= MAX_FAILURES) { log(home, { event: "gave-up", failures }); return { ...result, status: "retry-later" }; }
        backoff = Math.min(BACKOFF_MAX_MS, backoff === 0 ? BACKOFF_MIN_MS : backoff * 2);
        const wait = sent.afterMs ?? backoff;
        log(home, { event: "retry", waitMs: wait });
        await sleepRefreshing(wait);
        continue;
      }
      failures = 0;
      backoff = 0;

      const active = activeSessions(home, now(), activeWindowMs);
      if (active.length > 0 && now() >= nextRules) {
        await refreshRules({ home, server, token, fetch: fetchFn, nowMs: now(), sessions: active, trustedKeys: env.trustedKeys, engineVersion: env.engineVersion });
        nextRules = now() + (env.rulesEveryMs ?? RULES_EVERY_MS);
        continue; // send any notices now
      }
      if (active.length > 0 && now() >= nextBeat) {
        writeHeartbeats(home, active, now());
        nextBeat = now() + heartbeatMs;
        continue; // send them now
      }
      if (active.length > 0 || hasWork(home)) lastBusy = now();
      else if (now() - lastBusy >= idleExitMs) return result;
      await sleepRefreshing(pollMs);
    }
  } catch (e) {
    if (e instanceof UnsafeState) { log(home, { event: "unsafe-state" }); return { ...result, status: "unsafe-state" }; }
    throw e;
  } finally {
    if (lockHeld) releaseLock(lockFile);
  }
}

// ── Lock ───────────────────────────────────────────────────────────────────────────────────

function alive(pid: unknown): boolean {
  if (typeof pid !== "number" || !Number.isSafeInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "EPERM";
  }
}

function acquireLock(file: string, now: () => number): boolean {
  for (let attempt = 0; attempt < 2; attempt++) {
    check(file, "file"); // a link throws
    try {
      fs.writeFileSync(file, JSON.stringify({ pid: process.pid, startedAt: now() }), { flag: "wx", mode: 0o600 });
      return true;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
    }
    const info = readJson(file, 4096);
    let mtime: number;
    try { mtime = fs.statSync(file).mtimeMs; } catch { continue; }
    const stale = now() - mtime > LOCK_STALE_MS || !alive(isPlainRecord(info) ? info["pid"] : undefined);
    if (!stale) return false;
    try { fs.unlinkSync(file); } catch { return false; }
  }
  return false;
}

function releaseLock(file: string): void {
  try {
    const info = readJson(file, 4096);
    if (isPlainRecord(info) && info["pid"] === process.pid) fs.unlinkSync(file);
  } catch {
    // stale-lock rules clean it up
  }
}

// ── Spool → outbox ─────────────────────────────────────────────────────────────────────────

const STATE_FILE = "uploader-state.json";
const seqWidth = 15;

/** Validate and redact one spool line again. Null if it isn't a valid event. */
function cleanEvent(line: string): v.InferOutput<typeof SpoolEvent> | null {
  let raw: unknown;
  try {
    raw = JSON.parse(line);
  } catch {
    return null;
  }
  const first = v.safeParse(SpoolEvent, raw);
  if (!first.success) return null;
  const e = first.output;
  const again = { ...e, summary: redact(e.summary).value, ...(e.content ? { content: redact(e.content).value } : {}) };
  const second = v.safeParse(SpoolEvent, again);
  return second.success ? second.output : null;
}

/** Move spool events into outbox batches with deviceSeq assigned. Returns the number of invalid lines. */
function fillOutbox(home: string): number {
  const spool = path.join(home, "spool");
  if (check(spool, "dir") === "missing") return 0;
  const outbox = path.join(home, "outbox");
  ensureDir(outbox);
  const names = fs.readdirSync(spool).filter((n) => n.endsWith(".jsonl")).sort().slice(0, FILES_PER_ROUND);
  if (names.length === 0) return 0;

  let invalid = 0;
  const events: v.InferOutput<typeof SpoolEvent>[] = [];
  const consumed: string[] = [];
  for (const n of names) {
    const file = path.join(spool, n);
    let text: string | null;
    try {
      text = readText(file, 16 * 1024 * 1024);
    } catch (e) {
      if (e instanceof UnsafeState) { invalid++; consumed.push(file); continue; }
      throw e;
    }
    if (text === null) continue;
    for (const line of text.split("\n")) {
      if (!line.trim()) continue;
      const e = cleanEvent(line);
      if (e === null) invalid++;
      else events.push(e);
    }
    consumed.push(file);
  }

  // Reserve the deviceSeq range first: a crash leaves a gap (visible server-side), never a reuse.
  const st = readJson(path.join(home, STATE_FILE), 4096);
  const first = isPlainRecord(st) && typeof st["nextSeq"] === "number" && Number.isSafeInteger(st["nextSeq"]) && st["nextSeq"] >= 0 ? st["nextSeq"] : 0;
  writeAtomic(path.join(home, STATE_FILE), JSON.stringify({ nextSeq: first + events.length }));

  let seq = first;
  let batch: object[] = [];
  let bytes = 16;
  const flush = () => {
    if (batch.length === 0) return;
    const body = JSON.stringify({ events: batch });
    const startSeq = (batch[0] as { deviceSeq: number }).deviceSeq;
    writeAtomic(path.join(outbox, `${String(startSeq).padStart(seqWidth, "0")}.json`), body);
    batch = [];
    bytes = 16;
  };
  for (const e of events) {
    const withSeq = { ...e, deviceSeq: seq++ };
    const size = Buffer.byteLength(JSON.stringify(withSeq)) + 1;
    if (batch.length >= BATCH_MAX_EVENTS || bytes + size > BATCH_MAX_BYTES) flush();
    batch.push(withSeq);
    bytes += size;
  }
  flush();
  for (const f of consumed) removeFile(f);
  return invalid;
}

function hasWork(home: string): boolean {
  const count = (dir: string, ext: string) => {
    try {
      return fs.readdirSync(path.join(home, dir)).some((n) => n.endsWith(ext));
    } catch {
      return false;
    }
  };
  return count("spool", ".jsonl") || count("outbox", ".json");
}

// ── Outbox → server ────────────────────────────────────────────────────────────────────────

async function sendOutbox(home: string, url: string, token: string, fetchFn: typeof fetch, result: UploaderResult, now: () => number): Promise<SendResult> {
  const outbox = path.join(home, "outbox");
  if (check(outbox, "dir") === "missing") return { kind: "ok" };
  for (let guard = 0; guard < 10_000; guard++) {
    const name = fs.readdirSync(outbox).filter((n) => n.endsWith(".json")).sort()[0];
    if (name === undefined) return { kind: "ok" };
    const file = path.join(outbox, name);
    const batch = v.safeParse(EventBatch, readJson(file, 2 * BATCH_MAX_BYTES));
    if (!batch.success) { log(home, { event: "outbox-invalid" }); removeFile(file); continue; }
    const r = await post(url, token, JSON.stringify(batch.output), fetchFn);
    switch (r.kind) {
      case "ok":
        log(home, { event: "sent", accepted: r.response.accepted, duplicates: r.response.duplicates, rejected: r.response.rejected.map((x) => x.code).slice(0, 50) });
        result.sent += batch.output.events.length;
        keepHistory(home, batch.output.events, now()); // before the batch is removed: a crash in between repeats an entry (deduped by eventId), never loses one
        removeFile(file);
        continue;
      case "split": {
        const evs = batch.output.events;
        if (evs.length <= 1) { log(home, { event: "dropped", status: 413 }); removeFile(file); continue; }
        const half = Math.ceil(evs.length / 2);
        const nameOf = (part: typeof evs) => `${String(part[0]?.deviceSeq ?? 0).padStart(seqWidth, "0")}.json`;
        const a = evs.slice(0, half);
        const b = evs.slice(half);
        writeAtomic(path.join(outbox, nameOf(b)), JSON.stringify({ events: b }));
        writeAtomic(path.join(outbox, nameOf(a)), JSON.stringify({ events: a })); // same name as the original (it starts the batch)
        if (nameOf(a) !== name) removeFile(file);
        continue;
      }
      case "drop":
        log(home, { event: "dropped", status: r.status });
        removeFile(file);
        continue;
      case "revoked":
        return { kind: "revoked" };
      case "retry":
        return r.afterMs !== undefined ? { kind: "retry", afterMs: r.afterMs } : { kind: "retry" };
    }
  }
  return { kind: "ok" };
}

type PostResult =
  | { kind: "ok"; response: v.InferOutput<typeof EventBatchResponse> }
  | { kind: "split" } | { kind: "drop"; status: number } | { kind: "revoked" } | { kind: "retry"; afterMs?: number };

async function post(url: string, token: string, body: string, fetchFn: typeof fetch): Promise<PostResult> {
  let res: Response;
  try {
    res = await fetchFn(url, {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body,
      redirect: "error", // never follow: the token must not reach another host
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
  } catch {
    return { kind: "retry" };
  }
  const s = res.status;
  if (s >= 200 && s < 300) {
    let json: unknown;
    try {
      json = await res.json();
    } catch {
      return { kind: "retry" };
    }
    const parsed = v.safeParse(EventBatchResponse, json);
    return parsed.success ? { kind: "ok", response: parsed.output } : { kind: "retry" };
  }
  await res.body?.cancel().catch(() => undefined);
  if (s === 401 || s === 403) return { kind: "revoked" };
  if (s === 413) return { kind: "split" };
  if (s === 429) {
    const ra = retryAfterMs(res.headers.get("retry-after"));
    return ra !== undefined ? { kind: "retry", afterMs: ra } : { kind: "retry" };
  }
  if (s >= 500 || s < 200 || (s >= 300 && s < 400) || s === 408) return { kind: "retry" };
  return { kind: "drop", status: s };
}

/** Retry-After in seconds or as an HTTP date, clamped to [1 s, 1 h]. */
export function retryAfterMs(h: string | null): number | undefined {
  if (h === null) return undefined;
  const t = h.trim();
  let ms: number;
  if (/^\d{1,12}$/.test(t)) ms = Number(t) * 1000;
  else {
    const d = Date.parse(t);
    if (Number.isNaN(d)) return undefined;
    ms = d - Date.now();
  }
  return Math.min(RETRY_AFTER_MAX_MS, Math.max(1000, ms));
}

// ── Heartbeat ──────────────────────────────────────────────────────────────────────────────

interface ActiveSession { sessionId: string; mode: "autopilot" | "balanced" | "strict"; project: { idHash: string; label: string } }

/** Sessions whose folder changed within the window and that have a readable meta.json. */
function activeSessions(home: string, nowMs: number, windowMs: number): ActiveSession[] {
  const root = path.join(home, "sessions");
  let names: string[];
  try {
    if (check(root, "dir") === "missing") return [];
    names = fs.readdirSync(root);
  } catch {
    return [];
  }
  const out: ActiveSession[] = [];
  for (const n of names.slice(0, 1000)) {
    const dir = path.join(root, n);
    try {
      if (check(dir, "dir") !== "ok") continue;
      const newest = Math.max(...["", "meta.json", "signals.jsonl", "pending"].map((c) => {
        try { return fs.lstatSync(path.join(dir, c)).mtimeMs; } catch { return 0; }
      }));
      if (nowMs - newest > windowMs) continue;
      const meta = readJson(path.join(dir, "meta.json"), 4096);
      if (!isPlainRecord(meta) || typeof meta["sessionId"] !== "string") continue;
      const mode = meta["mode"];
      const project = meta["project"];
      if ((mode !== "autopilot" && mode !== "balanced" && mode !== "strict") || !isPlainRecord(project)) continue;
      out.push({ sessionId: meta["sessionId"], mode, project: project as ActiveSession["project"] });
    } catch {
      // skip what can't be trusted
    }
  }
  return out;
}

function writeHeartbeats(home: string, sessions: ActiveSession[], nowMs: number): void {
  const lines: string[] = [];
  for (const s of sessions) {
    const e = v.safeParse(SpoolEvent, {
      v: 1, eventId: ulid(nowMs), ts: new Date(nowMs).toISOString(), sessionId: eventSessionId(s.sessionId), kind: "heartbeat",
      summary: {}, timing: { totalMs: 0, engineMs: 0 }, versions: { plugin: HOOK_VERSION, engine: ENGINE_VERSION, ruleset: "baseline" },
      mode: s.mode, degraded: false, project: s.project,
    });
    if (e.success) lines.push(JSON.stringify(e.output));
  }
  if (lines.length === 0) return;
  writeAtomic(path.join(home, "spool", `${nowMs}-${process.pid}-heartbeat.jsonl`), lines.join("\n") + "\n");
}
