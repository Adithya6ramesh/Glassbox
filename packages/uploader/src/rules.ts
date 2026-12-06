// Fetching signed rulesets (plan §14.3). While a session is active the uploader asks the server
// for each channel once an hour:
//
//   GET /api/v1/rules?channel=<baseline|private>&engine=<x.y.z>   (device token, If-None-Match)
//
// 200: the full check (loadRuleset: signature, schema, validation, self-tests, high-water mark,
// engine version). Saved to ~/.glassbox/rules/<channel>.json only if it passed cleanly and is for
// the channel asked for; the hook then uses it (light check on every call). 204/304/404 and
// network errors: nothing new, the rules in use stay. Redirects are never followed (the token must
// not reach another host) and an answer over 4 MiB is not read.
//
// What happened is recorded once per ruleset as a "rules" notice: in rules/log.jsonl (for
// `glassbox tail`) and as a "rules" event in every active session (for the server timeline).
// Tampered, revoked-key, downgrade and invalid rulesets are refused and the old rules stay in force;
// an unknown key or a newer engine requirement means "needs a newer Glassbox" (quiet). An expired
// ruleset in use stays in force and is reported once.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import * as v from "valibot";
import { ENGINE_VERSION } from "@glassbox-ai/engine";
import { loadRuleset, type LoadedRuleset, type TrustedKey } from "@glassbox-ai/engine/ruleset";
import { verifyRuleset } from "@glassbox-ai/engine/ruleset-verify";
import { eventSessionId, HOOK_VERSION, nativeEd25519Verify, readRulesState, RULES_LOG_FILE, RULES_STATE_FILE, rulesDir, rulesFile, ulid, type ChannelState, type RulesState } from "@glassbox-ai/hook";
import { EngineVersionParam, RULES_CHANNELS, RULES_MAX_BYTES, RULES_PATH, SpoolEvent, type RulesChannel, type RulesNotice } from "@glassbox-ai/protocol";
import { check, ensureDir, log, readText, UnsafeState, writeAtomic } from "./state.js";

/** How often to ask for new rules while a session is active. */
export const RULES_EVERY_MS = 3600_000;
const REQUEST_TIMEOUT_MS = 30_000;
const LOG_MAX_BYTES = 64 * 1024;
const LOG_KEEP_LINES = 100;
const NOTIFIED_KEEP = 200;
const PENDING_KEEP = 50;

export interface RulesSession { sessionId: string; mode: "autopilot" | "balanced" | "strict"; project: { idHash: string; label: string } }

export interface RulesEnv {
  home: string;
  server: string;
  token: string;
  fetch: typeof fetch;
  nowMs: number;
  /** Sessions to attach notices to (none: kept until one is active). */
  sessions: RulesSession[];
  /** Tests only: keys to trust instead of the engine's embedded ones. */
  trustedKeys?: readonly TrustedKey[] | undefined;
  /** Tests only: the engine version to report (default: this engine). */
  engineVersion?: string | undefined;
}

/** The engine version as sent: x.y.z, without a pre-release suffix. Null if there is none. */
export function engineParam(version: string): string | null {
  const m = /^\d+\.\d+\.\d+/.exec(version);
  return m && v.is(EngineVersionParam, m[0]) ? m[0] : null;
}

type Fetched = { kind: "nothing" } | { kind: "body"; text: string; etag: string | undefined };

async function fetchChannel(e: RulesEnv, channel: RulesChannel, engine: string, prev: ChannelState | undefined): Promise<Fetched> {
  const url = `${e.server.replace(/\/+$/, "")}${RULES_PATH}?channel=${channel}&engine=${engine}`;
  // Ask "has it changed?" only when the last answer was judged by this engine version, and the
  // saved file it produced is still there.
  const sendTag = prev?.etag !== undefined && prev.etagEngine === engine && (prev.saved !== true || check(rulesFile(e.home, channel), "file") === "ok");
  let res: Response;
  try {
    res = await e.fetch(url, {
      method: "GET",
      headers: { authorization: `Bearer ${e.token}`, accept: "application/json", ...(sendTag ? { "if-none-match": prev.etag as string } : {}) },
      redirect: "error",
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
  } catch {
    log(e.home, { event: "rules-fetch", channel, result: "network" });
    return { kind: "nothing" };
  }
  if (res.status !== 200) {
    await res.body?.cancel().catch(() => undefined);
    if (res.status !== 304 && res.status !== 204 && res.status !== 404) log(e.home, { event: "rules-fetch", channel, status: res.status });
    return { kind: "nothing" };
  }
  const declared = Number(res.headers.get("content-length") ?? "0");
  if (declared > RULES_MAX_BYTES) {
    await res.body?.cancel().catch(() => undefined);
    log(e.home, { event: "rules-fetch", channel, result: "too-large" });
    return { kind: "nothing" };
  }
  const bytes = await readCapped(res, RULES_MAX_BYTES);
  if (bytes === null) {
    log(e.home, { event: "rules-fetch", channel, result: "too-large" });
    return { kind: "nothing" };
  }
  const etag = res.headers.get("etag") ?? undefined;
  return { kind: "body", text: new TextDecoder("utf-8", { fatal: false }).decode(bytes), etag: etag !== undefined && /^[\x21-\x7e]{1,200}$/.test(etag) ? etag : undefined };
}

/** The body, or null when it is bigger than `max` (reading stops there). */
async function readCapped(res: Response, max: number): Promise<Uint8Array | null> {
  if (!res.body) return new Uint8Array(0);
  const reader = res.body.getReader();
  const parts: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > max) { await reader.cancel().catch(() => undefined); return null; }
      parts.push(value);
    }
  } catch {
    return null;
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

type Judged = { save: boolean; notices: RulesNotice[] };

/** What the full check's result means for this channel. */
export function judge(r: LoadedRuleset, channel: RulesChannel): Judged {
  const revoked = r.revokedKeyIds && r.revokedKeyIds.length > 0 ? [{ channel, outcome: "revoked-key" as const, keyIds: [...r.revokedKeyIds].slice(0, 10) }] : [];
  if (r.status === "ok" && r.channel === channel) return { save: true, notices: [...revoked, { channel, outcome: "updated", sequence: r.sequence }] };
  if (r.status === "ok" || r.status === "loaded-with-errors") return { save: false, notices: [...revoked, { channel, outcome: "invalid" }] };
  if (r.protectionDegraded) return { save: false, notices: [...revoked, { channel, outcome: r.degradedCause === "downgrade" ? "downgrade" : "tampered" }] };
  if (r.newerEngineNeeded !== undefined) return { save: false, notices: [...revoked, { channel, outcome: "needs-newer-glassbox" }] };
  if (revoked.length > 0) return { save: false, notices: revoked };
  return { save: false, notices: [{ channel, outcome: "invalid" }] };
}

const noticeKey = (n: RulesNotice, bodyHash: string) =>
  `${n.channel}:${n.outcome}:${n.outcome === "updated" || n.outcome === "expired" ? String(n.sequence) : bodyHash}`;

/** Fetch both channels, save what passes, record notices. Never throws; a link in ~/.glassbox/rules stops only this. */
export async function refreshRules(e: RulesEnv): Promise<void> {
  try {
    await refresh(e);
  } catch (err) {
    log(e.home, { event: err instanceof UnsafeState ? "rules-unsafe" : "rules-error" });
  }
}

async function refresh(e: RulesEnv): Promise<void> {
  const engine = engineParam(e.engineVersion ?? ENGINE_VERSION);
  ensureDir(rulesDir(e.home));
  const { state: read, unsafe } = readRulesState(e.home);
  if (unsafe) throw new UnsafeState("rules state");
  const state: RulesState = { channels: { ...read.channels }, notified: [...read.notified], pending: [...read.pending] };
  const now = new Date(e.nowMs).toISOString();
  const fresh: RulesNotice[] = [];
  const note = (n: RulesNotice, key: string) => {
    if (state.notified.includes(key)) return;
    state.notified = [...state.notified, key].slice(-NOTIFIED_KEEP);
    fresh.push(n);
  };

  for (const channel of RULES_CHANNELS) {
    if (engine === null) break;
    const prev = state.channels[channel];
    const got = await fetchChannel(e, channel, engine, prev);
    if (got.kind === "nothing") continue;
    const highwater = prev?.highwater ?? 0;
    // The same native Ed25519 check as the hook, so the full and light checks always agree.
    const r = loadRuleset(got.text, { minSequence: highwater, now, verifySignature: nativeEd25519Verify, ...(e.trustedKeys ? { trustedKeys: e.trustedKeys } : {}) });
    const j = judge(r, channel);
    if (j.save) {
      writeAtomic(rulesFile(e.home, channel), got.text);
      state.channels[channel] = { highwater: Math.max(highwater, r.sequence), ...(got.etag ? { etag: got.etag, etagEngine: engine } : {}), saved: true };
    } else {
      state.channels[channel] = { highwater, ...(got.etag ? { etag: got.etag, etagEngine: engine } : {}), saved: false };
    }
    const hash = crypto.createHash("sha256").update(got.text).digest("hex").slice(0, 16);
    for (const n of j.notices) note(n, noticeKey(n, hash));
    log(e.home, { event: "rules-fetch", channel, outcomes: j.notices.map((n) => n.outcome), saved: j.save });
  }

  // The rulesets in use: an expired one stays in force and is reported once.
  for (const channel of RULES_CHANNELS) {
    const text = readText(rulesFile(e.home, channel), RULES_MAX_BYTES);
    if (text === null) continue;
    const r = verifyRuleset(text, { minSequence: state.channels[channel]?.highwater ?? 0, now, verifySignature: nativeEd25519Verify, ...(e.trustedKeys ? { trustedKeys: e.trustedKeys } : {}) });
    if (r.status === "ok" && r.channel === channel && r.expired) {
      const n: RulesNotice = { channel, outcome: "expired", sequence: r.sequence };
      note(n, noticeKey(n, ""));
    }
  }

  for (const n of fresh) appendLog(e.home, { ts: now, ...n });
  const toSend = [...state.pending, ...fresh];
  if (e.sessions.length > 0) {
    spoolNotices(e.home, e.sessions, toSend, e.nowMs);
    state.pending = [];
  } else {
    state.pending = toSend.slice(-PENDING_KEEP);
  }
  writeAtomic(path.join(rulesDir(e.home), RULES_STATE_FILE), JSON.stringify(state));
}

function appendLog(home: string, entry: Record<string, unknown>): void {
  const file = path.join(rulesDir(home), RULES_LOG_FILE);
  const line = JSON.stringify(entry) + "\n";
  if (check(file, "file") === "ok" && fs.statSync(file).size + line.length > LOG_MAX_BYTES) {
    const kept = (readText(file, LOG_MAX_BYTES * 2) ?? "").split("\n").filter(Boolean).slice(-LOG_KEEP_LINES);
    writeAtomic(file, kept.map((l) => `${l}\n`).join("") + line);
    return;
  }
  check(file, "file");
  fs.appendFileSync(file, line, { mode: 0o600 });
}

function spoolNotices(home: string, sessions: RulesSession[], notices: RulesNotice[], nowMs: number): void {
  if (notices.length === 0) return;
  const lines: string[] = [];
  for (const s of sessions) {
    for (const n of notices) {
      const ev = v.safeParse(SpoolEvent, {
        v: 1, eventId: ulid(nowMs), ts: new Date(nowMs).toISOString(), sessionId: eventSessionId(s.sessionId), kind: "rules", rules: n,
        summary: {}, timing: { totalMs: 0, engineMs: 0 }, versions: { plugin: HOOK_VERSION, engine: ENGINE_VERSION, ruleset: "baseline" },
        mode: s.mode, degraded: false, project: s.project,
      });
      if (ev.success) lines.push(JSON.stringify(ev.output));
    }
  }
  if (lines.length === 0) return;
  ensureDir(path.join(home, "spool"));
  writeAtomic(path.join(home, "spool", `${nowMs}-${process.pid}-rules.jsonl`), lines.join("\n") + "\n");
}
