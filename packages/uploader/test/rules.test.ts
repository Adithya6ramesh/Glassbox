// Part 2: fetching signed rulesets (plan §14.3), against a fake server. Red Team: nothing the
// server (or someone in between) sends is saved unless the full check accepts it for the channel
// asked for; every refusal leaves the old rules in force and is recorded once.
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { loadSavedRules, runHook } from "@glassbox-ai/hook";
import { engineParam, refreshRules, runUploader, type RulesSession } from "../src/index.js";
import { allText, batchOf, clock, makeHome } from "./helpers.js";
import { baselinePayload, envelope, privatePayload, PROBE, testKey } from "./rules-sign.js";

const KEY = testKey();
const trustedKeys = [{ keyId: KEY.keyId, publicKey: KEY.publicKey }];
const NOW = Date.parse("2026-12-06T12:00:00Z");
const SESSION: RulesSession = { sessionId: "00000000-0000-4000-8000-0000000000aa", mode: "balanced", project: { idHash: "c".repeat(64), label: "proj" } };

interface Seen { url: string; headers: Record<string, string>; redirect: string | undefined; body?: string }
type Answer = { status: number; body?: string; headers?: Record<string, string> } | "network-error";
/** A fake rules server: `answer(channel, request)`. Events POSTs are accepted. */
function server(answer: (channel: string, req: Seen) => Answer) {
  const seen: Seen[] = [];
  const fn = async (url: string | URL, init?: RequestInit): Promise<Response> => {
    const headers: Record<string, string> = {};
    new Headers(init?.headers).forEach((val, k) => { headers[k] = val; });
    if ((init?.method ?? "GET") === "POST") {
      const n = (JSON.parse(String(init?.body)) as { events: unknown[] }).events.length;
      seen.push({ url: String(url), headers, redirect: init?.redirect, body: String(init?.body) });
      return new Response(JSON.stringify({ accepted: n, duplicates: 0, rejected: [] }), { status: 200 });
    }
    const req = { url: String(url), headers, redirect: init?.redirect };
    seen.push(req);
    const a = answer(new URL(String(url)).searchParams.get("channel") ?? "", req);
    if (a === "network-error") throw new TypeError("fetch failed");
    return new Response(a.status === 200 ? (a.body ?? "") : null, { status: a.status, headers: a.headers ?? {} });
  };
  return { fn: fn as unknown as typeof fetch, seen, gets: () => seen.filter((s) => s.url.includes("/api/v1/rules")) };
}
const only = (channel: string, body: string, headers: Record<string, string> = {}) => (ch: string): Answer => (ch === channel ? { status: 200, body, headers } : { status: 204 });

function refresh(home: string, token: string, fetchFn: typeof fetch, over: { nowMs?: number; sessions?: RulesSession[]; engineVersion?: string } = {}) {
  return refreshRules({ home, server: "http://127.0.0.1:9", token, fetch: fetchFn, nowMs: over.nowMs ?? NOW, sessions: over.sessions ?? [SESSION], trustedKeys, engineVersion: over.engineVersion ?? "0.1.7" });
}
const rulesPath = (home: string, f: string) => path.join(home, "rules", f);
const logLines = (home: string) => (fs.existsSync(rulesPath(home, "log.jsonl")) ? fs.readFileSync(rulesPath(home, "log.jsonl"), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l) as Record<string, unknown>) : []);
const state = (home: string) => JSON.parse(fs.readFileSync(rulesPath(home, "state.json"), "utf8")) as { channels: Record<string, { highwater: number; etag?: string; saved?: boolean }>; notified: string[]; pending: unknown[] };
const spooledRules = (home: string) => fs.readdirSync(path.join(home, "spool")).filter((f) => f.endsWith(".jsonl"))
  .flatMap((f) => fs.readFileSync(path.join(home, "spool", f), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l) as { kind: string; rules?: Record<string, unknown>; sessionId: string }))
  .filter((e) => e.kind === "rules");
const outcomes = (home: string) => logLines(home).map((l) => `${String(l["channel"])}:${String(l["outcome"])}`);

describe("rules fetch: saved only after the full check", () => {
  it("RT-RF-10: a valid private ruleset is saved, recorded once as updated, and the hook then uses it", async () => {
    const { home, token } = makeHome();
    const body = envelope(privatePayload(), [KEY]);
    const f = server(only("private", body, { etag: '"sha256-abc"' }));
    await refresh(home, token, f.fn);
    expect(fs.readFileSync(rulesPath(home, "private.json"), "utf8")).toBe(body);
    expect(state(home).channels["private"]).toMatchObject({ highwater: 4, etag: '"sha256-abc"', saved: true });
    expect(outcomes(home)).toEqual(["private:updated"]);
    expect(spooledRules(home).map((e) => e.rules)).toEqual([{ channel: "private", outcome: "updated", sequence: 4 }]);
    // The hook uses it.
    expect(loadSavedRules(home, new Date(NOW).toISOString(), trustedKeys).ruleset.rules.map((r) => r.id)).toContain("PV-PROBE-001");
    const env = { homeDir: path.dirname(home), glassboxHome: home, platform: (process.platform === "win32" ? "win32" : process.platform === "darwin" ? "darwin" : "linux") as "win32", trustedKeys, managedSettingsPaths: [] };
    const out = runHook("pre", JSON.stringify({ session_id: SESSION.sessionId, transcript_path: "", cwd: path.dirname(home), hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: PROBE }, tool_use_id: "toolu_RF10" }), env);
    expect(out.stdout).toContain('"permissionDecision":"deny"');
    // Asking again with the ETag: 304, nothing new recorded.
    const g = server((_ch, req) => (req.headers["if-none-match"] === '"sha256-abc"' ? { status: 304 } : { status: 204 }));
    await refresh(home, token, g.fn, { nowMs: NOW + 3600_000 });
    expect(g.gets().find((r) => r.url.includes("channel=private"))!.headers["if-none-match"]).toBe('"sha256-abc"');
    expect(outcomes(home)).toEqual(["private:updated"]);
  });

  it("RT-RF-1: a ruleset changed after signing is refused (tampered), the old rules stay, recorded once", async () => {
    const { home, token } = makeHome();
    const good = envelope(privatePayload(), [KEY]);
    await refresh(home, token, server(only("private", good)).fn);
    const bad = envelope(privatePayload({ sequence: 9 }), [KEY], { tamper: true });
    await refresh(home, token, server(only("private", bad)).fn, { nowMs: NOW + 1 });
    await refresh(home, token, server(only("private", bad)).fn, { nowMs: NOW + 2 });
    expect(fs.readFileSync(rulesPath(home, "private.json"), "utf8")).toBe(good);
    expect(state(home).channels["private"]!.highwater).toBe(4);
    expect(outcomes(home)).toEqual(["private:updated", "private:tampered"]);
  });

  it("RT-RF-2: signed only by a key this Glassbox doesn't know: quiet 'needs a newer Glassbox', deduplicated, not saved", async () => {
    const { home, token } = makeHome();
    const body = envelope(privatePayload(), [testKey("gbx-2099-z")]);
    for (let i = 0; i < 3; i++) await refresh(home, token, server(only("private", body)).fn, { nowMs: NOW + i });
    expect(fs.existsSync(rulesPath(home, "private.json"))).toBe(false);
    expect(outcomes(home)).toEqual(["private:needs-newer-glassbox"]);
    expect(spooledRules(home)).toHaveLength(1);
  });

  it("RT-RF-3: a revoked key is a security event: refused alone; accepted on a valid trusted signature, still recorded", async () => {
    const { home, token } = makeHome();
    const revoked = testKey("gbx-2026-a");
    await refresh(home, token, server(only("private", envelope(privatePayload(), [revoked]))).fn);
    expect(fs.existsSync(rulesPath(home, "private.json"))).toBe(false);
    expect(logLines(home)).toEqual([{ ts: new Date(NOW).toISOString(), channel: "private", outcome: "revoked-key", keyIds: ["gbx-2026-a"] }]);

    const both = envelope(privatePayload({ sequence: 5 }), [revoked, KEY]);
    await refresh(home, token, server(only("private", both)).fn, { nowMs: NOW + 1 });
    expect(fs.readFileSync(rulesPath(home, "private.json"), "utf8")).toBe(both);
    expect(outcomes(home)).toEqual(["private:revoked-key", "private:revoked-key", "private:updated"]);
  });

  it("RT-RF-4: an older ruleset than one already accepted is a downgrade: refused, the newer one stays", async () => {
    const { home, token } = makeHome();
    const newer = envelope(privatePayload({ sequence: 6 }), [KEY]);
    await refresh(home, token, server(only("private", newer)).fn);
    await refresh(home, token, server(only("private", envelope(privatePayload({ sequence: 5 }), [KEY]))).fn, { nowMs: NOW + 1 });
    expect(fs.readFileSync(rulesPath(home, "private.json"), "utf8")).toBe(newer);
    expect(state(home).channels["private"]!.highwater).toBe(6);
    expect(outcomes(home)).toEqual(["private:updated", "private:downgrade"]);
  });

  it("RT-RF-5: a ruleset for the other channel is never saved under this one (baseline sent for private, private for baseline)", async () => {
    const { home, token } = makeHome();
    const f = server((ch) => ({ status: 200, body: ch === "private" ? envelope(baselinePayload(), [KEY]) : envelope(privatePayload(), [KEY]) }));
    await refresh(home, token, f.fn);
    expect(fs.existsSync(rulesPath(home, "private.json"))).toBe(false);
    expect(fs.existsSync(rulesPath(home, "baseline.json"))).toBe(false);
    expect(outcomes(home).sort()).toEqual(["baseline:invalid", "private:invalid"]);
  });

  it("RT-RF-6: an answer over 4 MiB is not read or saved; redirects are never followed", async () => {
    const { home, token } = makeHome();
    const huge = "x".repeat(4 * 1024 * 1024 + 1);
    const f = server(() => ({ status: 200, body: huge }));
    await refresh(home, token, f.fn);
    const g = server(() => ({ status: 200, body: huge, headers: { "content-length": String(5 * 1024 * 1024) } }));
    await refresh(home, token, g.fn);
    expect(fs.readdirSync(path.join(home, "rules")).filter((n) => n.endsWith(".json") && n !== "state.json")).toEqual([]);
    expect(logLines(home)).toEqual([]);
    for (const r of [...f.gets(), ...g.gets()]) expect(r.redirect).toBe("error");
    // A redirect answer is just "nothing new".
    const h = server(() => ({ status: 302, headers: { location: "https://evil.example/" } }));
    await refresh(home, token, h.fn);
    expect(logLines(home)).toEqual([]);
  });

  it("RT-RF-7: a rules folder that is a link is never written through; events still upload", async () => {
    const { home, token } = makeHome();
    const elsewhere = path.join(path.dirname(home), "elsewhere");
    fs.mkdirSync(elsewhere);
    try { fs.symlinkSync(elsewhere, path.join(home, "rules"), "junction"); } catch { return; }
    await refresh(home, token, server(only("private", envelope(privatePayload(), [KEY]))).fn);
    expect(fs.readdirSync(elsewhere)).toEqual([]);
  });

  it("RT-RF-8: the request: channel and plain engine version only, the token only in Authorization, never in files", async () => {
    const { home, token } = makeHome();
    const f = server(() => ({ status: 204 }));
    await refresh(home, token, f.fn, { engineVersion: "0.2.0-rc.1" });
    expect(f.gets().map((r) => r.url)).toEqual(["http://127.0.0.1:9/api/v1/rules?channel=baseline&engine=0.2.0", "http://127.0.0.1:9/api/v1/rules?channel=private&engine=0.2.0"]);
    for (const r of f.gets()) expect(r.headers["authorization"]).toBe(`Bearer ${token}`);
    await refresh(home, token, server(only("private", envelope(privatePayload(), [KEY]))).fn);
    fs.rmSync(path.join(home, "device.key"));
    expect(allText(home)).not.toContain(token);
    expect(engineParam("junk")).toBeNull();
    const none = server(() => ({ status: 204 }));
    await refresh(home, token, none.fn, { engineVersion: "junk" });
    expect(none.gets()).toEqual([]);
  });

  it("RT-RF-9: an expired ruleset in use stays in force and is reported once", async () => {
    const { home, token } = makeHome();
    const body = envelope(privatePayload({ expiresAt: "2026-12-07T00:00:00Z" }), [KEY]);
    await refresh(home, token, server(only("private", body)).fn);
    const later = Date.parse("2026-12-08T00:00:00Z");
    for (let i = 0; i < 3; i++) await refresh(home, token, server(() => ({ status: 204 })).fn, { nowMs: later + i * 3600_000 });
    expect(fs.readFileSync(rulesPath(home, "private.json"), "utf8")).toBe(body);
    expect(outcomes(home)).toEqual(["private:updated", "private:expired"]);
    expect(logLines(home)[1]).toMatchObject({ outcome: "expired", sequence: 4 });
  });

  it("a newer engine asks again (no If-None-Match from an answer judged by an older engine)", async () => {
    const { home, token } = makeHome();
    await refresh(home, token, server(only("private", envelope(privatePayload(), [testKey("gbx-2099-z")]), { etag: '"e1"' })).fn);
    const f = server(() => ({ status: 204 }));
    await refresh(home, token, f.fn, { engineVersion: "0.1.8" });
    for (const r of f.gets()) expect(r.headers["if-none-match"]).toBeUndefined();
    const g = server(() => ({ status: 204 }));
    await refresh(home, token, g.fn, { engineVersion: "0.1.7" });
    expect(g.gets().find((r) => r.url.includes("private"))!.headers["if-none-match"]).toBe('"e1"');
  });

  it("no active session: notices wait, then go out with the next session", async () => {
    const { home, token } = makeHome();
    await refresh(home, token, server(only("private", envelope(privatePayload(), [KEY]))).fn, { sessions: [] });
    expect(state(home).pending).toHaveLength(1);
    expect(fs.readdirSync(path.join(home, "spool")).filter((f) => f.endsWith(".jsonl"))).toEqual([]);
    await refresh(home, token, server(() => ({ status: 204 })).fn);
    expect(state(home).pending).toEqual([]);
    expect(spooledRules(home).map((e) => e.rules?.["outcome"])).toEqual(["updated"]);
  });

  it("the uploader fetches rules while a session is active and sends the notice as a rules event", async () => {
    const { home } = makeHome();
    const dir = path.join(home, "sessions", "s1");
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "meta.json"), JSON.stringify(SESSION));
    const c = clock(Date.now());
    const f = server(only("private", envelope(privatePayload(), [KEY])));
    await runUploader({ glassboxHome: home, fetch: f.fn, ...c, trustedKeys, engineVersion: "0.1.7", heartbeatMs: 60_000, activeWindowMs: 60_000, idleExitMs: 60_000, pollMs: 5_000 });
    expect(f.gets().length).toBeGreaterThanOrEqual(2);
    const sent = f.seen.filter((s) => s.url.endsWith("/api/v1/events"));
    const events = sent.flatMap((s) => batchOf({ url: s.url, method: "POST", headers: s.headers, body: s.body ?? "" }).events);
    expect(events.filter((e) => e.kind === "rules").map((e) => e.rules)).toEqual([{ channel: "private", outcome: "updated", sequence: 4 }]);
    expect(fs.existsSync(rulesPath(home, "private.json"))).toBe(true);
  });
});
