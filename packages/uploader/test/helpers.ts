import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import * as v from "valibot";
import { EventBatch } from "@glassbox-ai/protocol";

/** A fake ~/.glassbox, logged in to a loopback server. The token is built at run time. */
export function makeHome(opts: { server?: string; loggedIn?: boolean } = {}): { home: string; token: string } {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "gbx-upl-"));
  const home = path.join(root, ".glassbox");
  fs.mkdirSync(path.join(home, "spool"), { recursive: true, mode: 0o700 });
  const token = ["gbx", "dev", "T0k3nV4lu3", "A".repeat(32)].join("_");
  fs.writeFileSync(path.join(home, "config.json"), JSON.stringify({ server: opts.server ?? "http://127.0.0.1:9", deviceId: "dev-1" }), { mode: 0o600 });
  if (opts.loggedIn !== false) fs.writeFileSync(path.join(home, "device.key"), token, { mode: 0o600 });
  return { home, token };
}

let seq = 0;
const ULID = () => {
  const n = String(seq++).padStart(10, "0").replace(/[ILOU]/g, "0");
  return `01JD${"0".repeat(12)}${n}`.slice(0, 26);
};

/** A valid spool event (SpoolEvent: no deviceSeq). */
export function spoolEvent(extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    v: 1, eventId: ULID(), ts: "2026-12-02T10:00:00.000Z", sessionId: "00000000-0000-4000-8000-0000000000aa", kind: "tool_pre",
    tool: { name: "Bash", builtin: true }, verdict: "allow", appliedAs: "allow", summary: { cmd: "npm test" },
    timing: { totalMs: 50, engineMs: 3 }, versions: { plugin: "0.0.0", engine: "0.1.3", ruleset: "baseline" },
    mode: "balanced", degraded: false, project: { idHash: "a".repeat(64), label: "proj" }, ...extra,
  };
}

export function writeSpool(home: string, name: string, events: unknown[]): void {
  fs.writeFileSync(path.join(home, "spool", `${name}.jsonl`), events.map((e) => (typeof e === "string" ? e : JSON.stringify(e))).join("\n") + "\n", { mode: 0o600 });
}

export interface Req { url: string; method: string; headers: Record<string, string>; body: string }

/** A fake fetch: records requests, answers with `reply`. */
export function fakeFetch(reply: (req: Req, n: number) => { status: number; body?: unknown; headers?: Record<string, string> } | "network-error") {
  const requests: Req[] = [];
  const fn = async (url: string | URL, init?: RequestInit): Promise<Response> => {
    const headers: Record<string, string> = {};
    new Headers(init?.headers).forEach((val, k) => { headers[k] = val; });
    const req = { url: String(url), method: init?.method ?? "GET", headers, body: typeof init?.body === "string" ? init.body : "" };
    requests.push(req);
    const r = reply(req, requests.length);
    if (r === "network-error") throw new TypeError("fetch failed");
    return new Response(r.body === undefined ? null : JSON.stringify(r.body), { status: r.status, headers: { "content-type": "application/json", ...(r.headers ?? {}) } });
  };
  return { fn: fn as unknown as typeof fetch, requests };
}

/** Accept everything: { accepted: n, duplicates: 0, rejected: [] }. */
export const acceptAll = (req: Req) => ({ status: 200, body: { accepted: (JSON.parse(req.body) as { events: unknown[] }).events.length, duplicates: 0, rejected: [] } });

/** Part 2: rules requests (GET /api/v1/rules) get 204 "nothing new"; everything else goes to `reply`. */
export const noRules = (reply: (req: Req, n: number) => ReturnType<Parameters<typeof fakeFetch>[0]>) => (req: Req, n: number) =>
  (req.method === "GET" && req.url.includes("/api/v1/rules") ? { status: 204 } : reply(req, n));
/** Only the event uploads (POST /api/v1/events). */
export const eventPosts = (reqs: Req[]) => reqs.filter((r) => r.method === "POST" && r.url.endsWith("/api/v1/events"));

export const batchOf = (req: Req) => v.parse(EventBatch, JSON.parse(req.body));

/** A fake clock: sleep advances it. */
export function clock(start = Date.parse("2026-12-02T10:00:00Z")) {
  let t = start;
  const sleeps: number[] = [];
  return { now: () => t, sleep: async (ms: number) => { sleeps.push(ms); t += ms; }, sleeps, advance: (ms: number) => { t += ms; } };
}

/** Every file under a directory with its contents (for "the token never appears" checks). */
export function allText(dir: string): string {
  let out = "";
  for (const e of fs.readdirSync(dir, { recursive: true, withFileTypes: true })) {
    if (e.isFile()) out += fs.readFileSync(path.join(e.parentPath, e.name), "utf8") + "\n";
  }
  return out;
}
