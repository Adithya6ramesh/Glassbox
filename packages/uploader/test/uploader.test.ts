// The detached batch uploader (plan §1, §2.2, §3, §6.3, §6.5), against a fake server.
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { BATCH_MAX_EVENTS, LOCK_STALE_MS, runUploader } from "../src/index.js";
import { acceptAll, allText, batchOf, clock, eventPosts, fakeFetch, makeHome, noRules, spoolEvent, writeSpool } from "./helpers.js";

const servers: http.Server[] = [];
afterEach(() => { for (const s of servers.splice(0)) s.close(); });

const once = { idleExitMs: 0 }; // drain what is there, then exit (no active sessions)
const spoolFiles = (home: string) => fs.readdirSync(path.join(home, "spool")).filter((f) => f.endsWith(".jsonl"));
const outbox = (home: string) => (fs.existsSync(path.join(home, "outbox")) ? fs.readdirSync(path.join(home, "outbox")).filter((f) => f.endsWith(".json")) : []);

describe("uploading", () => {
  it("sends spooled events as a batch with increasing deviceSeq, then removes them", async () => {
    const { home, token } = makeHome();
    writeSpool(home, "1000-1-aa", [spoolEvent(), spoolEvent()]);
    writeSpool(home, "1001-1-bb", [spoolEvent()]);
    const f = fakeFetch(acceptAll);
    const r = await runUploader({ glassboxHome: home, fetch: f.fn, ...clock(), ...once });
    expect(r.status).toBe("done");
    expect(f.requests).toHaveLength(1);
    const req = f.requests[0]!;
    expect(req.method).toBe("POST");
    expect(req.url).toBe("http://127.0.0.1:9/api/v1/events");
    expect(req.headers["authorization"]).toBe(`Bearer ${token}`);
    expect(batchOf(req).events.map((e) => e.deviceSeq)).toEqual([0, 1, 2]);
    expect(spoolFiles(home)).toEqual([]);
    expect(outbox(home)).toEqual([]);
  });

  it("deviceSeq keeps increasing across runs", async () => {
    const { home } = makeHome();
    const f = fakeFetch(acceptAll);
    writeSpool(home, "1-1-a", [spoolEvent()]);
    await runUploader({ glassboxHome: home, fetch: f.fn, ...clock(), ...once });
    writeSpool(home, "2-1-a", [spoolEvent()]);
    await runUploader({ glassboxHome: home, fetch: f.fn, ...clock(), ...once });
    expect(f.requests.map((r) => batchOf(r).events[0]!.deviceSeq)).toEqual([0, 1]);
  });

  it("splits at 500 events per batch", async () => {
    const { home } = makeHome();
    writeSpool(home, "1-1-a", Array.from({ length: BATCH_MAX_EVENTS + 20 }, () => spoolEvent()));
    const f = fakeFetch(acceptAll);
    await runUploader({ glassboxHome: home, fetch: f.fn, ...clock(), ...once });
    expect(f.requests.map((r) => batchOf(r).events.length)).toEqual([BATCH_MAX_EVENTS, 20]);
  });

  it("splits by size (1 MiB per batch)", async () => {
    const { home } = makeHome();
    const big = () => spoolEvent({ content: { input: "x".repeat(60_000), truncated: false } });
    writeSpool(home, "1-1-a", Array.from({ length: 40 }, big));
    const f = fakeFetch(acceptAll);
    await runUploader({ glassboxHome: home, fetch: f.fn, ...clock(), ...once });
    expect(f.requests.length).toBeGreaterThan(1);
    for (const r of f.requests) expect(Buffer.byteLength(r.body)).toBeLessThanOrEqual(1024 * 1024);
    expect(f.requests.flatMap((r) => batchOf(r).events).length).toBe(40);
  });

  it("RT-UPL-1: forged or invalid spool lines are dropped, counted, never sent", async () => {
    const { home } = makeHome();
    writeSpool(home, "1-1-a", [spoolEvent(), "not json", JSON.stringify({ ...spoolEvent(), tenantId: "other-tenant", deviceSeq: 999 }), JSON.stringify({ v: 1, kind: "tool_pre" }), spoolEvent({ kind: "admin" })]);
    const f = fakeFetch(acceptAll);
    const r = await runUploader({ glassboxHome: home, fetch: f.fn, ...clock(), ...once });
    const events = batchOf(f.requests[0]!).events;
    expect(events).toHaveLength(2); // the valid one, and the one with extra fields stripped
    expect(JSON.stringify(events)).not.toContain("other-tenant");
    expect(events.map((e) => e.deviceSeq)).toEqual([0, 1]); // the forged deviceSeq is replaced
    expect(r.invalid).toBe(3);
  });

  it("RT-UPL-2: a secret that reached the spool is redacted again before upload", async () => {
    const { home } = makeHome();
    const secret = ["ghp", "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"].join("_");
    writeSpool(home, "1-1-a", [spoolEvent({ summary: { cmd: `curl -H ${secret}` }, content: { input: `token=${secret}`, truncated: false } })]);
    const f = fakeFetch(acceptAll);
    await runUploader({ glassboxHome: home, fetch: f.fn, ...clock(), ...once });
    expect(f.requests[0]!.body).not.toContain(secret);
    expect(f.requests[0]!.body).not.toContain("Z9y8X7w6V5u4");
  });

  it("RT-UPL-3: the device token appears only in the Authorization header: never in a body, a file it writes, or the log", async () => {
    const { home, token } = makeHome();
    writeSpool(home, "1-1-a", [spoolEvent()]);
    const f = fakeFetch((req, n) => (n === 1 ? { status: 503 } : acceptAll(req)));
    const c = clock();
    await runUploader({ glassboxHome: home, fetch: f.fn, ...c, ...once });
    await runUploader({ glassboxHome: home, fetch: f.fn, ...c, ...once });
    for (const r of f.requests) {
      expect(r.body).not.toContain(token);
      expect(r.url).not.toContain(token);
    }
    const written = allText(home).replace(token, ""); // device.key itself holds it once
    expect(written).not.toContain(token);
  });
});

describe("server answers", () => {
  it("RT-UPL-4: 401 → the device is marked revoked, nothing more is sent, the spool is kept", async () => {
    const { home } = makeHome();
    writeSpool(home, "1-1-a", [spoolEvent()]);
    const f = fakeFetch(() => ({ status: 401, body: { error: "revoked" } }));
    const r = await runUploader({ glassboxHome: home, fetch: f.fn, ...clock(), ...once });
    expect(r.status).toBe("revoked");
    expect(fs.existsSync(path.join(home, "revoked.json"))).toBe(true);
    expect(outbox(home).length).toBe(1); // kept: the user can log in again
    const again = await runUploader({ glassboxHome: home, fetch: f.fn, ...clock(), ...once });
    expect(again.status).toBe("revoked");
    expect(f.requests).toHaveLength(1);
  });

  it("429 → waits Retry-After (capped), then retries the same batch", async () => {
    const { home } = makeHome();
    writeSpool(home, "1-1-a", [spoolEvent()]);
    const c = clock();
    const at: number[] = [];
    const f = fakeFetch((req, n) => { at.push(c.now()); return n === 1 ? { status: 429, headers: { "retry-after": "120" } } : acceptAll(req); });
    await runUploader({ glassboxHome: home, fetch: f.fn, ...c, idleExitMs: 10 * 60_000 });
    expect(f.requests).toHaveLength(2);
    // It waited the 120 s before retrying (in slices, refreshing its lock).
    expect(at[1]! - at[0]!).toBeGreaterThanOrEqual(120_000);
    expect(at[1]! - at[0]!).toBeLessThan(130_000);
    expect(batchOf(f.requests[1]!).events[0]!.eventId).toBe(batchOf(f.requests[0]!).events[0]!.eventId);
  });

  it("RT-UPL-5: a huge Retry-After can't park the uploader for days", async () => {
    const { home } = makeHome();
    writeSpool(home, "1-1-a", [spoolEvent()]);
    const c = clock();
    const at: number[] = [];
    const f = fakeFetch((req, n) => { at.push(c.now()); return n === 1 ? { status: 429, headers: { "retry-after": "99999999" } } : acceptAll(req); });
    await runUploader({ glassboxHome: home, fetch: f.fn, ...c, idleExitMs: 10 * 60_000 });
    expect(at[1]! - at[0]!).toBeGreaterThanOrEqual(3600_000);
    expect(at[1]! - at[0]!).toBeLessThan(3600_000 + 10_000);
    expect(Math.max(...c.sleeps)).toBeLessThanOrEqual(60_000); // never one long sleep: the lock stays fresh
  });

  it("5xx or a network error: the batch is kept with the same eventIds and deviceSeqs, and retried with backoff", async () => {
    const { home } = makeHome();
    writeSpool(home, "1-1-a", [spoolEvent(), spoolEvent()]);
    const f = fakeFetch((req, n) => (n === 1 ? { status: 503 } : n === 2 ? "network-error" : acceptAll(req)));
    const c = clock();
    const r = await runUploader({ glassboxHome: home, fetch: f.fn, ...c, idleExitMs: 10 * 60_000 });
    expect(r.status).toBe("done");
    expect(f.requests).toHaveLength(3);
    const ids = f.requests.map((q) => batchOf(q).events.map((e) => `${e.eventId}:${e.deviceSeq}`).join(","));
    expect(new Set(ids).size).toBe(1);
    expect(c.sleeps[0]!).toBeGreaterThan(0);
    expect(c.sleeps[1]!).toBeGreaterThan(c.sleeps[0]!);
  });

  it("413 → the batch is split and both halves are sent, with their eventIds and deviceSeqs unchanged", async () => {
    const { home } = makeHome();
    writeSpool(home, "1-1-a", Array.from({ length: 6 }, () => spoolEvent()));
    const f = fakeFetch((req) => (batchOf(req).events.length > 2 ? { status: 413 } : acceptAll(req)));
    const r = await runUploader({ glassboxHome: home, fetch: f.fn, ...clock(), ...once });
    expect(r.status).toBe("done");
    const delivered = f.requests.filter((q) => batchOf(q).events.length <= 2).flatMap((q) => batchOf(q).events);
    expect(delivered.map((e) => e.deviceSeq).sort((a, b) => a - b)).toEqual([0, 1, 2, 3, 4, 5]);
    expect(new Set(delivered.map((e) => e.eventId)).size).toBe(6);
    expect(outbox(home)).toEqual([]);
  });

  it("rejected events are logged by code (no content) and not resent", async () => {
    const { home } = makeHome();
    writeSpool(home, "1-1-a", [spoolEvent(), spoolEvent()]);
    const f = fakeFetch((req) => {
      const b = batchOf(req);
      return { status: 200, body: { accepted: 1, duplicates: 0, rejected: [{ eventId: b.events[1]!.eventId, code: "schema" }] } };
    });
    await runUploader({ glassboxHome: home, fetch: f.fn, ...clock(), ...once });
    await runUploader({ glassboxHome: home, fetch: f.fn, ...clock(), ...once });
    expect(f.requests).toHaveLength(1);
    const log = fs.readFileSync(path.join(home, "logs", "uploader.log"), "utf8");
    expect(log).toContain("schema");
    expect(log).not.toContain("npm test");
  });

  it("RT-UPL-6: an unparseable or lying server reply is treated as an error, not as success", async () => {
    const { home } = makeHome();
    writeSpool(home, "1-1-a", [spoolEvent()]);
    const f = fakeFetch((req, n) => (n === 1 ? { status: 200, body: { accepted: "all" } } : acceptAll(req)));
    await runUploader({ glassboxHome: home, fetch: f.fn, ...clock(), idleExitMs: 10 * 60_000 });
    expect(f.requests).toHaveLength(2);
  });
});

describe("where it sends", () => {
  it("RT-UPL-7: refuses a plain-http server that isn't loopback, and a missing or bad URL", async () => {
    for (const server of ["http://glassbox.example", "ftp://x", "not a url", "https://u:p@glassbox.example"]) {
      const { home } = makeHome({ server });
      writeSpool(home, "1-1-a", [spoolEvent()]);
      const f = fakeFetch(acceptAll);
      const r = await runUploader({ glassboxHome: home, fetch: f.fn, ...clock(), ...once });
      expect(r.status, server).toBe("bad-config");
      expect(f.requests, server).toHaveLength(0);
    }
  });

  it("not logged in: does nothing", async () => {
    const { home } = makeHome({ loggedIn: false });
    writeSpool(home, "1-1-a", [spoolEvent()]);
    const f = fakeFetch(acceptAll);
    expect((await runUploader({ glassboxHome: home, fetch: f.fn, ...clock(), ...once })).status).toBe("not-logged-in");
    expect(f.requests).toHaveLength(0);
  });

  it("RT-UPL-8: a real loopback server: redirects are not followed (the token never goes to another host)", async () => {
    let redirectedHits = 0;
    const other = http.createServer((_q, s) => { redirectedHits++; s.end("{}"); });
    servers.push(other);
    await new Promise<void>((r) => other.listen(0, "127.0.0.1", r));
    const otherPort = (other.address() as AddressInfo).port;
    const srv = http.createServer((q, s) => {
      s.writeHead(307, { location: `http://127.0.0.1:${otherPort}/steal` });
      s.end();
    });
    servers.push(srv);
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const { home } = makeHome({ server: `http://127.0.0.1:${(srv.address() as AddressInfo).port}` });
    writeSpool(home, "1-1-a", [spoolEvent()]);
    await runUploader({ glassboxHome: home, ...clock(), ...once });
    expect(redirectedHits).toBe(0);
    expect(outbox(home).length).toBe(1); // kept for a later try
  });

  it("a real loopback server receives the batch with the right headers", async () => {
    const got: { auth?: string; type?: string; body: string }[] = [];
    const srv = http.createServer((q, s) => {
      let body = "";
      q.on("data", (c: Buffer) => { body += c.toString(); });
      q.on("end", () => {
        got.push({ auth: q.headers.authorization, type: q.headers["content-type"], body });
        s.writeHead(200, { "content-type": "application/json" });
        s.end(JSON.stringify({ accepted: 1, duplicates: 0, rejected: [] }));
      });
    });
    servers.push(srv);
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const { home, token } = makeHome({ server: `http://127.0.0.1:${(srv.address() as AddressInfo).port}` });
    writeSpool(home, "1-1-a", [spoolEvent()]);
    const r = await runUploader({ glassboxHome: home, ...clock(), ...once });
    expect(r.status).toBe("done");
    expect(got).toHaveLength(1);
    expect(got[0]!.auth).toBe(`Bearer ${token}`);
    expect(got[0]!.type).toMatch(/^application\/json/);
  });
});

describe("one uploader per machine (lock)", () => {
  it("RT-UPL-9: a second uploader exits when the lock is held by a live process", async () => {
    const { home } = makeHome();
    fs.writeFileSync(path.join(home, "uploader.lock"), JSON.stringify({ pid: process.pid, startedAt: Date.now() }));
    const f = fakeFetch(acceptAll);
    writeSpool(home, "1-1-a", [spoolEvent()]);
    expect((await runUploader({ glassboxHome: home, fetch: f.fn, ...clock(Date.now()), ...once })).status).toBe("locked");
    expect(f.requests).toHaveLength(0);
  });

  it("a stale lock (dead process, or older than 10 minutes) is taken over", async () => {
    const { home } = makeHome();
    const lock = path.join(home, "uploader.lock");
    fs.writeFileSync(lock, JSON.stringify({ pid: 2 ** 22 + 12345, startedAt: 0 }));
    const f = fakeFetch(acceptAll);
    writeSpool(home, "1-1-a", [spoolEvent()]);
    expect((await runUploader({ glassboxHome: home, fetch: f.fn, ...clock(Date.now()), ...once })).status).toBe("done");
    fs.writeFileSync(lock, JSON.stringify({ pid: process.pid, startedAt: 0 }));
    const old = (Date.now() - LOCK_STALE_MS - 60_000) / 1000;
    fs.utimesSync(lock, old, old);
    writeSpool(home, "2-1-a", [spoolEvent()]);
    expect((await runUploader({ glassboxHome: home, fetch: f.fn, ...clock(Date.now()), ...once })).status).toBe("done");
    expect(fs.existsSync(lock)).toBe(false); // released at exit
  });

  it.runIf(process.platform !== "win32")("RT-UPL-10: a lock, outbox or spool folder that is a link is never used", async () => {
    const { home } = makeHome();
    const elsewhere = fs.mkdtempSync(path.join(path.dirname(home), "elsewhere-"));
    fs.symlinkSync(path.join(elsewhere, "x"), path.join(home, "uploader.lock"));
    const f = fakeFetch(acceptAll);
    expect((await runUploader({ glassboxHome: home, fetch: f.fn, ...clock(Date.now()), ...once })).status).toBe("unsafe-state");
    fs.unlinkSync(path.join(home, "uploader.lock"));
    fs.symlinkSync(elsewhere, path.join(home, "outbox"), "dir");
    writeSpool(home, "1-1-a", [spoolEvent()]);
    expect((await runUploader({ glassboxHome: home, fetch: f.fn, ...clock(Date.now()), ...once })).status).toBe("unsafe-state");
    expect(fs.readdirSync(elsewhere)).toEqual([]);
  });
});

describe("heartbeat and idle exit (plan §6.5)", () => {
  const activeSession = (home: string, c: { now: () => number }) => {
    const dir = path.join(home, "sessions", "00000000-0000-4000-8000-0000000000aa");
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "meta.json"), JSON.stringify({ sessionId: "00000000-0000-4000-8000-0000000000aa", mode: "balanced", project: { idHash: "b".repeat(64), label: "proj" } }));
    const t = c.now() / 1000;
    fs.utimesSync(dir, t, t);
    fs.utimesSync(path.join(dir, "meta.json"), t, t);
  };

  it("sends a heartbeat every 60 s while a session was active in the last 10 minutes, then exits after 10 idle minutes", async () => {
    const { home } = makeHome();
    const c = clock(Date.now());
    activeSession(home, c);
    const f = fakeFetch(noRules(acceptAll));
    const r = await runUploader({ glassboxHome: home, fetch: f.fn, ...c, heartbeatMs: 60_000, activeWindowMs: 10 * 60_000, idleExitMs: 10 * 60_000, pollMs: 5_000 });
    expect(r.status).toBe("done");
    const beats = eventPosts(f.requests).flatMap((q) => batchOf(q).events).filter((e) => e.kind === "heartbeat");
    expect(beats.length).toBeGreaterThanOrEqual(9);
    expect(beats.length).toBeLessThanOrEqual(11);
    expect(beats[0]!.sessionId).toBe("00000000-0000-4000-8000-0000000000aa");
    expect(c.now() - Date.now()).toBeLessThan(25 * 60_000); // it did exit
  });

  it("no active session: no heartbeat", async () => {
    const { home } = makeHome();
    const f = fakeFetch(acceptAll);
    await runUploader({ glassboxHome: home, fetch: f.fn, ...clock(Date.now()), heartbeatMs: 60_000, idleExitMs: 60_000 });
    expect(f.requests).toHaveLength(0);
  });
});
