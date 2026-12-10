// The local history of uploaded events for `glassbox tail` (Step 5 finding F-1: once a computer
// was paired, sent events left the spool and outbox and `tail` showed nothing).
// Red Team:
//   RT-HIST-1  opt-in content never reaches the history, even if a forged line in it carries some
//   RT-HIST-2  the cap: at most 500 events, the newest kept
//   RT-HIST-3  pruning: older than 7 days goes (whichever of 500 / 7 days is smaller), on write,
//              when the uploader starts with nothing to send, and when read
//   RT-HIST-4  owner-only: mode 600 in a 700 folder (POSIX); written whole, never in place
//   RT-HIST-5  a link planted at history.jsonl is never followed: its target is unchanged, uploads go on
//   RT-HIST-6  forged, malformed or future-dated lines in the file are ignored
//   RT-HIST-7  a crash between keeping the batch and removing it: the resend doesn't duplicate lines
//   RT-HIST-8  only what was uploaded: a batch the server didn't accept isn't kept; heartbeats aren't kept
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import * as v from "valibot";
import { describe, expect, it } from "vitest";
import { SpoolEvent } from "@glassbox-ai/protocol";
import { HISTORY_FILE, HISTORY_MAX_AGE_MS, HISTORY_MAX_EVENTS, keepHistory, readHistory, runUploader } from "../src/index.js";
import { acceptAll, clock, fakeFetch, makeHome, spoolEvent, writeSpool } from "./helpers.js";

const once = { idleExitMs: 0 };
const T0 = Date.parse("2026-12-02T10:00:00Z");
const iso = (ms: number) => new Date(ms).toISOString();
const historyText = (home: string) => fs.readFileSync(path.join(home, HISTORY_FILE), "utf8");
const lines = (home: string) => historyText(home).split("\n").filter(Boolean).map((l) => JSON.parse(l) as Record<string, unknown>);
const posix = process.platform !== "win32";

describe("the history of uploaded events", () => {
  it("events the server accepted are kept, and readHistory returns them after the spool and outbox are empty", async () => {
    const { home } = makeHome();
    const a = spoolEvent({ summary: { cmd: "npm test" } });
    const b = spoolEvent({ kind: "tool_post", outcome: "ran", summary: { path: "notes.txt" } });
    expect(v.is(SpoolEvent, a) && v.is(SpoolEvent, b)).toBe(true);
    writeSpool(home, "1-1-a", [a, b]);
    await runUploader({ glassboxHome: home, fetch: fakeFetch(acceptAll).fn, ...clock(), ...once });
    expect(fs.readdirSync(path.join(home, "spool")).filter((f) => f.endsWith(".jsonl"))).toEqual([]);
    expect(readHistory(home, T0).map((e) => e.eventId)).toEqual([a["eventId"], b["eventId"]]);
    expect(lines(home).every((e) => !("deviceSeq" in e))).toBe(true);
  });

  it("RT-HIST-1: opt-in content is never kept: not from an upload, and not from a forged line already in the file", async () => {
    const { home } = makeHome();
    const secretish = "CONTENT-THAT-MUST-STAY-OFF-DISK-7f3a";
    const withContent = spoolEvent({ content: { input: secretish, output: secretish, truncated: false } });
    expect(v.is(SpoolEvent, withContent)).toBe(true); // valid, so it really is uploaded
    writeSpool(home, "1-1-a", [withContent]);
    await runUploader({ glassboxHome: home, fetch: fakeFetch(acceptAll).fn, ...clock(), ...once });
    expect(historyText(home)).not.toContain(secretish);
    expect(lines(home)[0]).not.toHaveProperty("content");
    // A line with content written into the file by something else: dropped from what is read, and from the file at the next write.
    fs.appendFileSync(path.join(home, HISTORY_FILE), JSON.stringify(spoolEvent({ content: { input: secretish, truncated: false } })) + "\n");
    expect(JSON.stringify(readHistory(home, T0))).not.toContain(secretish);
    keepHistory(home, [], T0);
    expect(historyText(home)).not.toContain(secretish);
  });

  it("RT-HIST-2: at most 500 events; the newest are kept", () => {
    const { home } = makeHome();
    const evs = Array.from({ length: 600 }, (_, i) => spoolEvent({ ts: iso(T0 - (600 - i) * 1000) }));
    keepHistory(home, evs, T0);
    const kept = readHistory(home, T0);
    expect(kept).toHaveLength(HISTORY_MAX_EVENTS);
    expect(kept[0]!.eventId).toBe(evs[100]!["eventId"]);
    expect(kept.at(-1)!.eventId).toBe(evs[599]!["eventId"]);
    expect(lines(home)).toHaveLength(HISTORY_MAX_EVENTS);
  });

  it("RT-HIST-3: older than 7 days goes, even with fewer than 500 events; on write, at uploader start, and when read", async () => {
    const { home } = makeHome();
    const old = spoolEvent({ ts: iso(T0 - HISTORY_MAX_AGE_MS - 60_000) });
    const recent = spoolEvent({ ts: iso(T0 - 60_000) });
    keepHistory(home, [old, recent], T0);
    expect(lines(home).map((e) => e["eventId"])).toEqual([recent["eventId"]]);
    // Eight days later, with nothing to send: the uploader's start prunes the file.
    const later = T0 + 8 * 24 * 3600_000;
    expect(readHistory(home, later)).toEqual([]); // reading filters too, before any rewrite
    await runUploader({ glassboxHome: home, fetch: fakeFetch(acceptAll).fn, ...clock(later), ...once });
    expect(historyText(home)).toBe("");
  });

  it.skipIf(!posix)("RT-HIST-4: the file is owner-only (600) in an owner-only folder, and is replaced whole, never edited in place", () => {
    const { home } = makeHome();
    fs.chmodSync(home, 0o700);
    keepHistory(home, [spoolEvent()], T0);
    const file = path.join(home, HISTORY_FILE);
    expect(fs.statSync(file).mode & 0o777).toBe(0o600);
    const inode = fs.statSync(file).ino;
    keepHistory(home, [spoolEvent()], T0);
    expect(fs.statSync(file).ino).not.toBe(inode); // a new file renamed into place
    expect(fs.statSync(file).mode & 0o777).toBe(0o600);
    expect(fs.readdirSync(home).filter((n) => n.endsWith(".tmp"))).toEqual([]);
  });

  it("RT-HIST-5: a link planted at history.jsonl is never followed: its target is unchanged, and uploading carries on", async () => {
    const { home } = makeHome();
    const outside = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "gbx-outside-")), "victim.txt");
    fs.writeFileSync(outside, "do not touch\n");
    try { fs.symlinkSync(outside, path.join(home, HISTORY_FILE), "file"); } catch { return; } // Windows without the right to make links: nothing to test
    writeSpool(home, "1-1-a", [spoolEvent()]);
    const f = fakeFetch(acceptAll);
    const r = await runUploader({ glassboxHome: home, fetch: f.fn, ...clock(), ...once });
    expect(r.status).toBe("done");
    expect(r.sent).toBe(1);
    expect(fs.readFileSync(outside, "utf8")).toBe("do not touch\n");
    expect(readHistory(home, T0)).toEqual([]);
    expect(fs.readFileSync(path.join(home, "logs", "uploader.log"), "utf8")).toContain("history-skipped");
  });

  it("RT-HIST-5b: anything at history.jsonl that isn't a plain file of this user (here a folder, on every OS) is left alone, and uploading carries on", async () => {
    const { home } = makeHome();
    fs.mkdirSync(path.join(home, HISTORY_FILE));
    fs.writeFileSync(path.join(home, HISTORY_FILE, "keep.txt"), "untouched\n");
    writeSpool(home, "1-1-a", [spoolEvent()]);
    const r = await runUploader({ glassboxHome: home, fetch: fakeFetch(acceptAll).fn, ...clock(), ...once });
    expect(r.status).toBe("done");
    expect(r.sent).toBe(1);
    expect(fs.readFileSync(path.join(home, HISTORY_FILE, "keep.txt"), "utf8")).toBe("untouched\n");
    expect(readHistory(home, T0)).toEqual([]);
    expect(fs.readFileSync(path.join(home, "logs", "uploader.log"), "utf8")).toContain("history-skipped");
  });

  it("RT-HIST-6: forged, malformed or future-dated lines are ignored", () => {
    const { home } = makeHome();
    const good = spoolEvent({ ts: iso(T0 - 1000) });
    fs.writeFileSync(path.join(home, HISTORY_FILE), [
      "not json",
      JSON.stringify({ kind: "tool_pre", eventId: "x" }),
      JSON.stringify(spoolEvent({ ts: iso(T0 + 3 * 24 * 3600_000) })), // three days ahead
      JSON.stringify(spoolEvent({ summary: { cmd: "x".repeat(70_000) } })), // over the protocol's limits
      JSON.stringify(good),
    ].join("\n") + "\n", { mode: 0o600 });
    expect(readHistory(home, T0).map((e) => e.eventId)).toEqual([good["eventId"]]);
    keepHistory(home, [], T0);
    expect(lines(home).map((e) => e["eventId"])).toEqual([good["eventId"]]);
  });

  it("RT-HIST-7: the same batch kept twice (a crash before its outbox file was removed, then a resend) gives one line per event", () => {
    const { home } = makeHome();
    const batch = [spoolEvent(), spoolEvent()];
    keepHistory(home, batch, T0);
    keepHistory(home, batch.map((e, i) => ({ ...e, deviceSeq: i })), T0);
    expect(lines(home)).toHaveLength(2);
  });

  it("RT-HIST-8: only what the server accepted is kept; heartbeats never are", async () => {
    const { home } = makeHome();
    writeSpool(home, "1-1-a", [spoolEvent()]);
    await runUploader({ glassboxHome: home, fetch: fakeFetch(() => ({ status: 503 })).fn, ...clock(), idleExitMs: 0 });
    expect(readHistory(home, T0)).toEqual([]);
    const heartbeat: Record<string, unknown> = { ...spoolEvent({ summary: {} }), kind: "heartbeat" };
    delete heartbeat["tool"];
    delete heartbeat["verdict"];
    delete heartbeat["appliedAs"];
    expect(v.is(SpoolEvent, heartbeat)).toBe(true); // a real heartbeat, so the test is about keeping, not validity
    keepHistory(home, [heartbeat], T0);
    expect(readHistory(home, T0)).toEqual([]);
  });
});
