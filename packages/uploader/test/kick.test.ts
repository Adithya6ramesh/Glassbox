// `glassbox-uploader kick` (a Claude Code hook) and the hook → uploader hand-off.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { runHook } from "@glassbox-ai/hook";
import { kick, LOCK_STALE_MS, runUploader } from "../src/index.js";
import { acceptAll, batchOf, clock, eventPosts, fakeFetch, makeHome, noRules } from "./helpers.js";

const record = () => {
  const calls: { cmd: string; args: string[]; opts: unknown }[] = [];
  return { calls, spawnFn: (cmd: string, args: string[], opts: unknown) => { calls.push({ cmd, args, opts }); return { unref: () => undefined }; } };
};

describe("kick", () => {
  it("starts one detached uploader when logged in and no uploader is running", () => {
    const { home, token } = makeHome();
    const r = record();
    expect(kick({ glassboxHome: home, script: "/x/uploader.mjs", spawnFn: r.spawnFn })).toBe("started");
    expect(r.calls).toHaveLength(1);
    expect(r.calls[0]!.cmd).toBe(process.execPath);
    expect(r.calls[0]!.args).toEqual(["/x/uploader.mjs", "run"]);
    expect(r.calls[0]!.opts).toEqual({ detached: true, stdio: "ignore", windowsHide: true });
    expect(JSON.stringify(r.calls)).not.toContain(token); // RT-UPL-11: never on the command line
  });

  it("does nothing when not logged in, revoked, or an uploader holds a fresh lock", () => {
    const r = record();
    expect(kick({ glassboxHome: makeHome({ loggedIn: false }).home, script: "/x", spawnFn: r.spawnFn })).toBe("not-logged-in");
    const revoked = makeHome().home;
    fs.writeFileSync(path.join(revoked, "revoked.json"), "{}");
    expect(kick({ glassboxHome: revoked, script: "/x", spawnFn: r.spawnFn })).toBe("revoked");
    const running = makeHome().home;
    fs.writeFileSync(path.join(running, "uploader.lock"), "{}");
    expect(kick({ glassboxHome: running, script: "/x", spawnFn: r.spawnFn })).toBe("running");
    expect(r.calls).toHaveLength(0);
  });

  it("a stale lock doesn't stop a new uploader", () => {
    const { home } = makeHome();
    const lock = path.join(home, "uploader.lock");
    fs.writeFileSync(lock, "{}");
    const old = (Date.now() - LOCK_STALE_MS - 60_000) / 1000;
    fs.utimesSync(lock, old, old);
    const r = record();
    expect(kick({ glassboxHome: home, script: "/x", spawnFn: r.spawnFn })).toBe("started");
  });

  it("the kick process exits 0 at once with no output, whatever stdin holds (it never blocks Claude Code)", () => {
    const main = fileURLToPath(new URL("../dist/main.js", import.meta.url));
    const { home } = makeHome({ loggedIn: false });
    const t0 = Date.now();
    const r = spawnSync(process.execPath, [main, "kick", "--home", path.dirname(home)], { input: JSON.stringify({ hook_event_name: "Stop" }), encoding: "utf8", timeout: 10_000 });
    expect(r.status).toBe(0);
    expect(r.stdout).toBe("");
    expect(r.stderr).toBe("");
    expect(Date.now() - t0).toBeLessThan(5_000);
  });
});

describe("hook → uploader", () => {
  it("SessionStart writes meta.json (session id, mode, project: no content), and the heartbeat uses it", async () => {
    const { home } = makeHome();
    const project = path.join(path.dirname(home), "proj");
    fs.mkdirSync(project, { recursive: true });
    const env = { homeDir: path.dirname(home), glassboxHome: home, platform: process.platform === "win32" ? "win32" as const : process.platform === "darwin" ? "darwin" as const : "linux" as const, managedSettingsPaths: [] };
    const sid = "00000000-0000-4000-8000-0000000000ab";
    runHook("session-start", JSON.stringify({ session_id: sid, transcript_path: "", cwd: project, hook_event_name: "SessionStart", source: "startup", model: "x" }), env);
    const meta = JSON.parse(fs.readFileSync(path.join(home, "sessions", sid, "meta.json"), "utf8")) as Record<string, unknown>;
    expect(Object.keys(meta).sort()).toEqual(["mode", "project", "sessionId"]);
    expect(JSON.stringify(meta)).not.toContain(project); // a hash and a label, not the path

    const c = clock(Date.now());
    const f = fakeFetch(noRules(acceptAll));
    await runUploader({ glassboxHome: home, fetch: f.fn, ...c, heartbeatMs: 60_000, activeWindowMs: 60_000, idleExitMs: 0 });
    const events = eventPosts(f.requests).flatMap((q) => batchOf(q).events);
    expect(events.some((e) => e.kind === "session_start" && e.sessionId === sid)).toBe(true);
    expect(events.some((e) => e.kind === "heartbeat" && e.sessionId === sid)).toBe(true);
  });
});
