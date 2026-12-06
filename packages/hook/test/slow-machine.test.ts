// A slow machine, simulated: the clock the engine and hook read (performance.now) runs N times
// faster than real time, so every check looks N times slower. The hook passes the engine
// 750 ms (PreToolUse) and 1,500 ms (PostToolUse) instead of the engine's 100 ms default.
// - Normal inputs (the T-CORPUS commands) on a slowed clock give the same verdicts as on a
//   normal clock: no false denies from the time limit.
// - Checks over 100 ms are recorded as slowCheck in the event.
// - Huge or pathological inputs still hit the limit (CP-LIMIT-010) and are treated as degraded.
// - The timing comparison over T-CORPUS (RT-HOOK-26) is slow-machine.compare.ts: its own
//   non-gating CI job (hook-timing.yml).
import { afterEach, describe, expect, it, vi } from "vitest";
import { eventLine, HARD_STOP_MS, runHook, SLOW_CHECK_MS } from "../src/index.js";
import { bash, makeEnv, post, pre, spooled, toolUseId } from "./helpers.js";
import { decision, slowClock } from "./slow-clock.js";

afterEach(() => vi.restoreAllMocks());

describe("slow machine (simulated)", () => {
  it("passes 750 ms (PreToolUse) and 1,500 ms (PostToolUse) to the engine", () => {
    expect(HARD_STOP_MS).toEqual({ pre: 750, post: 1500 });
  });

  // Rewritten 2026-11-26: the earlier version slowed one real check to ~200 ms and expected
  // slowCheck, but the engine intermittently reports a check's time as ~0 ms on CI (it
  // subtracts what it counts as one-time setup), so producing one slow check isn't reliable.
  // The property is tested exactly instead, here and in RT-HOOK-26 (slow-machine.compare.ts: every event, slowed clock).
  it("records exactly the checks over 100 ms as slowCheck", () => {
    const base = { sessionId: "00000000-0000-4000-8000-0000000000aa", mode: "balanced" as const, project: { idHash: "a".repeat(64), label: "p" }, degradedReasons: [] };
    const slowOf = (engineMs: number) => (JSON.parse(eventLine(base, { kind: "session_start", engineMs })!) as { timing: { slowCheck?: boolean } }).timing.slowCheck;
    expect(SLOW_CHECK_MS).toBe(100);
    expect(slowOf(100.01)).toBe(true);
    expect(slowOf(750)).toBe(true);
    expect(slowOf(100)).toBeUndefined();
    expect(slowOf(3)).toBeUndefined();
    expect(slowOf(0)).toBeUndefined();
  });

  it("RT-HOOK-27: a pathological command still hits the limit and is denied as degraded high-risk", () => {
    const env = makeEnv();
    // 2,000 chained commands with substitutions: real work, then made 400x slower.
    const cmd = Array.from({ length: 2000 }, (_, i) => `echo "$(printf %s ${i})" > /tmp/x${i}`).join(" && ");
    slowClock(400);
    const r = runHook("pre", JSON.stringify(pre(env, "Bash", bash(cmd))), env);
    vi.restoreAllMocks();
    const e = spooled(env).find((x) => x.kind === "tool_pre")!;
    expect(e.degradedReasons ?? []).toContain("CP-LIMIT-010");
    expect(decision(r.stdout)).toBe("deny");
  });

  it("RT-HOOK-28: a huge tool result still hits the limit (degraded, recorded)", () => {
    const env = makeEnv();
    const id = toolUseId();
    const input = bash("cat big.json");
    runHook("pre", JSON.stringify(pre(env, "Bash", input, id)), env);
    const fields = Object.fromEntries(Array.from({ length: 2000 }, (_, i) => [`f${i}`, "x".repeat(512)]));
    slowClock(400);
    runHook("post", JSON.stringify(post(env, "Bash", input, id, { stdout: JSON.stringify(fields), stderr: "", interrupted: false, isImage: false })), env);
    vi.restoreAllMocks();
    const e = spooled(env).find((x) => x.kind === "tool_post")!;
    expect(e.degraded).toBe(true);
    expect(e.timing.slowCheck).toBe(true);
  });
});
