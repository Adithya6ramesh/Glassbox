// RT-HOOK-26, the slow-machine timing comparison: T-CORPUS on a slowed clock must give the same
// decisions as on a normal clock (no false denies from the time limit). It depends on how fast
// this machine runs each check relative to the others, so it is its own CI job and doesn't gate
// (owner decision 2026-12-06, after five adjustments and a node 24 CI failure in saved-rules
// mode): hook-timing.yml runs it and reports the result in the job summary. Never run with saved
// rules (owner decision 2026-12-06). The deterministic slow-machine checks stay in the normal
// suite (slow-machine.test.ts).
// Run: GLASSBOX_HOOK_COMPARE=1 pnpm exec vitest run --project "hook (timing comparison)"
import { afterEach, describe, expect, it, vi } from "vitest";
import { CORPUS } from "../../engine/test/corpus/claude-code-commands.js";
import { runHook } from "../src/index.js";
import { bash, makeEnv, pre, spooled, toolUseId } from "./helpers.js";
import { decision, slowClock } from "./slow-clock.js";

afterEach(() => vi.restoreAllMocks());

interface Check { decision: string; engineMs: number; slow: boolean; hitLimit: boolean }

/**
 * T-CORPUS commands through the hook, all in one folder: each decision plus what its event
 * recorded, matched by tool_use_id (spool-file order isn't reliable within a millisecond).
 */
function runChecks(indexes: readonly number[]): Check[] {
  const env = makeEnv();
  const runs = indexes.map((i) => {
    const c = CORPUS[i]!;
    const id = toolUseId();
    const payload = c.tool === "Bash" ? pre(env, "Bash", bash(c.command), id) : pre(env, "PowerShell", { command: c.command }, id);
    return { id, d: decision(runHook("pre", JSON.stringify(payload), env).stdout) };
  });
  const byId = new Map(spooled(env).filter((e) => e.kind === "tool_pre").map((e) => [e.callId, e]));
  return runs.map(({ id, d }) => {
    const e = byId.get(id)!;
    return { decision: d, engineMs: e.timing.engineMs, slow: e.timing.slowCheck === true, hitLimit: (e.degradedReasons ?? []).includes("CP-LIMIT-010") };
  });
}
const ALL = CORPUS.map((_, i) => i);
const runCorpus = (): Check[] => runChecks(ALL);
const pct = (xs: number[], q: number) => [...xs].sort((a, b) => a - b)[Math.min(xs.length - 1, Math.ceil(q * xs.length) - 1)]!;

describe("slow machine (simulated): timing comparison", () => {
  // Noise only ever adds time (GC, scheduler, a loaded CI runner), so every measurement here is
  // the minimum over 3 passes, and a slowed-clock result counts only if it happens in all 3.
  // A real false deny happens every time; a load spike doesn't hit the same command 3 times.
  // (History: tuned on 2026-11-26 from a median-based factor, then a p99-based one with a single
  // re-run; both flaked in the 50-run stress job under parallel load.)
  it("RT-HOOK-26: T-CORPUS on a slowed clock gives the same decisions (no false denies)", () => {
    runCorpus(); // warm-up: the first, cold pass has one-off outliers
    const normal = [runCorpus(), runCorpus(), runCorpus()];
    const minNormal = ALL.map((i) => Math.min(...normal.map((p) => p[i]!.engineMs)));
    // The simulated machine is defined by its heaviest normal checks: the 99th-percentile
    // command reads ~375 ms, half the 750 ms limit.
    const factor = 375 / Math.max(pct(minNormal, 0.99), 0.05);
    slowClock(factor);
    const slow = [runCorpus(), runCorpus(), runCorpus()];
    vi.restoreAllMocks();

    const base = normal[0]!;
    const always = (pred: (c: Check, i: number) => boolean) => ALL.filter((i) => slow.every((p) => pred(p[i]!, i)));
    const label = (i: number) => `${CORPUS[i]!.command.slice(0, 60)}: ${base[i]!.decision} -> ${slow.map((p) => p[i]!.decision).join("/")}${slow.every((p) => p[i]!.hitLimit) ? " (hit the limit)" : ""}`;
    // The requirement: no false denies. A decision change in all 3 slowed passes fails.
    expect(always((c, i) => c.decision !== base[i]!.decision).map(label)).toEqual([]);
    // A normal check may reach the limit without changing its decision (a degraded read-only
    // check only warns, and a warn sends nothing): allowed for a handful (1%), not more.
    const hits = always((c) => c.hitLimit);
    expect(hits.length, `normal checks that always hit the limit: ${hits.map(label).join("; ")}`).toBeLessThanOrEqual(Math.floor(CORPUS.length / 100));
    // Every event's slowCheck matches its own recorded time, on both clocks.
    for (const c of [...normal, ...slow].flat()) expect(c.slow, `engineMs ${c.engineMs}`).toBe(c.engineMs > 100);
    // Not a trivial pass: some checks were over 100 ms in every slowed pass, so the engine's
    // 100 ms default would have degraded them (and denied the high-risk ones).
    const over100 = always((c) => c.engineMs > 100).length;
    expect(over100, `factor ${factor.toFixed(0)}: ${over100} of ${CORPUS.length} commands over 100 ms in all 3 slowed passes`).toBeGreaterThanOrEqual(Math.floor(CORPUS.length / 100));
  }, 180_000); // seven passes over 532 commands: slow Windows runners need more than the default
});
