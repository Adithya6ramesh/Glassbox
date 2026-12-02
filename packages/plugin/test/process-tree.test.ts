// The real process table on this machine (Linux /proc, macOS ps, Windows CIM).
import { describe, expect, it } from "vitest";
import { ancestorsOf, confirmHuman, isAgentProcess } from "../src/human.js";
import { readAncestors } from "../src/process-tree.js";

describe("readAncestors", () => {
  it("reads this test process's parents from the real process table", () => {
    const chain = readAncestors();
    expect(chain).not.toBeNull();
    expect(chain!.length).toBeGreaterThan(0);
    expect(chain![0]!.pid).toBe(process.ppid);
  }, 60_000);

  it("RT-CLI-10: with the real environment and process table, a run from inside Claude Code is refused; a CI run has no agent ancestor", async () => {
    const chain = readAncestors()!;
    if (process.env["CLAUDECODE"] || process.env["CLAUDE_CODE_ENTRYPOINT"]) {
      // Observed 2026-12-02: under vitest the chain can stop below Claude Code (an intermediate
      // process already exited), so the environment marker is what refuses here.
      const r = await confirmHuman({ stdinIsTTY: true, stdoutIsTTY: true, env: process.env, ancestors: () => chain, write: () => undefined, prompt: async () => null }, "x");
      expect(r.ok).toBe(false);
    } else {
      expect(chain.some(isAgentProcess)).toBe(false);
    }
  }, 60_000);

  it("RT-CLI-7: loops and missing parents in the table end the walk", () => {
    const t = new Map([[10, { pid: 10, ppid: 11, name: "a", cmdline: "" }], [11, { pid: 11, ppid: 10, name: "b", cmdline: "" }]]);
    expect(ancestorsOf(10, t).map((p) => p.pid)).toEqual([11]);
    expect(ancestorsOf(99, t)).toEqual([]);
  });
});
