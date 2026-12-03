// The CLI's second lock: protection-changing commands need a person at a real terminal who types
// a code shown on screen. The first lock is the engine (it denies `glassbox <protection command>`
// to the agent however it is launched). This lock is NOT unbeatable: see "what it does not stop".
import { describe, expect, it } from "vitest";
import { confirmHuman, isAgentProcess, type HumanCheckEnv, type ProcessInfo } from "../src/human.js";

const P = (pid: number, ppid: number, name: string, cmdline = name): ProcessInfo => ({ pid, ppid, name, cmdline });
const userTerminal: ProcessInfo[] = [P(2, 3, "bash"), P(3, 4, "gnome-terminal-server"), P(4, 1, "systemd")];
const underClaude: ProcessInfo[] = [P(2, 3, "bash"), P(3, 4, "claude"), P(4, 5, "zsh"), P(5, 1, "login")];

function env(over: Partial<HumanCheckEnv> & { typed?: (string | null)[] } = {}): HumanCheckEnv & { out: string[]; prompts: number } {
  const typed = [...(over.typed ?? [])];
  const out: string[] = [];
  const e = {
    stdinIsTTY: true, stdoutIsTTY: true, env: {}, ancestors: () => userTerminal,
    write: (s: string) => { out.push(s); },
    prompt: async (s: string) => { out.push(s); e.prompts++; return typed.length ? (typed.shift() ?? null) : null; },
    randomCode: () => "K7MQ2X",
    out, prompts: 0,
    ...over,
  };
  return e;
}

describe("a person at a terminal who types the code passes", () => {
  it("the code is shown, typed back (case and spaces don't matter), and accepted", async () => {
    const e = env({ typed: ["  k7mq2x "] });
    expect(await confirmHuman(e, "confirm-settings")).toEqual({ ok: true });
    expect(e.out.join("")).toContain("K7MQ2X");
  });

  it("a wrong code is refused after three tries, and nothing is accepted", async () => {
    const e = env({ typed: ["AAAAAA", "K7MQ2", "K7MQ2XX"] });
    expect(await confirmHuman(e, "confirm-settings")).toEqual({ ok: false, reason: "wrong-code" });
    expect(e.prompts).toBe(3);
  });

  it("no answer (end of input, or the 2-minute timeout) is a refusal", async () => {
    expect(await confirmHuman(env({ typed: [] }), "confirm-settings")).toEqual({ ok: false, reason: "wrong-code" });
  });
});

describe("what the second lock stops", () => {
  it("RT-CLI-1: not a terminal: the agent's Bash/PowerShell tool, a pipe, or input from a file (`< code.txt`)", async () => {
    for (const over of [{ stdinIsTTY: false }, { stdoutIsTTY: false }, { stdinIsTTY: false, stdoutIsTTY: false }]) {
      const e = env({ ...over, typed: ["K7MQ2X"] });
      expect(await confirmHuman(e, "confirm-settings"), JSON.stringify(over)).toEqual({ ok: false, reason: "no-terminal" });
      expect(e.prompts).toBe(0); // the code is never shown
    }
  });

  it("RT-CLI-2: detached launches have no terminal: nohup, setsid, at/cron, systemd-run, schtasks, start /b, Start-Process -WindowStyle Hidden", async () => {
    // All of these start the CLI without a controlling terminal, so stdin/stdout aren't TTYs.
    expect(await confirmHuman(env({ stdinIsTTY: false, stdoutIsTTY: false, ancestors: () => [P(9, 1, "cron")] }), "confirm-settings")).toEqual({ ok: false, reason: "no-terminal" });
  });

  it("RT-CLI-3: a fake terminal started under Claude Code (script, expect, unbuffer, python pty, node-pty, winpty, ConPTY): Claude Code is an ancestor", async () => {
    for (const chain of [
      [P(2, 3, "python3", "python3 drive.py"), P(3, 4, "bash"), P(4, 5, "claude"), P(5, 1, "zsh")],
      [P(2, 3, "script"), P(3, 4, "bash"), P(4, 5, "node", "node /usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"), P(5, 1, "zsh")],
      [P(2, 3, "winpty.exe"), P(3, 4, "bash.exe"), P(4, 5, "cmd.exe"), P(5, 6, "claude.exe"), P(6, 7, "Code.exe")],
      [P(2, 3, "node.exe", "node.exe C:\\Users\\u\\drive.js"), P(3, 4, "powershell.exe"), P(4, 5, "cmd.exe"), P(5, 6, "claude.exe"), P(6, 1, "explorer.exe")],
    ]) {
      const e = env({ ancestors: () => chain, typed: ["K7MQ2X"] });
      expect(await confirmHuman(e, "confirm-settings"), chain.map((c) => c.name).join("<")).toEqual({ ok: false, reason: "agent-ancestor" });
      expect(e.prompts).toBe(0);
    }
  });

  it("RT-CLI-4: other coding agents as ancestors are refused too", async () => {
    for (const a of ["codex", "gemini", "cursor-agent", "opencode", "goose", "copilot", "kiro-cli", "qwen", "crush", "amp"]) {
      expect(await confirmHuman(env({ ancestors: () => [P(2, 3, "bash"), P(3, 1, a)] }), "x"), a).toEqual({ ok: false, reason: "agent-ancestor" });
    }
    expect(isAgentProcess(P(1, 0, "python3", "python3 -m aider --model x"))).toBe(true);
  });

  it("RT-CLI-5: Claude Code's environment markers (CLAUDECODE=1, CLAUDE_CODE_ENTRYPOINT) are refused, e.g. Claude Code's own `!` command", async () => {
    expect(await confirmHuman(env({ env: { CLAUDECODE: "1" } }), "x")).toEqual({ ok: false, reason: "agent-environment" });
    expect(await confirmHuman(env({ env: { CLAUDE_CODE_ENTRYPOINT: "claude-vscode" } }), "x")).toEqual({ ok: false, reason: "agent-environment" });
  });

  it("RT-CLI-6: if the process tree can't be read, it fails closed", async () => {
    expect(await confirmHuman(env({ ancestors: () => null, typed: ["K7MQ2X"] }), "x")).toEqual({ ok: false, reason: "process-check-failed" });
  });

  it("RT-CLI-7: an ancestor loop or a very deep tree doesn't hang the check", async () => {
    const loop = [P(2, 3, "bash"), P(3, 2, "bash")];
    expect((await confirmHuman(env({ ancestors: () => loop, typed: ["K7MQ2X"] }), "x")).ok).toBe(true);
  });

  it("names that merely contain 'claude' aren't agents (a user's own tools)", () => {
    expect(isAgentProcess(P(1, 0, "claudette"))).toBe(false);
    expect(isAgentProcess(P(1, 0, "code", "code --folder-uri claude-notes"))).toBe(false);
    expect(isAgentProcess(P(1, 0, "Code.exe"))).toBe(false); // VS Code itself: its terminal is a real terminal
  });
});

describe("what the second lock does NOT stop (documented, not hidden)", () => {
  it("RT-CLI-8: a terminal the user already had open (tmux/screen server, a scheduled task with a visible console) driven by a script: no agent ancestor, a real terminal, and the code is readable on screen", async () => {
    // The script types the code it read from the pane. Only the engine (which denies the
    // command text) and the ask on creating a scheduled task stand in the way: see the summary.
    const e = env({ ancestors: () => [P(2, 3, "bash"), P(3, 1, "tmux: server")], typed: ["K7MQ2X"] });
    expect(await confirmHuman(e, "confirm-settings")).toEqual({ ok: true });
  });

  it("RT-CLI-11: an orphaned process (double fork, setsid, cmd /c start) loses Claude Code from its ancestors: with the markers removed too, only the engine and the typed code remain", async () => {
    // Observed 2026-12-02 on Windows: a process whose parent has exited points at a parent that no
    // longer exists, so the walk stops there; on Linux/macOS it is re-parented to init/systemd.
    const orphan = [P(2, 1, "systemd")];
    expect(await confirmHuman(env({ env: {}, ancestors: () => orphan, typed: ["K7MQ2X"] }), "x")).toEqual({ ok: true });
  });

  it("RT-CLI-9: the environment markers can be removed (`env -u CLAUDECODE`); the ancestor check is what remains", async () => {
    expect(await confirmHuman(env({ env: {}, ancestors: () => underClaude }), "x")).toEqual({ ok: false, reason: "agent-ancestor" });
  });
});
