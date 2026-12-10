// The CLI's second lock for protection-changing commands (confirm-settings, restore-settings,
// mode, allow, login, logout, install, uninstall, doctor --fix).
//
// The FIRST lock is the engine: it denies the agent every Glassbox subcommand that isn't
// read-only, however it is launched. This one catches what gets past it:
//   1. stdin and stdout must be a terminal (the agent's tools, pipes and detached launches aren't);
//   2. no Claude Code environment markers (CLAUDECODE, CLAUDE_CODE_ENTRYPOINT: observed 2026-12-02
//      on Claude Code in VS Code; they can be removed, so they're only a quick first check);
//   3. no coding agent among this process's ancestors (a fake terminal started under Claude Code:
//      script, expect, unbuffer, python pty, node-pty, winpty, ConPTY);
//   4. the person types a random code shown on screen.
// It does NOT stop a script that drives a terminal started outside Claude Code (a tmux/screen
// session the user already had, or a scheduled task with a visible console): that terminal is
// real, has no agent ancestor, and its screen can be read. Not unbeatable; documented.
import { messages } from "./messages.js";

export interface ProcessInfo { pid: number; ppid: number; name: string; cmdline: string }

export interface HumanCheckEnv {
  stdinIsTTY: boolean;
  stdoutIsTTY: boolean;
  env: Readonly<Record<string, string | undefined>>;
  /** This process's ancestors, nearest first (self excluded); null if they can't be read. */
  ancestors: () => ProcessInfo[] | null;
  write: (text: string) => void;
  /** Show `text` and read one line typed at the terminal; null on end of input or timeout. */
  prompt: (text: string) => Promise<string | null>;
  /** Called once the code check is over, to release the terminal (prompt.ts). */
  endPrompt?: () => void;
  randomCode?: () => string;
}

export type HumanResult = { ok: true } | { ok: false; reason: "no-terminal" | "agent-environment" | "agent-ancestor" | "process-check-failed" | "wrong-code" };

const AGENT_NAMES = /^(claude|codex|gemini|cursor-agent|opencode|goose|amp|crush|copilot|kiro-cli|kiro|cline|qwen|aider)(\.exe|\.cmd)?$/i;
const AGENT_CMDLINE = /(@anthropic-ai[\\/]claude-code|claude-code[\\/](cli|bin)|@openai[\\/]codex|@google[\\/]gemini-cli|\baider\b(?![\w-]*\.)|@qwen-code|kiro-cli|cursor-agent)/i;

/** A coding agent's process (by its executable name, or a Node/Python command line that runs one). */
export function isAgentProcess(p: ProcessInfo): boolean {
  const base = p.name.split(/[\\/]/).pop() ?? p.name;
  if (AGENT_NAMES.test(base)) return true;
  return /^(node|nodejs|bun|deno|python\d*(\.\d+)?)(\.exe)?$/i.test(base) && AGENT_CMDLINE.test(p.cmdline);
}

const CODE_ALPHABET = "ACDEFGHJKMNPQRTUVWXY34679";
const ATTEMPTS = 3;

function newCode(): string {
  const bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  return [...bytes].map((b) => CODE_ALPHABET[b % CODE_ALPHABET.length]).join("");
}

export async function confirmHuman(e: HumanCheckEnv, command: string): Promise<HumanResult> {
  if (!e.stdinIsTTY || !e.stdoutIsTTY) {
    e.write(messages.noTerminal(command));
    return { ok: false, reason: "no-terminal" };
  }
  if (e.env["CLAUDECODE"] || e.env["CLAUDE_CODE_ENTRYPOINT"]) {
    e.write(messages.insideAgent(command));
    return { ok: false, reason: "agent-environment" };
  }
  let chain: ProcessInfo[] | null;
  try {
    chain = e.ancestors();
  } catch {
    chain = null;
  }
  if (chain === null) {
    e.write(messages.processCheckFailed(command));
    return { ok: false, reason: "process-check-failed" };
  }
  if (chain.slice(0, 64).some(isAgentProcess)) {
    e.write(messages.insideAgent(command));
    return { ok: false, reason: "agent-ancestor" };
  }
  const code = (e.randomCode ?? newCode)();
  try {
    for (let i = 0; i < ATTEMPTS; i++) {
      const typed = await e.prompt(messages.codePrompt(code, i));
      if (typed === null) break;
      if (typed.replace(/\s+/g, "").toUpperCase() === code) return { ok: true };
    }
  } finally {
    e.endPrompt?.();
  }
  e.write(messages.wrongCode());
  return { ok: false, reason: "wrong-code" };
}

/** Walk up from `pid` through a process table (nearest ancestor first), with loop and depth guards. */
export function ancestorsOf(pid: number, table: ReadonlyMap<number, ProcessInfo>): ProcessInfo[] {
  const out: ProcessInfo[] = [];
  const seen = new Set<number>([pid]);
  let cur = table.get(pid)?.ppid;
  while (cur !== undefined && cur > 0 && !seen.has(cur) && out.length < 64) {
    seen.add(cur);
    const p = table.get(cur);
    if (!p) break;
    out.push(p);
    cur = p.ppid;
  }
  return out;
}
