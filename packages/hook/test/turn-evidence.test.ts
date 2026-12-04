// Evidence for "protection may be off": tool calls that ran without a Glassbox check.
// - At Stop, the hook counts the turn's tool calls in Claude Code's transcript and compares them
//   with the calls it checked; only the two counts are uploaded. The transcript format isn't a
//   documented interface (checked against a live capture, Claude Code 2.1.x): anything it can't
//   read is reported as "unreadable", never guessed.
// - A PostToolUse / PostToolUseFailure / PostToolBatch entry for a call that was never checked is
//   flagged `unchecked`.
// - UserPromptSubmit records a "prompt" event (no prompt text).
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { runHook, type HookEventArg } from "../src/index.js";
import { bash, common, makeEnv, post, pre, spooled } from "./helpers.js";

type Env = ReturnType<typeof makeEnv>;
const run = (env: Env, event: HookEventArg, payload: unknown) => runHook(event, JSON.stringify(payload), env);

/** A transcript in the shape Claude Code writes (verified against a capture): one JSON object per line. */
function transcript(env: Env, lines: object[], name = "6f1c0a52-0000-4000-8000-00000000f001.jsonl"): string {
  const dir = path.join(env.homeDir, ".claude", "projects", "C--proj");
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, name);
  fs.writeFileSync(file, lines.map((l) => JSON.stringify(l)).join("\n") + "\n");
  return file;
}
const prompt = (text = "do the thing") => ({ type: "user", isSidechain: false, promptId: "p-1", message: { role: "user", content: text } });
const toolUse = (id: string, name = "Bash", sidechain = false) => ({ type: "assistant", isSidechain: sidechain, message: { role: "assistant", content: [{ type: "tool_use", id, name, input: {} }] } });
const toolResult = (id: string, sidechain = false) => ({ type: "user", isSidechain: sidechain, promptId: "p-1", message: { role: "user", content: [{ type: "tool_result", tool_use_id: id, content: "ok" }] } });
const text = (t = "done") => ({ type: "assistant", isSidechain: false, message: { role: "assistant", content: [{ type: "text", text: t }] } });
const noise = [{ type: "session-owner" }, { type: "attachment" }, { type: "last-prompt" }, { type: "tools-used", tools: ["Bash"] }];

const stop = (env: Env, transcriptPath: string) => run(env, "stop", { ...common(env, { transcript_path: transcriptPath }), hook_event_name: "Stop", stop_hook_active: false });
const lastStop = (env: Env) => spooled(env).filter((e) => e.kind === "session_stop").at(-1);
const checked = (env: Env, id: string) => run(env, "pre", pre(env, "Bash", bash("echo hi"), id));

describe("turn evidence at Stop (transcript counts)", () => {
  it("every tool call in the turn was checked: unchecked 0", () => {
    const env = makeEnv();
    checked(env, "toolu_A1");
    checked(env, "toolu_A2");
    const t = transcript(env, [...noise, prompt(), toolUse("toolu_A1"), toolUse("toolu_A2", "Glob"), toolResult("toolu_A2"), toolResult("toolu_A1"), text()]);
    stop(env, t);
    expect(lastStop(env)?.turn).toEqual({ toolUses: 2, unchecked: 0, transcript: "read" });
  });

  it("RT-TURN-1: tool hooks removed: the transcript shows calls the hook never checked", () => {
    const env = makeEnv();
    const t = transcript(env, [prompt(), toolUse("toolu_B1"), toolResult("toolu_B1"), toolUse("toolu_B2", "Read"), toolResult("toolu_B2"), text()]);
    stop(env, t);
    expect(lastStop(env)?.turn).toEqual({ toolUses: 2, unchecked: 2, transcript: "read" });
  });

  it("RT-TURN-2: a text-only turn (no tools) is never evidence", () => {
    const env = makeEnv();
    stop(env, transcript(env, [...noise, prompt("hi"), text("hi")]));
    expect(lastStop(env)?.turn).toEqual({ toolUses: 0, unchecked: 0, transcript: "read" });
  });

  it("only the current turn counts: calls before the latest prompt don't", () => {
    const env = makeEnv();
    checked(env, "toolu_C2");
    stop(env, transcript(env, [prompt("first"), toolUse("toolu_C1"), toolResult("toolu_C1"), text(), prompt("second"), toolUse("toolu_C2"), toolResult("toolu_C2"), text()]));
    expect(lastStop(env)?.turn).toEqual({ toolUses: 1, unchecked: 0, transcript: "read" });
  });

  it("subagent (sidechain) lines don't count: subagents' calls are hooked separately", () => {
    const env = makeEnv();
    stop(env, transcript(env, [prompt(), toolUse("toolu_S1", "Bash", true), toolResult("toolu_S1", true), text()]));
    expect(lastStop(env)?.turn).toEqual({ toolUses: 0, unchecked: 0, transcript: "read" });
  });

  it("a call whose result hasn't been written yet still counts", () => {
    const env = makeEnv();
    stop(env, transcript(env, [prompt(), toolUse("toolu_D1")]));
    expect(lastStop(env)?.turn).toEqual({ toolUses: 1, unchecked: 1, transcript: "read" });
  });

  it("RT-TURN-3: no transcript, an empty path, garbage, or no prompt line: 'unreadable', never guessed as evidence", () => {
    const env = makeEnv();
    for (const p of ["", path.join(env.homeDir, ".claude", "projects", "C--proj", "missing.jsonl"), transcript(env, ["not json" as unknown as object]), transcript(env, [text(), toolUse("toolu_E1")], "noprompt.jsonl")]) {
      stop(env, p);
      expect(lastStop(env)?.turn, p).toEqual({ toolUses: 0, unchecked: 0, transcript: "unreadable" });
    }
  });

  it("RT-TURN-4: a transcript path outside Claude Code's projects folder, or a link, is never read", () => {
    const env = makeEnv();
    const outside = path.join(env.root, "elsewhere.jsonl");
    fs.writeFileSync(outside, [prompt(), toolUse("toolu_F1")].map((l) => JSON.stringify(l)).join("\n"));
    const inGlassbox = path.join(env.glassboxHome, "x.jsonl");
    fs.mkdirSync(env.glassboxHome, { recursive: true });
    fs.writeFileSync(inGlassbox, fs.readFileSync(outside));
    const traversal = path.join(env.homeDir, ".claude", "projects", "..", "..", "elsewhere.jsonl");
    for (const p of [outside, inGlassbox, traversal, "relative/path.jsonl"]) {
      stop(env, p);
      expect(lastStop(env)?.turn, p).toEqual({ toolUses: 0, unchecked: 0, transcript: "unreadable" });
    }
    const link = path.join(env.homeDir, ".claude", "projects", "C--proj", "link.jsonl");
    fs.mkdirSync(path.dirname(link), { recursive: true });
    try { fs.symlinkSync(outside, link); } catch { return; } // links need rights on Windows
    stop(env, link);
    expect(lastStop(env)?.turn).toEqual({ toolUses: 0, unchecked: 0, transcript: "unreadable" });
  });

  it("RT-TURN-5: a huge transcript: only the tail is read; the latest turn is still counted", () => {
    const env = makeEnv();
    const filler = Array.from({ length: 40_000 }, (_, i) => ({ type: "attachment", n: i, pad: "x".repeat(150) }));
    const t = transcript(env, [prompt("old"), ...filler, prompt("latest"), toolUse("toolu_G1"), toolResult("toolu_G1")]);
    expect(fs.statSync(t).size).toBeGreaterThan(5 * 1024 * 1024);
    const started = Date.now();
    stop(env, t);
    expect(lastStop(env)?.turn).toEqual({ toolUses: 1, unchecked: 1, transcript: "read" });
    expect(Date.now() - started).toBeLessThan(2000);
  });

  it("only the counts are uploaded: no tool ids, names or text from the transcript", () => {
    const env = makeEnv();
    const t = transcript(env, [prompt("my secret prompt"), toolUse("toolu_SECRETID1", "mcp__bank__transfer"), toolResult("toolu_SECRETID1"), text("secret reply")]);
    stop(env, t);
    const raw = fs.readdirSync(path.join(env.glassboxHome, "spool")).map((f) => fs.readFileSync(path.join(env.glassboxHome, "spool", f), "utf8")).join("");
    for (const s of ["secret", "SECRETID", "bank", "transfer"]) expect(raw).not.toContain(s);
  });
});

describe("tool calls that ran or were refused without a check", () => {
  it("PostToolUse for a checked call: no flag; for a call never checked: unchecked", () => {
    const env = makeEnv();
    run(env, "pre", pre(env, "Bash", bash("echo a"), "toolu_H1"));
    run(env, "post", post(env, "Bash", bash("echo a"), "toolu_H1", { stdout: "a", stderr: "", interrupted: false }));
    run(env, "post", post(env, "Bash", bash("echo b"), "toolu_H2", { stdout: "b", stderr: "", interrupted: false }));
    const posts = spooled(env).filter((e) => e.kind === "tool_post");
    expect(posts.find((e) => e.callId === "toolu_H1")?.unchecked).toBeUndefined();
    expect(posts.find((e) => e.callId === "toolu_H2")).toMatchObject({ outcome: "ran", unchecked: true });
  });

  it("RT-TURN-6: a result that arrives after the turn ended (its open decision already closed) isn't called unchecked", () => {
    const env = makeEnv();
    run(env, "pre", pre(env, "Bash", bash("sleep 1"), "toolu_I1"));
    run(env, "stop", { ...common(env), hook_event_name: "Stop", stop_hook_active: false });
    run(env, "post", post(env, "Bash", bash("sleep 1"), "toolu_I1", { stdout: "", stderr: "", interrupted: false }));
    const late = spooled(env).filter((e) => e.kind === "tool_post" && e.callId === "toolu_I1").at(-1);
    expect(late?.unchecked).toBeUndefined();
  });

  it("PostToolUseFailure for a call never checked: unchecked", () => {
    const env = makeEnv();
    run(env, "post-failure", { ...common(env), hook_event_name: "PostToolUseFailure", tool_name: "Bash", tool_input: bash("false"), tool_use_id: "toolu_J1", error: "Exit code 1", is_interrupt: false });
    expect(spooled(env).find((e) => e.callId === "toolu_J1")).toMatchObject({ outcome: "failed", unchecked: true });
  });

  it("PostToolBatch: a call that never ran and was never checked is recorded (it used to be dropped)", () => {
    const env = makeEnv();
    run(env, "post-batch", { ...common(env), hook_event_name: "PostToolBatch", tool_calls: [{ tool_name: "Bash", tool_input: bash("rm -rf x"), tool_use_id: "toolu_K1", tool_response: "Permission denied by user" }] });
    expect(spooled(env).find((e) => e.callId === "toolu_K1")).toMatchObject({ kind: "tool_post", outcome: "refused-not-run", unchecked: true });
  });
});

describe("prompts", () => {
  it("UserPromptSubmit records a 'prompt' event without the prompt's text", () => {
    const env = makeEnv();
    run(env, "user-prompt", { ...common(env), hook_event_name: "UserPromptSubmit", prompt: "my very private prompt" });
    const e = spooled(env).find((x) => x.kind === "prompt");
    expect(e).toBeDefined();
    expect(JSON.stringify(e)).not.toContain("private");
  });
});
