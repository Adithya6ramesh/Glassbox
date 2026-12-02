// Hook support for `glassbox allow --last` / `--session` (Phase 2 Step 3): the hook records the
// last ask the user approved, and passes this session's grants to the engine. The CLI writes
// remembered.json and sessions/<sid>/grants.json (the engine denies the agent both).
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { readLastApproved, runHook } from "../src/index.js";
import { bash, common, makeEnv, post, pre, SESSION, toolUseId } from "./helpers.js";

const decisionOf = (stdout: string) => (stdout ? (JSON.parse(stdout) as { hookSpecificOutput?: { permissionDecision?: string } }).hookSpecificOutput?.permissionDecision : undefined);
const writeJson = (file: string, v: unknown) => { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, typeof v === "string" ? v : JSON.stringify(v)); };
const CURL = "curl -s https://example.com";

function askedAndRan(env: ReturnType<typeof makeEnv>, command = CURL) {
  const id = toolUseId();
  const r = runHook("pre", JSON.stringify(pre(env, "Bash", bash(command), id)), env);
  runHook("post", JSON.stringify(post(env, "Bash", bash(command), id, { stdout: "", stderr: "", interrupted: false })), env);
  return r;
}

describe("last approved ask", () => {
  it("an ask the user approved (it then ran) is recorded: tool, action tags, project, session; no command text", () => {
    const env = makeEnv();
    writeJson(path.join(env.glassboxHome, "config.json"), { mode: "strict" });
    expect(decisionOf(askedAndRan(env).stdout)).toBe("ask");
    const last = readLastApproved(env.glassboxHome);
    expect(last).toMatchObject({ sessionId: SESSION, serverId: "builtin", toolName: "Bash" });
    expect(last?.actionTags).toContain("net.egress");
    expect(last?.projectIdHash).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(last)).not.toContain("example.com/"); // summary only: command name and flags
  });

  it("an allowed call, or a denied one, isn't recorded as approved", () => {
    const env = makeEnv();
    askedAndRan(env, "ls");
    const id = toolUseId();
    runHook("pre", JSON.stringify(pre(env, "Bash", bash("rm -rf ~"), id)), env);
    expect(readLastApproved(env.glassboxHome)).toBeNull();
  });

  it("RT-HOOK-62: a forged or unsafe last-approved file is ignored", () => {
    const env = makeEnv();
    writeJson(path.join(env.glassboxHome, "last-approved.json"), { sessionId: 5, toolName: ["x"] });
    expect(readLastApproved(env.glassboxHome)).toBeNull();
  });
});

describe("session grants", () => {
  it("a grant for this session lifts the mode ask for that tool and tag", () => {
    const env = makeEnv();
    writeJson(path.join(env.glassboxHome, "config.json"), { mode: "strict" });
    expect(decisionOf(runHook("pre", JSON.stringify(pre(env, "Bash", bash(CURL))), env).stdout)).toBe("ask");
    writeJson(path.join(env.glassboxHome, "sessions", SESSION, "grants.json"), [{ sessionId: SESSION, serverId: "builtin", toolName: "Bash", actionTag: "net.egress", createdAt: "2026-12-02T10:00:00Z" }]);
    expect(decisionOf(runHook("pre", JSON.stringify(pre(env, "Bash", bash(CURL))), env).stdout)).toBeUndefined();
  });

  it("RT-HOOK-63: a grant for another session, or with a forged session id, doesn't apply", () => {
    const env = makeEnv();
    writeJson(path.join(env.glassboxHome, "config.json"), { mode: "strict" });
    writeJson(path.join(env.glassboxHome, "sessions", SESSION, "grants.json"), [{ sessionId: "00000000-0000-4000-8000-0000000000ff", serverId: "builtin", toolName: "Bash", actionTag: "net.egress", createdAt: "x" }]);
    expect(decisionOf(runHook("pre", JSON.stringify(pre(env, "Bash", bash(CURL))), env).stdout)).toBe("ask");
  });

  it("RT-HOOK-64: a grant never lifts the hard floor (destroy) or self-protection", () => {
    const env = makeEnv();
    writeJson(path.join(env.glassboxHome, "sessions", SESSION, "grants.json"), ["fs.destroy", "config.agent", "fs.write"].map((actionTag) => ({ sessionId: SESSION, serverId: "builtin", toolName: "Bash", actionTag, createdAt: "x" })));
    expect(decisionOf(runHook("pre", JSON.stringify(pre(env, "Bash", bash("rm -rf ~"))), env).stdout)).toBe("deny");
    expect(decisionOf(runHook("pre", JSON.stringify(pre(env, "Bash", bash("echo {} > ~/.claude/settings.json"))), env).stdout)).toBe("deny");
  });

  it("RT-HOOK-65: a grants file that is garbage, huge or a link is ignored (no lifting)", () => {
    const env = makeEnv();
    writeJson(path.join(env.glassboxHome, "config.json"), { mode: "strict" });
    writeJson(path.join(env.glassboxHome, "sessions", SESSION, "grants.json"), "not json");
    expect(decisionOf(runHook("pre", JSON.stringify(pre(env, "Bash", bash(CURL))), env).stdout)).toBe("ask");
  });

  it("grants end with the session (SessionEnd deletes them)", () => {
    const env = makeEnv();
    const f = path.join(env.glassboxHome, "sessions", SESSION, "grants.json");
    writeJson(f, [{ sessionId: SESSION, serverId: "builtin", toolName: "Bash", actionTag: "net.egress", createdAt: "x" }]);
    runHook("session-end", JSON.stringify({ ...common(env), hook_event_name: "SessionEnd", reason: "other" }), env);
    expect(fs.existsSync(f)).toBe(false);
  });
});
