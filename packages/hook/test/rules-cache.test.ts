// Part 2: the hook uses the saved rulesets (~/.glassbox/rules), checked again on every tool call
// with the light check. Red Team: a file changed, swapped, linked or rolled back on disk is never
// trusted; an expired ruleset stays in force without an alarm.
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { loadSavedRules, runHook, type HookEnv } from "../src/index.js";
import { bash, makeEnv, pre, spooled } from "./helpers.js";
import { baselinePayload, envelope, privatePayload, PROBE, testKey } from "./rules-sign.js";

const KEY = testKey();
const trusted = [{ keyId: KEY.keyId, publicKey: KEY.publicKey }];
const NOW = "2026-12-06T12:00:00.000Z";

function setup(files: { baseline?: string; private?: string; state?: unknown } = {}) {
  const env = makeEnv({ trustedKeys: trusted });
  const dir = path.join(env.glassboxHome, "rules");
  fs.mkdirSync(dir, { recursive: true });
  if (files.baseline !== undefined) fs.writeFileSync(path.join(dir, "baseline.json"), files.baseline);
  if (files.private !== undefined) fs.writeFileSync(path.join(dir, "private.json"), files.private);
  if (files.state !== undefined) fs.writeFileSync(path.join(dir, "state.json"), JSON.stringify(files.state));
  return { env, dir };
}
const decide = (env: HookEnv & { project: string }, command: string) => {
  const r = runHook("pre", JSON.stringify(pre(env, "Bash", bash(command))), env);
  const out = r.stdout ? (JSON.parse(r.stdout) as { hookSpecificOutput?: { permissionDecision?: string }; systemMessage?: string }) : {};
  return { decision: out.hookSpecificOutput?.permissionDecision ?? "allow", alert: out.systemMessage, raw: r.stdout };
};
const lastPre = (env: HookEnv) => spooled(env).filter((e) => e.kind === "tool_pre").at(-1)!;

describe("saved rules in the hook", () => {
  it("no rules folder: the built-in baseline, nothing degraded", () => {
    const env = makeEnv({ trustedKeys: trusted });
    expect(decide(env, PROBE).decision).toBe("allow");
    expect(lastPre(env).degraded).toBe(false);
    expect(loadSavedRules(env.glassboxHome, NOW, trusted).degradedReasons).toEqual([]);
  });

  it("RT-RF-H1: a saved private rule fires in the hook (the probe is denied), and the version says which rules were used", () => {
    const { env } = setup({ private: envelope(privatePayload(), [KEY]) });
    expect(decide(env, PROBE).decision).toBe("deny");
    const e = lastPre(env);
    expect(e.findings?.map((f) => f.ruleId)).toContain("PV-PROBE-001");
    expect(e.degraded).toBe(false);
    // Everything else still works as before.
    expect(decide(env, "npm test").decision).toBe("allow");
  });

  it("RT-RF-H2: a saved file changed on disk is refused: built-in baseline, the alarm, degraded rules-tampered", () => {
    const { env } = setup({ private: envelope(privatePayload(), [KEY], { tamper: true }) });
    expect(decide(env, PROBE).decision).toBe("allow"); // the private rule isn't used
    expect(lastPre(env).degradedReasons).toContain("rules-tampered");
    expect(lastPre(env).findings?.map((f) => f.ruleId)).toContain("CP-INTEGRITY-001");
    // With protection degraded, high-risk actions ask; with the output flag on, the alert is shown.
    expect(["ask", "deny"]).toContain(decide(env, "git push --force origin main").decision);
    fs.writeFileSync(path.join(env.glassboxHome, "config.json"), JSON.stringify({ experimental: { unverifiedHookOutputs: true } }));
    expect(decide(env, PROBE).alert).toContain("partially protected");
  });

  it("RT-RF-H3: a rules file that is a link (or a rules folder that is a link) is never read", () => {
    const { env, dir } = setup();
    const target = path.join(env.root, "elsewhere.json");
    fs.writeFileSync(target, envelope(privatePayload(), [KEY]));
    let linked = true;
    try { fs.symlinkSync(target, path.join(dir, "private.json"), "file"); } catch { linked = false; }
    if (!linked) return; // Windows without symlink rights: the lstat check is covered on Linux/macOS CI
    expect(decide(env, PROBE).decision).toBe("allow");
    expect(lastPre(env).degradedReasons).toContain("rules-unsafe");
  });

  it("RT-RF-H3b: a rules folder that is a link (junction on Windows) is never read", () => {
    const env2 = makeEnv({ trustedKeys: trusted });
    const real = path.join(env2.root, "real-rules");
    fs.mkdirSync(real);
    fs.writeFileSync(path.join(real, "private.json"), envelope(privatePayload(), [KEY]));
    fs.mkdirSync(env2.glassboxHome, { recursive: true });
    fs.symlinkSync(real, path.join(env2.glassboxHome, "rules"), "junction");
    expect(decide(env2, PROBE).decision).toBe("allow");
    expect(lastPre(env2).degradedReasons).toContain("rules-unsafe");
  });

  it("RT-RF-H4: a private ruleset saved as baseline.json is never used as the baseline (every built-in rule stays)", () => {
    const { env } = setup({ baseline: envelope(privatePayload(), [KEY]) });
    const before = decide(makeEnv(), "rm -rf ~").decision;
    expect(["ask", "deny"]).toContain(before);
    expect(decide(env, "rm -rf ~").decision).toBe(before);
    expect(decide(env, PROBE).decision).toBe("allow");
    expect(lastPre(env).degradedReasons).toContain("rules-wrong-channel");
  });

  it("RT-RF-H5: an older file put back on disk is a downgrade (below the high-water mark): refused with the alarm", () => {
    const { env } = setup({ private: envelope(privatePayload({ sequence: 3 }), [KEY]), state: { channels: { private: { highwater: 5 } } } });
    expect(decide(env, PROBE).decision).toBe("allow");
    expect(lastPre(env).degradedReasons).toContain("rules-downgrade");
    expect(lastPre(env).findings?.map((f) => f.ruleId)).toContain("CP-INTEGRITY-002");
  });

  it("RT-RF-H6: an expired saved ruleset stays in force, with no alarm and no degraded mark (owner, 2026-12-06)", () => {
    const { env } = setup({ private: envelope(privatePayload({ expiresAt: "2026-01-01T00:00:00Z" }), [KEY]) });
    const d = decide(env, PROBE);
    expect(d.decision).toBe("deny");
    expect(lastPre(env).degraded).toBe(false);
    expect(lastPre(env).findings?.map((f) => f.ruleId)).not.toContain("CP-INTEGRITY-001");
    expect(lastPre(env).findings?.map((f) => f.ruleId)).toContain("CP-INTEGRITY-004");
  });

  it("RT-RF-H7: a saved file signed by a key this Glassbox doesn't know is quietly not used (no alarm)", () => {
    const { env } = setup({ private: envelope(privatePayload(), [testKey("gbx-2099-z")]) });
    expect(decide(env, PROBE).decision).toBe("allow");
    expect(lastPre(env).findings?.map((f) => f.ruleId)).not.toContain("CP-INTEGRITY-001");
    expect(lastPre(env).degraded).toBe(false);
  });

  it("RT-RF-H8: the hook process itself never trusts test keys: without trustedKeys a test-signed file is not used", () => {
    const { env } = setup({ private: envelope(privatePayload(), [KEY]) });
    const plain = { ...env, trustedKeys: undefined };
    expect(decide(plain, PROBE).decision).toBe("allow");
    const main = fs.readFileSync(new URL("../src/main.ts", import.meta.url), "utf8");
    expect(main).not.toMatch(/trustedKeys/);
  });

  it("a saved baseline replaces the built-in one; a saved private layer adds to it", () => {
    const { env } = setup({ baseline: envelope(baselinePayload(), [KEY]), private: envelope(privatePayload(), [KEY]) });
    const r = loadSavedRules(env.glassboxHome, NOW, trusted);
    expect(r.degradedReasons).toEqual([]);
    expect(r.ruleset.version).toBe("2026.12.1");
    expect(r.ruleset.privateLayer?.sequence).toBe(4);
  });
});
