import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import * as v from "valibot";
import { EMBEDDED_BASELINE } from "@glassbox-ai/engine";
import { SpoolEvent } from "@glassbox-ai/protocol";
import { loadSavedRules, type HookEnv } from "../src/index.js";
import { envelope, testKey } from "./rules-sign.js";

/**
 * GLASSBOX_HOOK_RULES=saved runs the whole hook suite with a saved ruleset in every test home: a
 * signed copy of the built-in baseline (same rules, version and sequence), so the signature check
 * runs on every tool call. Every decision the suite checks must come out the same as
 * without it (CI runs both). rules-cache.test.ts sets up its own saved rules and runs only in the
 * normal mode. Real hook processes (main.test.ts) don't trust the run-time test key, so there the
 * saved file is checked and quietly not used.
 */
export const SAVED_RULES_MODE = process.env["GLASSBOX_HOOK_RULES"] === "saved";
const SEED_KEY = SAVED_RULES_MODE ? testKey("seed-key") : null;

/** A signed copy of the built-in baseline, as the uploader would have saved it. */
export function seedSavedBaseline(glassboxHome: string, key = SEED_KEY ?? testKey("seed-key")): { keyId: string; publicKey: Uint8Array } {
  const b = EMBEDDED_BASELINE;
  const payload = {
    rulesetId: b.rulesetId, channel: "baseline", version: b.version, sequence: b.sequence, createdAt: "2026-11-01T00:00:00Z",
    expiresAt: b.expiresAt, minEngineVersion: "0.0.0", irreversibleTags: b.irreversibleTags, rules: b.rules,
  };
  const dir = path.join(glassboxHome, "rules");
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(dir, "baseline.json"), envelope(payload, [key]), { mode: 0o600 });
  return { keyId: key.keyId, publicKey: key.publicKey };
}

/** A fresh temporary user home with a project folder inside it. */
export function makeEnv(overrides: Partial<HookEnv> = {}): HookEnv & { root: string; project: string } {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "gbx-hook-test-"));
  const homeDir = path.join(root, "home");
  const project = path.join(homeDir, "proj");
  fs.mkdirSync(project, { recursive: true });
  const glassboxHome = path.join(homeDir, ".glassbox");
  let saved: Partial<HookEnv> = {};
  if (SAVED_RULES_MODE) {
    const trustedKeys = [seedSavedBaseline(glassboxHome)];
    // The seeded copy must really be the ruleset in use, or this mode would prove nothing.
    const r = loadSavedRules(glassboxHome, new Date().toISOString(), trustedKeys);
    if (r.ruleset === EMBEDDED_BASELINE || r.ruleset.status !== "ok" || r.degradedReasons.length > 0) throw new Error("saved-rules mode: the seeded baseline isn't used");
    saved = { trustedKeys };
  }
  return {
    root,
    project,
    homeDir,
    glassboxHome,
    platform: process.platform === "win32" ? "win32" : process.platform === "darwin" ? "darwin" : "linux",
    ...saved,
    ...overrides,
  };
}

let n = 0;
export const toolUseId = () => `toolu_TEST${String(++n).padStart(12, "0")}`;
export const SESSION = "00000000-0000-4000-8000-0000000000aa";

export function common(env: { project: string }, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    session_id: SESSION,
    transcript_path: "",
    cwd: env.project,
    prompt_id: "00000000-0000-4000-8000-0000000000bb",
    permission_mode: "default",
    effort: { level: "medium" },
    ...extra,
  };
}

export function pre(env: { project: string }, tool_name: string, tool_input: Record<string, unknown>, id = toolUseId(), extra: Record<string, unknown> = {}) {
  return { ...common(env), hook_event_name: "PreToolUse", tool_name, tool_input, tool_use_id: id, ...extra };
}

export function post(env: { project: string }, tool_name: string, tool_input: Record<string, unknown>, id: string, tool_response: unknown, extra: Record<string, unknown> = {}) {
  return { ...common(env), hook_event_name: "PostToolUse", tool_name, tool_input, tool_response, tool_use_id: id, duration_ms: 5, ...extra };
}

/** All spooled events, validated against the protocol schema. */
export function spooled(env: HookEnv): v.InferOutput<typeof SpoolEvent>[] {
  const dir = path.join(env.glassboxHome, "spool");
  if (!fs.existsSync(dir)) return [];
  const out: v.InferOutput<typeof SpoolEvent>[] = [];
  for (const f of fs.readdirSync(dir).sort()) {
    if (!f.endsWith(".jsonl")) continue;
    for (const line of fs.readFileSync(path.join(dir, f), "utf8").split("\n")) {
      if (!line.trim()) continue;
      out.push(v.parse(SpoolEvent, JSON.parse(line)));
    }
  }
  return out;
}

/** Every file under a directory, as relative paths. */
export function allFiles(dir: string): string[] {
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((e) => e.isFile())
    .map((e) => path.relative(dir, path.join(e.parentPath, e.name)));
}

export const bash = (command: string) => ({ command, description: "test" });
