// Saved rulesets under ~/.glassbox/rules. Only the uploader writes here, and only after the full
// check (loadRuleset: validation and self-tests) accepted a ruleset. The hook re-checks the saved
// files on every tool call with the light check (verifyRuleset), so a file changed on disk is
// refused, never trusted because of where it is.
//
//   rules/baseline.json, rules/private.json   signed envelopes, exactly as downloaded
//   rules/state.json                          per channel: high-water mark and ETag; which notices were recorded
//   rules/log.jsonl                           rules notices for `glassbox tail` (bounded)
//
// No files: the baseline built into the engine. A file that is a link or another user's is
// ignored and recorded as degraded. A refused file falls back to the built-in baseline; if it was
// tampered with (or replaced by an older one) the engine raises its alarm.
import fs from "node:fs";
import path from "node:path";
import * as v from "valibot";
import { EMBEDDED_BASELINE } from "@glassbox-ai/engine";
import { combineRulesets, verifyRuleset, type LoadedRuleset, type TrustedKey } from "@glassbox-ai/engine/ruleset-verify";
import { RULES_MAX_BYTES, RulesNotice, type RulesChannel } from "@glassbox-ai/protocol";
import { nativeEd25519Verify } from "./ed25519-native.js";

export const RULES_DIR = "rules";
export const RULES_STATE_FILE = "state.json";
export const RULES_LOG_FILE = "log.jsonl";

export const rulesDir = (home: string): string => path.join(home, RULES_DIR);
export const rulesFile = (home: string, channel: RulesChannel): string => path.join(home, RULES_DIR, `${channel}.json`);

const ChannelState = v.object({
  /** The highest sequence accepted on this channel: anything lower is a downgrade. */
  highwater: v.pipe(v.number(), v.safeInteger(), v.minValue(0)),
  /** The ETag of the last answer and the engine version that judged it (a newer engine asks again). */
  etag: v.optional(v.pipe(v.string(), v.maxLength(200), v.regex(/^[\x21-\x7e]+$/))),
  etagEngine: v.optional(v.pipe(v.string(), v.maxLength(50))),
  /** The answer with that ETag was saved (if the file is gone, download it again). */
  saved: v.optional(v.boolean()),
});
export type ChannelState = v.InferOutput<typeof ChannelState>;

export const RulesState = v.object({
  channels: v.optional(v.object({ baseline: v.optional(ChannelState), private: v.optional(ChannelState) }), {}),
  /** Notices already recorded (deduplicated), newest last. */
  notified: v.optional(v.pipe(v.array(v.pipe(v.string(), v.maxLength(200))), v.maxLength(200)), []),
  /** Notices waiting for an active session to be sent with. */
  pending: v.optional(v.pipe(v.array(RulesNotice), v.maxLength(50)), []),
});
export type RulesState = v.InferOutput<typeof RulesState>;
export const EMPTY_RULES_STATE: RulesState = { channels: {}, notified: [], pending: [] };

const myUid = (): number | null => (typeof process.getuid === "function" ? process.getuid() : null);

/** A regular file of ours (not a link), or why not. */
function inspect(file: string): "missing" | "unsafe" | fs.Stats {
  let st: fs.Stats;
  try {
    st = fs.lstatSync(file);
  } catch {
    return "missing";
  }
  const uid = myUid();
  if (!st.isFile() || (uid !== null && st.uid !== uid)) return "unsafe";
  return st;
}

/** A real folder of ours, or missing; never a link. */
function dirOk(dir: string): "missing" | "unsafe" | "ok" {
  let st: fs.Stats;
  try {
    st = fs.lstatSync(dir);
  } catch {
    return "missing";
  }
  const uid = myUid();
  return st.isDirectory() && !st.isSymbolicLink() && (uid === null || st.uid === uid) ? "ok" : "unsafe";
}

function readSafe(file: string, max: number): { text: string | null; unsafe: boolean } {
  const st = inspect(file);
  if (st === "missing") return { text: null, unsafe: false };
  if (st === "unsafe" || st.size > max) return { text: null, unsafe: true };
  try {
    return { text: fs.readFileSync(file, "utf8"), unsafe: false };
  } catch {
    return { text: null, unsafe: true };
  }
}

/** state.json; missing or invalid → empty state. `unsafe`: a link or another user's file (ignored). */
export function readRulesState(home: string): { state: RulesState; unsafe: boolean } {
  if (dirOk(rulesDir(home)) === "unsafe") return { state: EMPTY_RULES_STATE, unsafe: true };
  const r = readSafe(path.join(rulesDir(home), RULES_STATE_FILE), 256 * 1024);
  if (r.text === null) return { state: EMPTY_RULES_STATE, unsafe: r.unsafe };
  try {
    const p = v.safeParse(RulesState, JSON.parse(r.text));
    return { state: p.success ? p.output : EMPTY_RULES_STATE, unsafe: false };
  } catch {
    return { state: EMPTY_RULES_STATE, unsafe: false };
  }
}

export interface SavedRules {
  /** The rules for the engine: the baseline (saved or built in) with the private layer on top. */
  ruleset: LoadedRuleset;
  /** Why the saved files couldn't all be used (recorded on events as degraded). */
  degradedReasons: string[];
}

/**
 * The rules for this tool call. `trustedKeys` is for tests only; the hook process never sets it
 * (the engine's embedded keys are used).
 */
export function loadSavedRules(home: string, now: string, trustedKeys?: readonly TrustedKey[]): SavedRules {
  const reasons = new Set<string>();
  const dir = dirOk(rulesDir(home));
  if (dir === "missing") return { ruleset: EMBEDDED_BASELINE, degradedReasons: [] };
  if (dir === "unsafe") return { ruleset: EMBEDDED_BASELINE, degradedReasons: ["rules-unsafe"] };
  const { state, unsafe } = readRulesState(home);
  if (unsafe) reasons.add("rules-unsafe");

  const check = (channel: RulesChannel): LoadedRuleset | null => {
    const r = readSafe(rulesFile(home, channel), RULES_MAX_BYTES);
    if (r.unsafe) reasons.add("rules-unsafe");
    if (r.text === null) return null;
    // Node's native Ed25519 check: the same answers as the engine's, without its ~40 ms first use.
    const loaded = verifyRuleset(r.text, { minSequence: state.channels[channel]?.highwater ?? 0, now, verifySignature: nativeEd25519Verify, ...(trustedKeys ? { trustedKeys } : {}) });
    if (loaded.protectionDegraded) reasons.add(loaded.degradedCause === "downgrade" ? "rules-downgrade" : "rules-tampered");
    // "Needs a newer Glassbox" is quiet: it also happens after going back to an older Glassbox.
    else if (loaded.status !== "ok" && loaded.newerEngineNeeded === undefined) reasons.add("rules-refused");
    // A file saved under the wrong channel name is never used: a private ruleset in place of the
    // baseline would drop every built-in rule.
    if (loaded.status === "ok" && loaded.channel !== channel) {
      reasons.add("rules-wrong-channel");
      return null;
    }
    return loaded;
  };

  const base = check("baseline") ?? EMBEDDED_BASELINE;
  const priv = check("private");
  return { ruleset: priv === null ? base : combineRulesets(base, priv), degradedReasons: [...reasons] };
}
