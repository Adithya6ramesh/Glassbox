// Ruleset loading: the full check (validation and self-tests). Run before a ruleset is saved.
// The trust decision (envelope, signature, parse, schema, high-water mark, engine version) is
// shared with the hook's light check in ./verify.ts.
import type { LoadedRuleset, LoadRulesetOptions } from "../types.js";
import { isValidPattern } from "../util/re.js";
import { buildLoaded, checkSigned, fallback, namespaceErrors, sequenceAndVersion } from "./verify.js";
import type { RulesetPayload } from "./schema.js";
import { runRuleSelfTests } from "./selftest.js";

export { EMBEDDED_TRUSTED_KEYS, REVOKED_KEY_IDS, buildLoaded } from "./verify.js";

const BANNED_WORDS = /\b(safe|secure|verified|trusted|guarantee)\b/i;

/** Validation beyond the schema: namespaces, confidence, regexes, wording. */
export function validateRules(payload: RulesetPayload): string[] {
  const errors: string[] = namespaceErrors(payload);
  for (const r of payload.rules) {
    if (payload.channel === "baseline" && (BANNED_WORDS.test(r.explanation) || BANNED_WORDS.test(r.remediation))) errors.push(`${r.id}: overclaiming wording`);
    const stack = [r.matcher];
    while (stack.length > 0) {
      const m = stack.pop();
      if (!m) continue;
      if (m.type === "regex" && !isValidPattern(m.flags === "i" ? `(?i)${m.pattern}` : m.pattern)) errors.push(`${r.id}: regex doesn't compile in the linear engine`);
      if (m.type === "regex" && m.anchors) {
        for (const a of m.anchors) {
          if (a !== a.toLowerCase()) errors.push(`${r.id}: anchor ${JSON.stringify(a)} isn't lowercase`);
          if ([...a].some((ch) => ch === "\u03a3" || ch === "\u03c3" || ch === "\u03c2")) errors.push(`${r.id}: anchor ${JSON.stringify(a)} contains a Greek sigma (context-dependent lowercase)`);
          if (m.flags === "i" && [...a].some((ch) => ch < " " || ch > "~")) errors.push(`${r.id}: non-ASCII anchor ${JSON.stringify(a)} on a case-insensitive regex`);
        }
      }
      if (m.type === "phrase" && m.phrases.length === 0) errors.push(`${r.id}: empty phrase list`);
      if (m.type === "all" || m.type === "any") stack.push(...m.of);
      if (m.type === "not") stack.push(m.of);
    }
  }
  return errors;
}

export function loadRuleset(envelope: Uint8Array | string, opts: LoadRulesetOptions): LoadedRuleset {
  try {
    const c = checkSigned(envelope, opts);
    if (!c.ok) return c.result;
    const { payload, seen, minSequence, now } = c;
    // A validly signed but invalid payload is our own mistake, not tampering: fall back without
    // protection-degraded.
    const errors = validateRules(payload);
    if (errors.length > 0) return fallback(null, errors, seen);
    const refused = sequenceAndVersion(payload, minSequence, seen);
    if (refused) return refused;

    // 8: self-test. Rules that fail their own cases are dropped.
    const candidate = buildLoaded(payload, now, seen);
    const report = runRuleSelfTests(candidate);
    if (report.failures.length > 0) {
      const bad = new Set(report.failures.map((f) => f.ruleId));
      return buildLoaded({ ...payload, rules: payload.rules.filter((r) => !bad.has(r.id)) }, now, {
        ...seen,
        status: "loaded-with-errors",
        errors: report.failures.map((f) => `${f.ruleId}: ${f.reason}`),
      });
    }
    return candidate;
  } catch {
    return fallback("tampered", ["unexpected error while loading"]);
  }
}
