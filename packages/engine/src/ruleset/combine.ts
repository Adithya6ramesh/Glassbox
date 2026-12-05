// Layering: the effective rules are the baseline plus a private ruleset on top.
// A private layer can only add: PV- rules, and irreversible tags (which only raise risk). It can
// never remove, replace or weaken anything in the baseline. A rejected private layer adds no
// rules but passes on what happened to it (a tampering alarm, or "needs a newer Glassbox").
import type { ActionTag, LoadedRuleset, RuleDef } from "../types.js";
import { deepFreeze } from "../util/misc.js";

const usable = (r: LoadedRuleset) => r.status === "ok" || r.status === "loaded-with-errors";

export function combineRulesets(baseline: LoadedRuleset, priv: LoadedRuleset): LoadedRuleset {
  try {
    if (priv === null || typeof priv !== "object") return baseline;
    // What happened to the private layer carries through, whether or not its rules are used.
    const notes: Partial<LoadedRuleset> = {
      ...(baseline.protectionDegraded || priv.protectionDegraded ? { protectionDegraded: true } : {}),
      ...(!baseline.degradedCause && priv.degradedCause ? { degradedCause: priv.degradedCause } : {}),
      ...(!baseline.newerEngineNeeded && priv.newerEngineNeeded ? { newerEngineNeeded: priv.newerEngineNeeded } : {}),
      ...(Array.isArray(priv.revokedKeyIds) && priv.revokedKeyIds.length > 0
        ? { revokedKeyIds: [...new Set([...(baseline.revokedKeyIds ?? []), ...priv.revokedKeyIds])] } : {}),
    };
    // A rejected layer (the loader's fallback looks like the baseline) adds no rules, only its notes.
    if (!usable(priv) || !Array.isArray(priv.rules)) {
      return Object.keys(notes).length === 0 ? baseline : deepFreeze({ ...baseline, ...notes });
    }
    // A usable layer must say it's private: a baseline passed here adds nothing.
    if (priv.channel !== "private") return baseline;
    const errors: string[] = [...baseline.errors, ...(Array.isArray(priv.errors) ? priv.errors : [])];
    const taken = new Set(baseline.rules.map((r) => r.id));
    const added: RuleDef[] = [];
    for (const r of priv.rules as readonly RuleDef[]) {
      if (r === null || typeof r !== "object" || typeof r.id !== "string" || !r.id.startsWith("PV-")) {
        errors.push(`${typeof r?.id === "string" ? r.id : "?"}: not a PV- rule; ignored in the private layer`);
        continue;
      }
      if (taken.has(r.id)) { errors.push(`${r.id}: duplicate id; ignored`); continue; }
      taken.add(r.id);
      added.push(r);
    }
    const tags: ActionTag[] = [...baseline.irreversibleTags];
    for (const t of Array.isArray(priv.irreversibleTags) ? priv.irreversibleTags : []) if (!tags.includes(t)) tags.push(t);
    return deepFreeze({
      ...baseline,
      ...notes,
      status: baseline.status === "ok" && priv.status === "ok" && errors.length === baseline.errors.length ? baseline.status : baseline.status === "ok" ? "loaded-with-errors" : baseline.status,
      expired: baseline.expired || priv.expired === true,
      rules: [...baseline.rules, ...added],
      irreversibleTags: tags,
      errors,
      privateLayer: { rulesetId: String(priv.rulesetId), version: String(priv.version), sequence: Number(priv.sequence) },
    });
  } catch {
    return baseline;
  }
}
