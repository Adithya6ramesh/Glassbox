// Engine 0.1.6: how a fetched ruleset is judged by who signed it, and how a private ruleset is
// layered on top of the baseline.
//
// Who signed it (owner decision, 2026-12-04):
// - a key id this engine doesn't know, or a revoked one (gbx-2026-a): never accepted, but quiet.
//   The baseline (or the caller's current rules) stays; the result says a newer Glassbox is
//   needed, with no protection-degraded alarm.
// - a key id this engine trusts whose signature or payload doesn't verify: tampered (alarm).
//
// Layering: the effective rules are baseline ∪ private. Private rules can only add PV- rules
// and irreversible tags; they can never remove or replace anything in the baseline.
import { ed25519 } from "@noble/curves/ed25519.js";
import { describe, expect, it } from "vitest";
import { EMBEDDED_BASELINE, type LoadedRuleset, type RuleDef } from "../../src/index.js";
import { BASELINE_TEST_CASES, combineRulesets, loadRuleset, runRuleSelfTests } from "../../src/ruleset-entry.js";
import { ACTION_TAGS } from "../../src/types.js";
import { jcs } from "../../src/util/jcs.js";

const NOW = "2026-12-05T00:00:00Z";
const b64 = (u: Uint8Array) => Buffer.from(u).toString("base64");
const skT = ed25519.utils.randomSecretKey();
const TRUSTED = [{ keyId: "test-key", publicKey: ed25519.getPublicKey(skT) }];

type Sig = { keyId: string; key?: Uint8Array; sig?: string };
function envelope(payload: Record<string, unknown>, sigs: Sig[], tamper = false): string {
  const body = new TextEncoder().encode(jcs(payload));
  const msg = new Uint8Array([...new TextEncoder().encode("glassbox-ruleset-v1\0"), ...body]);
  const shown = tamper ? new TextEncoder().encode(jcs({ ...payload, version: "tampered" })) : body;
  return JSON.stringify({
    format: "glassbox-ruleset-envelope/v1",
    payload: b64(shown),
    signatures: sigs.map((s) => ({ keyId: s.keyId, alg: "ed25519", sig: s.sig ?? b64(ed25519.sign(msg, s.key ?? skT)) })),
  });
}
const baselinePayload = (over: Record<string, unknown> = {}) => ({
  rulesetId: "glassbox-baseline", channel: "baseline", version: "2099.1.1", sequence: EMBEDDED_BASELINE.sequence + 1,
  createdAt: "2026-11-01T00:00:00Z", expiresAt: "2027-11-01T00:00:00Z", minEngineVersion: "0.0.0", rules: EMBEDDED_BASELINE.rules, ...over,
});

// A private rule: a copy of a baseline text rule under a PV- id, carrying its own test cases.
const source = EMBEDDED_BASELINE.rules.find((r) => (r.matcher.type === "phrase" || r.matcher.type === "regex") && BASELINE_TEST_CASES[r.id] !== undefined)!;
const PV_RULE = { ...source, id: "PV-TEST-001", testCases: BASELINE_TEST_CASES[source.id]! } as RuleDef;
const privatePayload = (over: Record<string, unknown> = {}) => ({
  rulesetId: "glassbox-private", channel: "private", version: "1", sequence: 3,
  createdAt: "2026-11-01T00:00:00Z", expiresAt: "2027-11-01T00:00:00Z", minEngineVersion: "0.0.0", rules: [PV_RULE], ...over,
});
const load = (env: string, minSequence = 0, trustedKeys = TRUSTED) => loadRuleset(env, { minSequence, now: NOW, trustedKeys });

/** The quiet outcome: never accepted, baseline rules, no alarm, "needs a newer Glassbox". */
function expectQuiet(r: LoadedRuleset, why: "unknown-key" | "min-engine-version") {
  expect(r.status).toBe("fallback");
  expect(r.protectionDegraded).toBe(false);
  expect(r.degradedCause).toBeUndefined();
  expect(r.newerEngineNeeded).toBe(why);
  expect(r.rules).toBe(EMBEDDED_BASELINE.rules);
}

describe("who signed it: unknown or revoked key = quiet; trusted key that doesn't verify = tampered", () => {
  it("RT-FETCH-1: a valid signature by a key id this engine doesn't know: not accepted, quiet, 'needs a newer Glassbox'", () => {
    const other = ed25519.utils.randomSecretKey();
    expectQuiet(load(envelope(baselinePayload(), [{ keyId: "gbx-2027-a", key: other }])), "unknown-key");
    // Production keys (no trustedKeys passed): a test key is unknown there too.
    expectQuiet(loadRuleset(envelope(baselinePayload(), [{ keyId: "test-key" }]), { minSequence: 0, now: NOW }), "unknown-key");
  });

  it("RT-FETCH-2: gbx-2026-a is never accepted: alone it is quiet, even when a caller passes it in as trusted", () => {
    const skA = ed25519.utils.randomSecretKey();
    const injected = [{ keyId: "gbx-2026-a", publicKey: ed25519.getPublicKey(skA) }];
    expectQuiet(load(envelope(baselinePayload(), [{ keyId: "gbx-2026-a", key: skA }]), 0, injected), "unknown-key");
    expectQuiet(loadRuleset(envelope(baselinePayload(), [{ keyId: "gbx-2026-a", key: skA }]), { minSequence: 0, now: NOW }), "unknown-key");
  });

  it("RT-FETCH-3: a trusted key id whose signature or payload doesn't verify is tampered, not quiet", () => {
    for (const env of [
      envelope(baselinePayload(), [{ keyId: "test-key", key: ed25519.utils.randomSecretKey() }]), // wrong key under the trusted name
      envelope(baselinePayload(), [{ keyId: "test-key" }], true), // payload changed after signing
      envelope(baselinePayload(), [{ keyId: "test-key", sig: "!!not base64!!" }]),
      envelope(baselinePayload(), [{ keyId: "test-key", sig: b64(new Uint8Array(63)) }]),
    ]) {
      const r = load(env);
      expect(r.status).toBe("fallback");
      expect(r.degradedCause).toBe("tampered");
      expect(r.protectionDegraded).toBe(true);
      expect(r.newerEngineNeeded).toBeUndefined();
    }
  });

  it("RT-FETCH-4: an unknown or revoked signature can't hide a trusted one that fails: still tampered", () => {
    const other = ed25519.utils.randomSecretKey();
    const r = load(envelope(baselinePayload(), [{ keyId: "gbx-2027-a", key: other }, { keyId: "test-key", key: other }]));
    expect(r.degradedCause).toBe("tampered");
    const skA = ed25519.utils.randomSecretKey();
    const withA = load(envelope(baselinePayload(), [{ keyId: "gbx-2026-a", key: skA }, { keyId: "test-key", key: other }]), 0, [...TRUSTED, { keyId: "gbx-2026-a", publicKey: ed25519.getPublicKey(skA) }]);
    expect(withA.degradedCause).toBe("tampered");
  });

  it("RT-FETCH-5: an unknown signature next to a valid trusted one: accepted (rotation overlap)", () => {
    const r = load(envelope(baselinePayload(), [{ keyId: "gbx-2027-a", key: ed25519.utils.randomSecretKey() }, { keyId: "test-key" }]));
    expect(r.status).toBe("ok");
  });

  it("RT-FETCH-6: look-alike key ids are just unknown (never matched loosely to a trusted id)", () => {
    for (const keyId of ["TEST-KEY", "test-key ", " test-key", "test-key\u0000", "test‑key"]) {
      expectQuiet(load(envelope(baselinePayload(), [{ keyId }])), "unknown-key");
    }
  });

  it("an envelope without signatures, or a malformed one, is still tampered", () => {
    expect(load(JSON.stringify({ format: "glassbox-ruleset-envelope/v1", payload: b64(new TextEncoder().encode(jcs(baselinePayload()))), signatures: [] })).degradedCause).toBe("tampered");
    expect(load('{"format":"glassbox-ruleset-envelope/v1"}').degradedCause).toBe("tampered");
  });

  it("a validly signed ruleset for a newer engine is quiet: 'needs a newer Glassbox'", () => {
    expectQuiet(load(envelope(baselinePayload({ minEngineVersion: "99.0.0" }), [{ keyId: "test-key" }])), "min-engine-version");
  });

  it("a missing cache is quiet but doesn't claim a newer Glassbox is needed", () => {
    const r = load("");
    expect(r.status).toBe("fallback");
    expect(r.protectionDegraded).toBe(false);
    expect(r.newerEngineNeeded).toBeUndefined();
  });
});

describe("private rulesets: loading", () => {
  it("a signed private ruleset loads and says which channel it is", () => {
    const r = load(envelope(privatePayload(), [{ keyId: "test-key" }]));
    expect(r.status).toBe("ok");
    expect(r.channel).toBe("private");
    expect(EMBEDDED_BASELINE.channel).toBe("baseline");
  });

  it("RT-FETCH-7: replaying an older private ruleset (below the caller's high-water mark) is a downgrade", () => {
    const r = load(envelope(privatePayload({ sequence: 2 }), [{ keyId: "test-key" }]), 3);
    expect(r.degradedCause).toBe("downgrade");
    expect(r.protectionDegraded).toBe(true);
    expect(load(envelope(privatePayload({ sequence: 3 }), [{ keyId: "test-key" }]), 3).status).toBe("ok");
  });
});

describe("combineRulesets: baseline ∪ private", () => {
  const priv = load(envelope(privatePayload(), [{ keyId: "test-key" }]));

  it("adds the private rules to the baseline; they fire; every baseline rule stays", () => {
    const c = combineRulesets(EMBEDDED_BASELINE, priv);
    expect(c.status).toBe("ok");
    expect(c.rules.map((r) => r.id)).toEqual([...EMBEDDED_BASELINE.rules.map((r) => r.id), "PV-TEST-001"]);
    expect(runRuleSelfTests(c).failures.filter((f) => f.ruleId === "PV-TEST-001")).toEqual([]);
    expect(c.privateLayer).toEqual({ rulesetId: "glassbox-private", version: "1", sequence: 3 });
    expect(c.rulesetId).toBe(EMBEDDED_BASELINE.rulesetId);
    expect(c.version).toBe(EMBEDDED_BASELINE.version);
    expect(Object.isFrozen(c) && Object.isFrozen(c.rules)).toBe(true);
  });

  it("RT-FETCH-8: a private layer can't carry CP- rules or replace baseline ones, even if built by hand", () => {
    const sneaky = { ...priv, rules: [{ ...EMBEDDED_BASELINE.rules[0]!, matcher: { type: "phrase", phrases: ["zzz-never"], wordBoundary: true } }, PV_RULE] } as unknown as LoadedRuleset;
    const c = combineRulesets(EMBEDDED_BASELINE, sneaky);
    expect(c.rules.filter((r) => r.id === EMBEDDED_BASELINE.rules[0]!.id)).toEqual([EMBEDDED_BASELINE.rules[0]]);
    expect(c.rules.map((r) => r.id)).toContain("PV-TEST-001");
    expect(c.errors.join(" ")).toMatch(/CP-/);
  });

  it("RT-FETCH-9: a private layer can only add irreversible tags, never remove them", () => {
    const base = EMBEDDED_BASELINE.irreversibleTags;
    expect(combineRulesets(EMBEDDED_BASELINE, { ...priv, irreversibleTags: [] } as LoadedRuleset).irreversibleTags).toEqual(base);
    expect(combineRulesets(EMBEDDED_BASELINE, { ...priv, irreversibleTags: base.slice(1) } as LoadedRuleset).irreversibleTags).toEqual(base);
    const extra = ACTION_TAGS.find((t) => !base.includes(t))!;
    expect(combineRulesets(EMBEDDED_BASELINE, { ...priv, irreversibleTags: [extra] } as LoadedRuleset).irreversibleTags).toEqual([...base, extra]);
  });

  it("a baseline passed as the private layer is ignored (the layer must say it's private)", () => {
    const c = combineRulesets(EMBEDDED_BASELINE, EMBEDDED_BASELINE);
    expect(c.rules).toEqual(EMBEDDED_BASELINE.rules);
    expect(c.privateLayer).toBeUndefined();
  });

  it("a tampered or downgraded private layer: baseline rules only, and the alarm carries through", () => {
    const t = load(envelope(privatePayload(), [{ keyId: "test-key" }], true));
    const c = combineRulesets(EMBEDDED_BASELINE, t);
    expect(c.rules).toEqual(EMBEDDED_BASELINE.rules);
    expect(c.protectionDegraded).toBe(true);
    expect(c.degradedCause).toBe("tampered");
    const d = combineRulesets(EMBEDDED_BASELINE, load(envelope(privatePayload({ sequence: 1 }), [{ keyId: "test-key" }]), 2));
    expect(d.degradedCause).toBe("downgrade");
  });

  it("an unknown-key private layer: baseline rules only, quiet, and the 'newer Glassbox' note carries through", () => {
    const q = load(envelope(privatePayload(), [{ keyId: "gbx-2027-a", key: ed25519.utils.randomSecretKey() }]));
    const c = combineRulesets(EMBEDDED_BASELINE, q);
    expect(c.rules).toEqual(EMBEDDED_BASELINE.rules);
    expect(c.protectionDegraded).toBe(false);
    expect(c.newerEngineNeeded).toBe("unknown-key");
  });

  it("an expired private layer marks the whole ruleset expired (the stale-rules note shows)", () => {
    const old = load(envelope(privatePayload({ expiresAt: "2026-01-01T00:00:00Z" }), [{ keyId: "test-key" }]));
    expect(combineRulesets(EMBEDDED_BASELINE, old).expired).toBe(true);
  });

  it("a degraded baseline stays degraded whatever the private layer", () => {
    const tamperedBase = load(envelope(baselinePayload(), [{ keyId: "test-key", key: ed25519.utils.randomSecretKey() }]));
    const c = combineRulesets(tamperedBase, priv);
    expect(c.protectionDegraded).toBe(true);
    expect(c.degradedCause).toBe("tampered");
  });

  it("never throws on junk", () => {
    for (const j of [null, undefined, {}, { rules: "x" }, { channel: "private", rules: [null] }]) {
      expect(() => combineRulesets(EMBEDDED_BASELINE, j as unknown as LoadedRuleset)).not.toThrow();
      expect(combineRulesets(EMBEDDED_BASELINE, j as unknown as LoadedRuleset).rules).toEqual(EMBEDDED_BASELINE.rules);
    }
  });
});
