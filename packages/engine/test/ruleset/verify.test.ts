// Engine 0.1.7: a light check for the hook (@glassbox-ai/engine/ruleset-verify).
//
// The uploader runs the full loadRuleset (validation, self-tests) before it saves a ruleset; the
// hook re-checks the saved file on every tool call with verifyRuleset: the envelope, who signed
// it, the strict parse, the schema, rule id namespaces, the high-water mark and the engine
// version. No self-tests and no grading code, so it stays fast. On everything it checks it must
// reach the same outcome as loadRuleset.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ed25519 } from "@noble/curves/ed25519.js";
import { describe, expect, it } from "vitest";
import { EMBEDDED_BASELINE, type LoadedRuleset } from "../../src/index.js";
import { loadRuleset } from "../../src/ruleset-entry.js";
import { combineRulesets, EMBEDDED_TRUSTED_KEYS, REVOKED_KEY_IDS, verifyRuleset } from "../../src/ruleset-verify.js";
import { jcs } from "../../src/util/jcs.js";

const NOW = "2026-12-06T00:00:00Z";
const b64 = (u: Uint8Array) => Buffer.from(u).toString("base64");
const skT = ed25519.utils.randomSecretKey();
const TRUSTED = [{ keyId: "test-key", publicKey: ed25519.getPublicKey(skT) }];
type Sig = { keyId: string; key?: Uint8Array };
function envelope(payload: Record<string, unknown>, sigs: Sig[] = [{ keyId: "test-key" }], tamper = false): string {
  const body = new TextEncoder().encode(jcs(payload));
  const msg = new Uint8Array([...new TextEncoder().encode("glassbox-ruleset-v1\0"), ...body]);
  const shown = tamper ? new TextEncoder().encode(jcs({ ...payload, version: "tampered" })) : body;
  return JSON.stringify({ format: "glassbox-ruleset-envelope/v1", payload: b64(shown), signatures: sigs.map((s) => ({ keyId: s.keyId, alg: "ed25519", sig: b64(ed25519.sign(msg, s.key ?? skT)) })) });
}
const base = (over: Record<string, unknown> = {}) => ({
  rulesetId: "glassbox-baseline", channel: "baseline", version: "2099.1.1", sequence: EMBEDDED_BASELINE.sequence + 1,
  createdAt: "2026-11-01T00:00:00Z", expiresAt: "2027-11-01T00:00:00Z", minEngineVersion: "0.0.0", rules: EMBEDDED_BASELINE.rules, ...over,
});
const pvRule = { ...EMBEDDED_BASELINE.rules[0]!, id: "PV-TEST-001" };
const priv = (over: Record<string, unknown> = {}) => ({ ...base(), rulesetId: "glassbox-private", channel: "private", sequence: 4, rules: [pvRule], ...over });
const other = () => ed25519.utils.randomSecretKey();

/** The facts a caller acts on. */
const facts = (r: LoadedRuleset) => ({
  status: r.status, expired: r.expired, protectionDegraded: r.protectionDegraded, degradedCause: r.degradedCause, newerEngineNeeded: r.newerEngineNeeded,
  revokedKeyIds: r.revokedKeyIds, channel: r.channel, sequence: r.sequence, version: r.version, ruleIds: r.rules.map((x) => x.id),
});

const CASES: [string, string, number][] = [
  ["valid baseline", envelope(base()), 0],
  ["valid private", envelope(priv()), 0],
  ["payload changed after signing", envelope(base(), undefined, true), 0],
  ["wrong key under the trusted name", envelope(base(), [{ keyId: "test-key", key: other() }]), 0],
  ["unknown key", envelope(base(), [{ keyId: "gbx-2027-a", key: other() }]), 0],
  ["revoked key only", envelope(base(), [{ keyId: "gbx-2026-a", key: other() }]), 0],
  ["revoked + valid trusted", envelope(base(), [{ keyId: "gbx-2026-a", key: other() }, { keyId: "test-key" }]), 0],
  ["revoked + unknown", envelope(base(), [{ keyId: "gbx-2026-a", key: other() }, { keyId: "gbx-2027-a", key: other() }]), 0],
  ["baseline downgrade", envelope(base({ sequence: 2 })), 3],
  ["private downgrade", envelope(priv({ sequence: 2 })), 3],
  ["needs a newer engine", envelope(base({ minEngineVersion: "99.0.0" })), 0],
  // Expired: kept in force and marked (owner, 2026-12-06: offline use; the hook records a
  // "rules expired" event). Not refused, not protection-degraded, by either check.
  ["expired baseline", envelope(base({ expiresAt: "2026-01-01T00:00:00Z" })), 0],
  ["expired private", envelope(priv({ expiresAt: "2026-12-05T23:59:59Z" })), 0],
  ["expires exactly now (not yet expired)", envelope(priv({ expiresAt: NOW })), 0],
  ["CP- rule in a private ruleset", envelope(priv({ rules: [EMBEDDED_BASELINE.rules[0]] })), 0],
  ["PV- rule in a baseline ruleset", envelope(base({ rules: [pvRule] })), 0],
  ["duplicate rule ids", envelope(priv({ rules: [pvRule, pvRule] })), 0],
  ["schema violation", envelope(priv({ sequence: -1 })), 0],
  ["not strict JSON (duplicate key)", JSON.stringify({ format: "glassbox-ruleset-envelope/v1", payload: b64(new TextEncoder().encode('{"a":1,"a":2}')), signatures: [] }), 0],
  ["malformed envelope", '{"format":"x"}', 0],
  ["empty", "", 0],
  ["no signatures", JSON.stringify({ format: "glassbox-ruleset-envelope/v1", payload: b64(new TextEncoder().encode(jcs(base()))), signatures: [] }), 0],
];

describe("verifyRuleset: the same outcome as loadRuleset on everything it checks", () => {
  for (const [name, env, minSequence] of CASES) {
    it(name, () => {
      const opts = { minSequence, now: NOW, trustedKeys: TRUSTED };
      expect(facts(verifyRuleset(env, opts))).toEqual(facts(loadRuleset(env, opts)));
    });
  }

  it("with the embedded keys (no trustedKeys): the production key is the only one, gbx-2026-a still revoked", () => {
    expect(EMBEDDED_TRUSTED_KEYS.map((k) => k.keyId)).toEqual(["gbx-2026-b"]);
    expect(REVOKED_KEY_IDS).toEqual(["gbx-2026-a"]);
    const env = envelope(base());
    expect(facts(verifyRuleset(env, { minSequence: 0, now: NOW }))).toEqual(facts(loadRuleset(env, { minSequence: 0, now: NOW })));
  });

  it("never throws on junk, and junk is never accepted", () => {
    for (const j of ["{", "null", "[]", new Uint8Array([0xff, 0, 1]), 42 as unknown as string, undefined as unknown as string]) {
      expect(() => verifyRuleset(j, { minSequence: 0, now: NOW })).not.toThrow();
      expect(verifyRuleset(j, { minSequence: 0, now: NOW }).status).not.toBe("ok");
    }
  });

  it("an expired ruleset stays in force, marked expired, with no alarm (the decision carries CP-INTEGRITY-004)", () => {
    const opts = { minSequence: 0, now: NOW, trustedKeys: TRUSTED };
    const old = verifyRuleset(envelope(priv({ expiresAt: "2026-01-01T00:00:00Z" })), opts);
    expect(old.status).toBe("ok");
    expect(old.expired).toBe(true);
    expect(old.protectionDegraded).toBe(false);
    expect(old.rules.map((r) => r.id)).toEqual(["PV-TEST-001"]);
    expect(combineRulesets(EMBEDDED_BASELINE, old).expired).toBe(true);
    expect(verifyRuleset(envelope(priv()), opts).expired).toBe(false);
  });

  it("the result is frozen and combines with the baseline like a loaded one", () => {
    const v = verifyRuleset(envelope(priv()), { minSequence: 0, now: NOW, trustedKeys: TRUSTED });
    expect(Object.isFrozen(v) && Object.isFrozen(v.rules)).toBe(true);
    expect(combineRulesets(EMBEDDED_BASELINE, v).rules.map((r) => r.id)).toContain("PV-TEST-001");
  });

  it("documented difference: no self-tests (the uploader's full check drops a rule that fails its own cases; only fully checked files are saved)", () => {
    const failing = { ...pvRule, id: "PV-TEST-002", testCases: { positive: [{ surface: "call", input: { serverId: "builtin", toolName: "Bash", arguments: { command: "ls" } } }], negative: [] } };
    const env = envelope(priv({ rules: [failing] }));
    const opts = { minSequence: 0, now: NOW, trustedKeys: TRUSTED };
    expect(loadRuleset(env, opts).status).toBe("loaded-with-errors");
    expect(verifyRuleset(env, opts).status).toBe("ok");
  });
});

describe("RT-VERIFY: the light entry stays light", () => {
  // Every module the entry reaches through relative imports (source graph).
  const srcDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../src");
  function reach(file: string, seen = new Set<string>()): Set<string> {
    if (seen.has(file)) return seen;
    seen.add(file);
    const text = fs.readFileSync(file, "utf8");
    for (const m of text.matchAll(/^\s*(?:import|export)\s[^;]*?from\s+"(\.[^"]+)"/gm)) {
      if (/^\s*import\s+type\s/.test(m[0])) continue;
      reach(path.resolve(path.dirname(file), m[1]!.replace(/\.js$/, ".ts")), seen);
    }
    return seen;
  }
  const graph = [...reach(path.join(srcDir, "ruleset-verify.ts"))].map((f) => path.relative(srcDir, f).replaceAll("\\", "/"));

  it("RT-VERIFY-1: it never loads the self-tests, the grading code, the full validator or the baseline test data", () => {
    for (const heavy of ["ruleset/selftest.ts", "ruleset/load.ts", "analysis/manifest.ts", "grade/score.ts", "fingerprint/fingerprint.ts", "ruleset/baseline-tests.generated.ts", "analysis/gate.ts"]) {
      expect(graph, heavy).not.toContain(heavy);
    }
  });

  it("RT-VERIFY-2: it shares the trust decision with loadRuleset (one implementation, not a copy)", () => {
    expect(graph).toContain("ruleset/verify.ts");
    const load = fs.readFileSync(path.join(srcDir, "ruleset/load.ts"), "utf8");
    expect(load).toMatch(/from "\.\/verify\.js"/);
    expect(load).not.toMatch(/ed25519\.verify/);
  });
});
