// Strict RFC 8032 signature checks, and the host's faster check (LoadRulesetOptions.verifySignature).
// Red Team: a weak (small-order) key or a non-canonical signature never passes; a host check can
// only answer for the trusted key it is given, never widen which keys count; anything but a plain
// `true` from it is a failed check.
import { ed25519 } from "@noble/curves/ed25519.js";
import { describe, expect, it } from "vitest";
import { EMBEDDED_BASELINE, type LoadedRuleset } from "../../src/index.js";
import { loadRuleset } from "../../src/ruleset-entry.js";
import { EMBEDDED_TRUSTED_KEYS, strictEd25519Verify, verifyRuleset } from "../../src/ruleset-verify.js";
import { jcs } from "../../src/util/jcs.js";

const NOW = "2026-12-06T00:00:00Z";
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const b64 = (u: Uint8Array) => Buffer.from(u).toString("base64");
const le = (b: Uint8Array) => b.reduceRight((a, x) => (a << 8n) | BigInt(x), 0n);
const toLe = (n: bigint) => Uint8Array.from({ length: 32 }, (_, i) => Number((n >> BigInt(8 * i)) & 0xffn));
const sk = ed25519.utils.randomSecretKey();
const pk = ed25519.getPublicKey(sk);
const payload = {
  rulesetId: "glassbox-baseline", channel: "baseline", version: "2099.1.1", sequence: EMBEDDED_BASELINE.sequence + 1,
  createdAt: "2026-11-01T00:00:00Z", expiresAt: "2027-11-01T00:00:00Z", minEngineVersion: "0.0.0", rules: EMBEDDED_BASELINE.rules,
};
const body = new TextEncoder().encode(jcs(payload));
const msg = new Uint8Array([...new TextEncoder().encode("glassbox-ruleset-v1\0"), ...body]);
const env = (sig: Uint8Array, keyId = "test-key") => JSON.stringify({ format: "glassbox-ruleset-envelope/v1", payload: b64(body), signatures: [{ keyId, alg: "ed25519", sig: b64(sig) }] });
const opts = (over: Record<string, unknown> = {}) => ({ minSequence: 0, now: NOW, trustedKeys: [{ keyId: "test-key", publicKey: pk }], ...over });
const both = (text: string, o: ReturnType<typeof opts>): LoadedRuleset[] => [verifyRuleset(text, o), loadRuleset(text, o)];
const good = ed25519.sign(msg, sk);

describe("strict RFC 8032 signatures (both checks)", () => {
  it("a valid signature passes", () => {
    for (const r of both(env(good), opts())) expect(r.status).toBe("ok");
  });

  it("RT-ED-1: a small-order trusted key can't 'sign' anything (R = identity, S = 0 is refused as tampered)", () => {
    const identity = new Uint8Array(32); identity[0] = 1;
    const trivial = new Uint8Array(64); trivial[0] = 1;
    expect(ed25519.verify(trivial, msg, identity)).toBe(true); // the permissive (ZIP-215) check would accept it
    for (const r of both(env(trivial), opts({ trustedKeys: [{ keyId: "test-key", publicKey: identity }] }))) {
      expect(r.status).not.toBe("ok");
      expect(r.degradedCause).toBe("tampered");
    }
  });

  it("RT-ED-2: the same signature with S + L (non-canonical) is refused as tampered", () => {
    const s = good.slice(); s.set(toLe(le(good.slice(32)) + L), 32);
    for (const r of both(env(s), opts())) expect(r.degradedCause).toBe("tampered");
  });

  it("the embedded trusted keys are full-order points (no torsion component)", () => {
    for (const k of EMBEDDED_TRUSTED_KEYS) {
      const p = ed25519.Point.fromBytes(k.publicKey);
      expect(p.isSmallOrder()).toBe(false);
      expect(p.isTorsionFree()).toBe(true);
    }
  });
});

describe("a host's faster check (verifySignature)", () => {
  it("is used for the trusted key, with the exact message and key", () => {
    const calls: [Uint8Array, Uint8Array, Uint8Array][] = [];
    const r = verifyRuleset(env(good), opts({ verifySignature: (s: Uint8Array, m: Uint8Array, k: Uint8Array) => { calls.push([s, m, k]); return strictEd25519Verify(s, m, k); } }));
    expect(r.status).toBe("ok");
    expect(calls).toHaveLength(1);
    expect([...calls[0]![1]]).toEqual([...msg]);
    expect([...calls[0]![2]]).toEqual([...pk]);
  });

  it("RT-ED-3: a check that throws, or answers anything but true, is a failed check (tampered)", () => {
    for (const answer of [() => { throw new Error("x"); }, () => 1, () => "true", () => undefined, () => ({})]) {
      for (const r of both(env(good), opts({ verifySignature: answer }))) {
        expect(r.status).not.toBe("ok");
        expect(r.degradedCause).toBe("tampered");
      }
    }
  });

  it("RT-ED-4: it can't widen trust: an unknown or revoked key id stays refused even if the check says yes", () => {
    const yes = () => true;
    const [unknown] = both(env(good, "gbx-2099-z"), opts({ verifySignature: yes }));
    expect(unknown!.status).not.toBe("ok");
    expect(unknown!.newerEngineNeeded).toBe("unknown-key");
    const [revoked] = both(env(good, "gbx-2026-a"), opts({ verifySignature: yes }));
    expect(revoked!.status).not.toBe("ok");
    expect(revoked!.revokedKeyIds).toEqual(["gbx-2026-a"]);
  });

  it("RT-ED-5: without trustedKeys (production), a host check can't make a test-signed ruleset pass", () => {
    const r = verifyRuleset(env(good), { minSequence: 0, now: NOW, verifySignature: () => true });
    expect(r.status).not.toBe("ok");
  });

  it("an envelope too large, malformed or unsigned never reaches the host check", () => {
    let called = 0;
    const count = () => { called++; return true; };
    verifyRuleset("{", opts({ verifySignature: count }));
    verifyRuleset(JSON.stringify({ format: "glassbox-ruleset-envelope/v1", payload: b64(body), signatures: [] }), opts({ verifySignature: count }));
    verifyRuleset(env(good.slice(0, 63)), opts({ verifySignature: count })); // wrong signature length
    expect(called).toBe(0);
  });
});
