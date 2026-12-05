// The production ruleset signing key (public half) embedded in the engine, and attacks on it.
// Rotated in engine 0.1.5 (2026-12-04): gbx-2026-b replaces gbx-2026-a, whose passphrase was
// lost; gbx-2026-a never signed anything, and is revoked as well as removed.
// The private key is offline with the maintainer, so no test here can produce a valid
// production signature: these tests check that nothing else is accepted.
import { createHash } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519.js";
import { describe, expect, it } from "vitest";
import { EMBEDDED_BASELINE } from "../../src/index.js";
import { EMBEDDED_TRUSTED_KEYS, REVOKED_KEY_IDS, loadRuleset } from "../../src/ruleset-entry.js";
import { jcs } from "../../src/util/jcs.js";

const NOW = "2026-11-25T00:00:00Z";
const PINNED_SHA256 = "548bfb342794814b719c5e52a28985b2440a444b86ed077ba867d2a4b97d5811"; // gbx-2026-b
const OLD_A_SHA256 = "67872a7dd309ddc3c7eb69e20a67125c77767673976bae97149ec782799f62a0"; // gbx-2026-a, removed

function envelope(sk: Uint8Array, keyId: string): string {
  const payload = {
    rulesetId: "glassbox-baseline", channel: "baseline", version: "2099.1.1", sequence: EMBEDDED_BASELINE.sequence + 1,
    createdAt: "2026-11-01T00:00:00Z", expiresAt: "2027-11-01T00:00:00Z", minEngineVersion: "0.0.0", rules: EMBEDDED_BASELINE.rules,
  };
  const body = new TextEncoder().encode(jcs(payload));
  const msg = new Uint8Array([...new TextEncoder().encode("glassbox-ruleset-v1\0"), ...body]);
  const b64 = (u: Uint8Array) => Buffer.from(u).toString("base64");
  return JSON.stringify({ format: "glassbox-ruleset-envelope/v1", payload: b64(body), signatures: [{ keyId, alg: "ed25519", sig: b64(ed25519.sign(msg, sk)) }] });
}

describe("embedded trusted key", () => {
  it("is exactly gbx-2026-b, a 32-byte Ed25519 key whose hash is pinned", () => {
    expect(EMBEDDED_TRUSTED_KEYS.map((k) => k.keyId)).toEqual(["gbx-2026-b"]);
    const k = EMBEDDED_TRUSTED_KEYS[0]!;
    expect(k.publicKey.length).toBe(32);
    expect(createHash("sha256").update(k.publicKey).digest("hex")).toBe(PINNED_SHA256);
    expect(() => ed25519.Point.fromBytes(k.publicKey)).not.toThrow(); // a valid curve point
  });

  it("gbx-2026-a is revoked, and its key bytes are gone from the trusted list", () => {
    expect(REVOKED_KEY_IDS).toEqual(["gbx-2026-a"]);
    for (const k of EMBEDDED_TRUSTED_KEYS) expect(createHash("sha256").update(k.publicKey).digest("hex")).not.toBe(OLD_A_SHA256);
  });

  it("RT-KEY-1: a ruleset signed by another key under the name gbx-2026-b is rejected as tampered", () => {
    const r = loadRuleset(envelope(ed25519.utils.randomSecretKey(), "gbx-2026-b"), { minSequence: 0, now: NOW });
    expect(r.status).toBe("fallback");
    expect(r.degradedCause).toBe("tampered");
  });

  it("RT-KEY-2: swapping the exported key bytes doesn't make the engine trust another key", () => {
    const sk = ed25519.utils.randomSecretKey();
    const exported = EMBEDDED_TRUSTED_KEYS[0]!.publicKey as Uint8Array;
    const saved = exported.slice();
    try {
      exported.set(ed25519.getPublicKey(sk));
      const r = loadRuleset(envelope(sk, "gbx-2026-b"), { minSequence: 0, now: NOW });
      expect(r.degradedCause).toBe("tampered");
    } finally {
      exported.set(saved);
    }
  });

  it("RT-KEY-3: the key list can't be extended or replaced", () => {
    expect(Object.isFrozen(EMBEDDED_TRUSTED_KEYS)).toBe(true);
    expect(Object.isFrozen(EMBEDDED_TRUSTED_KEYS[0])).toBe(true);
    expect(() => (EMBEDDED_TRUSTED_KEYS as unknown as unknown[]).push({ keyId: "x", publicKey: new Uint8Array(32) })).toThrow();
  });

  // Changed in 0.1.6 (owner, 2026-12-04): still rejected, but quietly ("needs a newer Glassbox"), not as tampering.
  it("RT-KEY-4: an unknown keyId is rejected even if its signature is valid", () => {
    const r = loadRuleset(envelope(ed25519.utils.randomSecretKey(), "gbx-2026-c"), { minSequence: 0, now: NOW });
    expect(r.status).toBe("fallback");
    expect(r.rules).toBe(EMBEDDED_BASELINE.rules);
    expect(r.newerEngineNeeded).toBe("unknown-key");
  });

  it("RT-KEY-6: anything signed as gbx-2026-a is refused, even by a caller that passes gbx-2026-a back in as trusted", () => {
    const sk = ed25519.utils.randomSecretKey();
    const injected = [{ keyId: "gbx-2026-a", publicKey: ed25519.getPublicKey(sk) }];
    const r = loadRuleset(envelope(sk, "gbx-2026-a"), { minSequence: 0, now: NOW, trustedKeys: injected });
    // Changed in 0.1.6 (owner, 2026-12-04/05): refused with the baseline kept, not as tampering,
    // and reported as a revoked key (a security event for the caller), not as an unknown one.
    expect(r.status).toBe("fallback");
    expect(r.rules).toBe(EMBEDDED_BASELINE.rules);
    expect(r.protectionDegraded).toBe(false);
    expect(r.revokedKeyIds).toEqual(["gbx-2026-a"]);
    expect(r.newerEngineNeeded).toBeUndefined();
    // The same signature under another, non-revoked name and the same injected key is accepted: the refusal is the revocation.
    const ok = loadRuleset(envelope(sk, "test-key"), { minSequence: 0, now: NOW, trustedKeys: [{ keyId: "test-key", publicKey: ed25519.getPublicKey(sk) }] });
    expect(ok.status).toBe("ok");
  });

  it("RT-KEY-7: with two signatures, the revoked one never counts: accepted only if the other one is valid", () => {
    const skA = ed25519.utils.randomSecretKey();
    const skT = ed25519.utils.randomSecretKey();
    const trustedKeys = [{ keyId: "gbx-2026-a", publicKey: ed25519.getPublicKey(skA) }, { keyId: "test-key", publicKey: ed25519.getPublicKey(skT) }];
    const a = JSON.parse(envelope(skA, "gbx-2026-a")) as { signatures: { keyId: string; alg: string; sig: string }[] };
    const t = JSON.parse(envelope(skT, "test-key")) as { signatures: { keyId: string; alg: string; sig: string }[] };
    const both = { ...a, signatures: [...a.signatures, ...t.signatures] };
    expect(loadRuleset(JSON.stringify(both), { minSequence: 0, now: NOW, trustedKeys }).status).toBe("ok");
    const brokenT = { ...t.signatures[0]!, sig: Buffer.alloc(64).toString("base64") };
    const onlyRevokedValid = { ...a, signatures: [...a.signatures, brokenT] };
    expect(loadRuleset(JSON.stringify(onlyRevokedValid), { minSequence: 0, now: NOW, trustedKeys }).degradedCause).toBe("tampered");
  });

  it("RT-KEY-5: the private key is not in the repository", () => {
    // The public key is 32 bytes; nothing PEM-shaped with PRIVATE in it may be committed. The
    // repo-wide scan for private-key blocks (including "ENCRYPTED PRIVATE KEY", the header of an
    // openssl-encrypted key file) lives in test/static/no-secrets.test.ts.
    expect(EMBEDDED_TRUSTED_KEYS.every((k) => k.publicKey.length === 32)).toBe(true);
  });
});
