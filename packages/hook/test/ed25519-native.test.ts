// The hook's native Ed25519 check (node:crypto) must give exactly the engine's answers (strict
// RFC 8032, @noble/curves), signature by signature and ruleset by ruleset. Red Team: tampered,
// malformed, non-canonical and small-order signatures and keys; and every path that checks a
// saved ruleset uses it (otherwise the ~40 ms first-use cost comes back).
import crypto from "node:crypto";
import fs from "node:fs";
import { EMBEDDED_BASELINE } from "@glassbox-ai/engine";
import { loadRuleset } from "@glassbox-ai/engine/ruleset";
import { strictEd25519Verify, verifyRuleset, type LoadedRuleset } from "@glassbox-ai/engine/ruleset-verify";
import { describe, expect, it } from "vitest";
import { nativeEd25519Verify } from "../src/index.js";
import { baselinePayload, envelope, privatePayload, testKey } from "./rules-sign.js";

const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const P = (1n << 255n) - 19n;
const le = (b: Uint8Array) => b.reduceRight((a, x) => (a << 8n) | BigInt(x), 0n);
const toLe = (n: bigint) => Uint8Array.from({ length: 32 }, (_, i) => Number((n >> BigInt(8 * i)) & 0xffn));
const hex = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
// The eight points of small order (encodings as in the Ed25519 literature), and non-canonical ones.
const SMALL = [
  "0100000000000000000000000000000000000000000000000000000000000000", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "0000000000000000000000000000000000000000000000000000000000000080", "0000000000000000000000000000000000000000000000000000000000000000",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
].map(hex);
const NON_CANONICAL = [toLe(1n + P), toLe(P), toLe(P + 2n), Uint8Array.from({ length: 32 }, () => 0xff)];

function keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  return { pub: new Uint8Array(Buffer.from((publicKey.export({ format: "jwk" }) as { x: string }).x, "base64url")), priv: privateKey };
}

/**
 * Cases where the two checks are meant to differ, by name. Empty: they must agree everywhere.
 * An entry is allowed only where the native check (the one the hook and uploader use) refuses:
 * where they differ, the stricter answer wins.
 */
const INTENDED_DISAGREEMENTS: ReadonlyMap<string, string> = new Map();

describe("native Ed25519 = the engine's strict check", () => {
  const disagreements: string[] = [];
  const same = (name: string, s: Uint8Array, m: Uint8Array, k: Uint8Array) => {
    const a = nativeEd25519Verify(s, m, k);
    let b: boolean;
    try { b = strictEd25519Verify(s, m, k); } catch { b = false; }
    if (a !== b && !(INTENDED_DISAGREEMENTS.has(name) && a === false)) disagreements.push(`${name}: native ${a}, engine ${b}`);
    return a;
  };

  it("RT-ED-6: random keys and messages: valid, and every kind of single change", () => {
    let valid = 0;
    for (let i = 0; i < 600; i++) {
      const { pub, priv } = keypair();
      const m = crypto.randomBytes(1 + (i % 400));
      const s = new Uint8Array(crypto.sign(null, m, priv));
      if (same("valid", s, m, pub)) valid++;
      const s2 = s.slice(); s2[i % 64]! ^= 1 << (i % 8); same("signature bit", s2, m, pub);
      const m2 = Buffer.from(m); m2[i % m2.length]! ^= 1; same("message bit", s, m2, pub);
      const k2 = pub.slice(); k2[i % 32]! ^= 1 << (i % 8); same("key bit", s, m, k2);
      const s3 = s.slice(); s3.set(toLe(le(s.slice(32)) + L), 32); same("S + L", s3, m, pub);
      same("truncated signature", s.slice(0, 63), m, pub);
      same("key too short", s, m, pub.slice(0, 31));
      same("signature too long", Uint8Array.from([...s, 0]), m, pub);
      same("key too long", s, m, Uint8Array.from([...pub, 0]));
      same("empty signature", new Uint8Array(0), m, pub);
      const sL = s.slice(); sL.set(toLe(L), 32); same("S = L", sL, m, pub);
      const sTop = s.slice(); sTop[63]! |= 0xe0; same("S with the top bits set", sTop, m, pub);
    }
    expect(valid).toBe(600);
    expect(disagreements).toEqual([]);
  });

  it("RT-ED-10: Project Wycheproof's Ed25519 vectors: both checks agree, and match every valid/invalid verdict", () => {
    // Vendored, inert test data (test/vectors/wycheproof/README.md: source, commit, license).
    const file = fs.readFileSync(new URL("./vectors/wycheproof/ed25519_test.json", import.meta.url));
    expect(crypto.createHash("sha256").update(file).digest("hex")).toBe("ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3");
    const data = JSON.parse(file.toString("utf8")) as {
      algorithm: string; numberOfTests: number;
      testGroups: { publicKey: { curve: string; pk: string }; tests: { tcId: number; comment: string; flags: string[]; msg: string; sig: string; result: "valid" | "invalid" | "acceptable" }[] }[];
    };
    expect(data.algorithm).toBe("EDDSA");
    const verdicts: Record<string, { valid: number; invalid: number; acceptable: number }> = { accepted: { valid: 0, invalid: 0, acceptable: 0 }, refused: { valid: 0, invalid: 0, acceptable: 0 } };
    const wrong: string[] = [];
    let n = 0;
    for (const g of data.testGroups) {
      expect(g.publicKey.curve).toBe("edwards25519");
      for (const t of g.tests) {
        n++;
        const ok = same(`wycheproof ${t.tcId}`, hex(t.sig), hex(t.msg), hex(g.publicKey.pk));
        verdicts[ok ? "accepted" : "refused"]![t.result]++;
        if ((t.result === "valid" && !ok) || (t.result === "invalid" && ok)) wrong.push(`${t.tcId} (${t.result}, ${t.flags.join("/")}): ${ok ? "accepted" : "refused"}`);
      }
    }
    expect(n).toBe(data.numberOfTests);
    expect(disagreements).toEqual([]);
    expect(wrong).toEqual([]);
    // "acceptable" vectors may go either way in the standard; the counts are pinned so a change of
    // behaviour is noticed and reviewed. Today both checks refuse the 8 small-order keys and accept
    // the 21 mixed-order ones (RFC 8032 without the cofactor). Only the engine's embedded keys are
    // ever trusted, and they are full-order (strict-signature.test.ts), so no such key can be used.
    expect(verdicts).toMatchInlineSnapshot(`
      {
        "accepted": {
          "acceptable": 21,
          "invalid": 0,
          "valid": 117,
        },
        "refused": {
          "acceptable": 8,
          "invalid": 64,
          "valid": 0,
        },
      }
    `);
  });

  it("RT-ED-7: small-order and non-canonical keys and R values (where permissive checks differ) are refused by both", () => {
    const m = new Uint8Array([7, 7, 7]);
    for (const A of [...SMALL, ...NON_CANONICAL]) {
      for (const R of [...SMALL, ...NON_CANONICAL]) {
        const sig = new Uint8Array(64); sig.set(R);
        expect(same("small/non-canonical A,R", sig, m, A)).toBe(false);
      }
    }
    expect(disagreements).toEqual([]);
  });

  it("a non-Uint8Array-like or empty input is refused, never thrown", () => {
    expect(nativeEd25519Verify(new Uint8Array(0), new Uint8Array(0), new Uint8Array(0))).toBe(false);
    expect(nativeEd25519Verify(new Uint8Array(64), new Uint8Array(0), new Uint8Array(32))).toBe(false);
  });
});

describe("rulesets: the same result with the native check as with the engine's own", () => {
  const KEY = testKey();
  const trustedKeys = [{ keyId: KEY.keyId, publicKey: KEY.publicKey }];
  const facts = (r: LoadedRuleset) => ({ status: r.status, degradedCause: r.degradedCause, protectionDegraded: r.protectionDegraded, newerEngineNeeded: r.newerEngineNeeded, revokedKeyIds: r.revokedKeyIds, expired: r.expired, channel: r.channel, sequence: r.sequence, rules: r.rules.map((x) => x.id) });
  const withSPlusL = (text: string) => {
    const e = JSON.parse(text) as { signatures: { sig: string }[] };
    const s = Buffer.from(e.signatures[0]!.sig, "base64");
    s.set(toLe(le(s.subarray(32)) + L), 32);
    e.signatures[0]!.sig = s.toString("base64");
    return JSON.stringify(e);
  };
  const CASES: [string, string][] = [
    ["valid baseline", envelope(baselinePayload(), [KEY])],
    ["valid private", envelope(privatePayload(), [KEY])],
    ["expired private", envelope(privatePayload({ expiresAt: "2026-01-01T00:00:00Z" }), [KEY])],
    ["changed after signing", envelope(privatePayload(), [KEY], { tamper: true })],
    ["other key under the trusted name", envelope(privatePayload(), [{ ...testKey(KEY.keyId) }])],
    ["unknown key", envelope(privatePayload(), [testKey("gbx-2099-z")])],
    ["revoked key", envelope(privatePayload(), [testKey("gbx-2026-a")])],
    ["revoked + valid", envelope(privatePayload(), [testKey("gbx-2026-a"), KEY])],
    ["non-canonical S", withSPlusL(envelope(privatePayload(), [KEY]))],
    ["downgrade", envelope(baselinePayload({ sequence: EMBEDDED_BASELINE.sequence }), [KEY])],
  ];
  it.each(CASES)("RT-ED-8: %s", (_name, text) => {
    for (const check of [verifyRuleset, loadRuleset]) {
      const o = { minSequence: 3, now: "2026-12-06T00:00:00Z", trustedKeys };
      expect(facts(check(text, { ...o, verifySignature: nativeEd25519Verify }))).toEqual(facts(check(text, o)));
    }
  });
});

describe("every path that checks a saved ruleset uses the native check", () => {
  it("RT-ED-9: the hook (light check on every call) and the uploader (full and light checks)", () => {
    const rc = fs.readFileSync(new URL("../src/rules-cache.ts", import.meta.url), "utf8");
    expect(rc.match(/verifyRuleset\(/g)).toHaveLength(1);
    expect(rc).toMatch(/verifyRuleset\([^)]*verifySignature: nativeEd25519Verify/);
    const up = fs.readFileSync(new URL("../../uploader/src/rules.ts", import.meta.url), "utf8");
    expect(up.match(/(loadRuleset|verifyRuleset)\(/g)).toHaveLength(2);
    expect(up.match(/(loadRuleset|verifyRuleset)\([^)]*verifySignature: nativeEd25519Verify/g)).toHaveLength(2);
  });
});
