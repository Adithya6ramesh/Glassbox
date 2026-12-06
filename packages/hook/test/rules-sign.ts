// Test-only signed rulesets. Keys are made at run time with node:crypto (never stored); the engine
// is told to trust them through the test-only trustedKeys option.
import crypto from "node:crypto";
import { EMBEDDED_BASELINE } from "@glassbox-ai/engine";

export interface TestKey { keyId: string; publicKey: Uint8Array; privateKey: crypto.KeyObject }

export function testKey(keyId = "test-key"): TestKey {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const x = (publicKey.export({ format: "jwk" }) as { x: string }).x;
  return { keyId, publicKey: new Uint8Array(Buffer.from(x, "base64url")), privateKey };
}

/** The signed envelope for a payload. `tamper` changes the payload after signing. */
export function envelope(payload: Record<string, unknown>, keys: TestKey[], opts: { tamper?: boolean } = {}): string {
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  const msg = Buffer.concat([Buffer.from("glassbox-ruleset-v1\0", "utf8"), body]);
  const shown = opts.tamper ? Buffer.from(JSON.stringify({ ...payload, version: "tampered" }), "utf8") : body;
  return JSON.stringify({
    format: "glassbox-ruleset-envelope/v1",
    payload: shown.toString("base64"),
    signatures: keys.map((k) => ({ keyId: k.keyId, alg: "ed25519", sig: crypto.sign(null, msg, k.privateKey).toString("base64") })),
  });
}

/** A private rule that turns `echo glassbox-private-probe` (allowed by the baseline) into deny. */
export const PROBE_RULE = {
  id: "PV-PROBE-001", revision: 1, category: "hygiene", severity: "critical", confidence: 1, surfaces: ["call"], target: {}, views: ["norm"],
  matcher: { type: "regex", pattern: "echo glassbox-private-probe" }, suppressible: false,
  explanation: "Matches the probe command.", remediation: "None.", testCases: { positive: [], negative: [] },
};
export const PROBE = "echo glassbox-private-probe";

export const baselinePayload = (over: Record<string, unknown> = {}) => ({
  rulesetId: "glassbox-baseline", channel: "baseline", version: "2026.12.1", sequence: EMBEDDED_BASELINE.sequence + 1,
  createdAt: "2026-12-01T00:00:00Z", expiresAt: "2099-01-01T00:00:00Z", minEngineVersion: "0.0.0", rules: EMBEDDED_BASELINE.rules, ...over,
});
export const privatePayload = (over: Record<string, unknown> = {}) => ({
  rulesetId: "glassbox-private", channel: "private", version: "2026.12.1", sequence: 4,
  createdAt: "2026-12-01T00:00:00Z", expiresAt: "2099-01-01T00:00:00Z", minEngineVersion: "0.0.0", rules: [PROBE_RULE], ...over,
});
