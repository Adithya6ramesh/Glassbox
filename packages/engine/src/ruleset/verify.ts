// The trust decision for a signed ruleset, shared by loadRuleset (the full check: validation and
// self-tests, used before a ruleset is saved) and verifyRuleset (the light check the hook runs on
// every tool call). Nothing here loads the self-tests or the grading code.
import { ed25519 } from "@noble/curves/ed25519.js";
import * as v from "valibot";
import { decodeBase64 } from "../canon/decode.js";
import { parseJsonStrict } from "../intake/json.js";
import type { LoadedRuleset, LoadRulesetOptions, RuleDef, TrustedKey } from "../types.js";
import { utf8 } from "../util/hash.js";
import { deepFreeze } from "../util/misc.js";
import { ENGINE_VERSION } from "../version.js";
import { EMBEDDED_BASELINE } from "./baseline.js";
import { EnvelopeSchema, PayloadSchema, type RulesetPayload } from "./schema.js";

/**
 * Trusted signing keys embedded in the engine build (Ed25519, raw 32-byte public keys).
 * The private keys are held offline by the maintainer and are never on a server, in CI or in
 * this repository. Rotation: a release adds the new key, rulesets are re-signed, and a later
 * release lists the old keyId in REVOKED_KEY_IDS.
 *
 * gbx-2026-b: created 2026-12-04, replacing gbx-2026-a. SHA-256 of the raw key:
 * 548bfb342794814b719c5e52a28985b2440a444b86ed077ba867d2a4b97d5811
 *
 * gbx-2026-a (created 2026-11-25) was removed and revoked in 0.1.5: its passphrase was lost.
 * It never signed anything.
 */
const TRUSTED: readonly TrustedKey[] = Object.freeze([
  Object.freeze({
    keyId: "gbx-2026-b",
    publicKey: new Uint8Array([86, 15, 79, 83, 189, 167, 4, 160, 83, 48, 35, 250, 147, 255, 132, 199, 189, 112, 169, 117, 44, 91, 196, 47, 236, 208, 64, 72, 21, 79, 124, 228]),
  }),
]);

/**
 * A copy for callers to inspect. Typed arrays can't be frozen, so verification uses the
 * private list above: changing these bytes doesn't change which keys the engine trusts.
 */
export const EMBEDDED_TRUSTED_KEYS: readonly TrustedKey[] = Object.freeze(TRUSTED.map((k) => Object.freeze({ keyId: k.keyId, publicKey: k.publicKey.slice() })));
/** Refused even when a caller passes them in as trusted. */
export const REVOKED_KEY_IDS: readonly string[] = Object.freeze(["gbx-2026-a"]);

const DOMAIN = utf8("glassbox-ruleset-v1\u0000");
const MAX_RULESET_BYTES = 4 * 1024 * 1024;

function semverLE(a: string, b: string): boolean {
  const pa = a.split(".").map(Number), pb = b.split(".").map(Number);
  for (let i = 0; i < 3; i++) {
    const x = pa[i] ?? 0, y = pb[i] ?? 0;
    if (x !== y) return x < y;
  }
  return true;
}

export function fallback(cause: "tampered" | "downgrade" | null, errors: string[], extra: Pick<LoadedRuleset, "newerEngineNeeded" | "revokedKeyIds"> = {}): LoadedRuleset {
  return deepFreeze({
    ...EMBEDDED_BASELINE,
    status: "fallback" as const,
    protectionDegraded: cause !== null,
    ...(cause !== null ? { degradedCause: cause } : {}),
    ...(extra.newerEngineNeeded !== undefined ? { newerEngineNeeded: extra.newerEngineNeeded } : {}),
    ...(extra.revokedKeyIds !== undefined && extra.revokedKeyIds.length > 0 ? { revokedKeyIds: extra.revokedKeyIds } : {}),
    errors,
  });
}

export function buildLoaded(payload: RulesetPayload, now: string, extra: Partial<LoadedRuleset> = {}): LoadedRuleset {
  const nowMs = Date.parse(now);
  const expMs = Date.parse(payload.expiresAt);
  return deepFreeze({
    status: "ok",
    channel: payload.channel,
    rulesetId: payload.rulesetId,
    version: payload.version,
    sequence: payload.sequence,
    expiresAt: payload.expiresAt,
    expired: Number.isFinite(nowMs) && Number.isFinite(expMs) && nowMs > expMs,
    protectionDegraded: false,
    rules: payload.rules as unknown as readonly RuleDef[],
    irreversibleTags: payload.irreversibleTags ?? EMBEDDED_BASELINE.irreversibleTags,
    errors: [],
    ...extra,
  });
}

type Seen = Pick<LoadedRuleset, "revokedKeyIds">;
export type Checked = { ok: false; result: LoadedRuleset } | { ok: true; payload: RulesetPayload; seen: Seen; minSequence: number; now: string };

/** The built-in Ed25519 check: strict RFC 8032 (the same answers as Node's native one). */
export function strictVerify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
  return ed25519.verify(signature, message, publicKey, { zip215: false });
}

/** Steps 1–5: size, envelope, who signed it, strict parse, schema. */
export function checkSigned(envelope: Uint8Array | string, opts: LoadRulesetOptions): Checked {
  const no = (result: LoadedRuleset): Checked => ({ ok: false, result });
    const keys = opts?.trustedKeys ?? TRUSTED;
    const minSequence = typeof opts?.minSequence === "number" ? opts.minSequence : 0;
    const now = typeof opts?.now === "string" ? opts.now : "";
    const size = typeof envelope === "string" ? envelope.length : envelope instanceof Uint8Array ? envelope.length : -1;
    if (size === 0) return no(fallback(null, ["no ruleset cache"]));
    if (size < 0) return no(fallback("tampered", ["envelope is not a string or bytes"]));
    if (size > MAX_RULESET_BYTES) return no(fallback("tampered", ["envelope too large"]));

    // 1–3: envelope shape and signature.
    const env = parseJsonStrict(envelope, { maxDepth: 8, maxNodes: 1000 });
    const envOk = env.ok ? v.safeParse(EnvelopeSchema, env.value) : null;
    if (!envOk?.success) return no(fallback("tampered", ["malformed envelope"]));
    const payloadBytes = decodeBase64(envOk.output.payload);
    if (!payloadBytes) return no(fallback("tampered", ["payload is not base64"]));
    const message = new Uint8Array(DOMAIN.length + payloadBytes.length);
    message.set(DOMAIN);
    message.set(payloadBytes, DOMAIN.length);
    // A signature counts only under a trusted, non-revoked key id (exact match). If none
    // verifies: tampered when any signature claimed a trusted key id (someone used our name).
    // Otherwise refused without an alarm: a revoked key id is reported (a security event for
    // the caller to record); a key id this engine doesn't know just means a newer Glassbox is
    // needed. Revoked key ids are reported even when another signature is valid.
    const revoked = [...new Set(envOk.output.signatures.map((s) => s.keyId).filter((k) => REVOKED_KEY_IDS.includes(k)))];
    const seen = revoked.length > 0 ? { revokedKeyIds: revoked } : {};
    // Strict RFC 8032 (zip215: false): canonical encodings only, and no small-order key or R, so a
    // weak key can't "sign" anything. A host's faster check must give exactly the same answers.
    const check = typeof opts?.verifySignature === "function" ? opts.verifySignature : strictVerify;
    let claimedTrusted = false;
    let unknown = false;
    const signed = envOk.output.signatures.some((s) => {
      if (REVOKED_KEY_IDS.includes(s.keyId)) return false;
      const key = keys.find((k) => k.keyId === s.keyId);
      if (!key) { unknown = true; return false; }
      claimedTrusted = true;
      const sig = decodeBase64(s.sig);
      if (!sig || sig.length !== 64) return false;
      try {
        return check(sig, message, key.publicKey) === true;
      } catch {
        return false;
      }
    });
    if (!signed && claimedTrusted) return no(fallback("tampered", ["signature check failed"], seen));
    if (!signed && revoked.length > 0) return no(fallback(null, [`signed with a revoked key (${revoked.join(", ")})`], { ...seen, ...(unknown ? { newerEngineNeeded: "unknown-key" as const } : {}) }));
    if (!signed) return no(fallback(null, ["signed only by a key this engine doesn't trust"], { newerEngineNeeded: "unknown-key" }));

    // 4–5: payload parse and validation. A validly signed but invalid payload is our own
    // mistake, not tampering: fall back without protection-degraded.
    const parsed = parseJsonStrict(payloadBytes, { maxDepth: 32, maxNodes: 2_000_000 });
    if (!parsed.ok || parsed.issues.some((i) => i.code === "CP-PARSE-001")) return no(fallback(null, ["payload is not valid strict JSON"], seen));
    const pv = v.safeParse(PayloadSchema, parsed.value);
    if (!pv.success) return no(fallback(null, ["payload schema: " + (pv.issues[0]?.message ?? "invalid")], seen));
    return { ok: true, payload: pv.output, seen, minSequence, now };
}

/** Cheap rule checks both entries make: id namespace for the channel, duplicates, critical ⇒ confidence ≥ 0.9. */
export function namespaceErrors(payload: RulesetPayload): string[] {
  const errors: string[] = [];
  const prefix = payload.channel === "baseline" ? "CP-" : "PV-";
  const ids = new Set<string>();
  for (const r of payload.rules) {
    if (!r.id.startsWith(prefix)) errors.push(`${r.id}: wrong namespace for ${payload.channel}`);
    if (ids.has(r.id)) errors.push(`${r.id}: duplicate id`);
    ids.add(r.id);
    if (r.severity === "critical" && r.confidence < 0.9) errors.push(`${r.id}: critical needs confidence ≥ 0.9`);
  }
  return errors;
}

/** Steps 6–7: the high-water mark for this channel, and the engine version. Null when both pass. */
export function sequenceAndVersion(payload: RulesetPayload, minSequence: number, seen: Seen): LoadedRuleset | null {
  // Each channel has its own high-water mark (the caller passes the one for this channel).
  const floor = payload.channel === "baseline" ? Math.max(minSequence, EMBEDDED_BASELINE.sequence) : minSequence;
  if (payload.sequence < floor) return fallback("downgrade", [`sequence ${payload.sequence} is below the high-water mark`], seen);
  if (!semverLE(payload.minEngineVersion, ENGINE_VERSION)) return fallback(null, ["ruleset needs a newer engine"], { ...seen, newerEngineNeeded: "min-engine-version" });
  return null;
}

/**
 * The light check (the hook, every tool call): everything loadRuleset decides except the
 * regex, wording and self-test checks, which the full check ran before the file was saved.
 * Same outcome as loadRuleset on everything it checks.
 */
export function verifyRuleset(envelope: Uint8Array | string, opts: LoadRulesetOptions): LoadedRuleset {
  try {
    const c = checkSigned(envelope, opts);
    if (!c.ok) return c.result;
    const errors = namespaceErrors(c.payload);
    if (errors.length > 0) return fallback(null, errors, c.seen);
    return sequenceAndVersion(c.payload, c.minSequence, c.seen) ?? buildLoaded(c.payload, c.now, c.seen);
  } catch {
    return fallback("tampered", ["unexpected error while loading"]);
  }
}
