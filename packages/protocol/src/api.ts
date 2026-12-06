// Device API shapes: pairing (plan §6.2, modelled on RFC 8628), revoke, and the server URL the
// CLI and uploader talk to. Pure schemas: the CLI, the uploader and the server all validate the
// same shapes. Object schemas strip unknown fields.
import * as v from "valibot";
import { RULES_CHANNELS } from "./event.js";

const Text = (max: number) => v.pipe(v.string(), v.minLength(1), v.maxLength(max));
/** Printable, no control or bidi-override characters (shown to people on the confirm screen). */
const Printable = (max: number) => v.pipe(Text(max), v.check((s) => !/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/.test(s), "control character"));

const LOOPBACK = new Set(["127.0.0.1", "localhost", "[::1]"]);

/** http(s) URL check without the URL global (pure package): scheme, host, optional port and path. */
function parseUrl(s: string): { scheme: string; host: string; rest: string } | null {
  const m = /^(https?):\/\/([^/?#@\s]+)(\/[^?#\s]*)?$/i.exec(s);
  if (!m) return null;
  const hostPort = m[2] as string;
  const hp = /^(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)(:\d{1,5})?$/.exec(hostPort);
  if (!hp) return null;
  if (hp[2] && Number(hp[2].slice(1)) > 65535) return null;
  return { scheme: (m[1] as string).toLowerCase(), host: (hp[1] as string).toLowerCase(), rest: m[3] ?? "" };
}

/** https anywhere; plain http only on a loopback address (local testing). No credentials, query or fragment. */
export const ServerUrl = v.pipe(
  v.string(),
  v.maxLength(2048),
  v.check((s) => {
    const u = parseUrl(s);
    if (!u || u.host === "" || u.host === "0.0.0.0") return false;
    return u.scheme === "https" || LOOPBACK.has(u.host);
  }, "server URL must be https (or http on a loopback address), without credentials, query or fragment"),
);

export const PLATFORMS = ["win32", "darwin", "linux"] as const;

export const PairStartRequest = v.object({
  deviceName: Printable(64),
  platform: v.picklist(PLATFORMS),
  pluginVersion: v.pipe(Text(50), v.regex(/^[0-9A-Za-z.+-]+$/)),
});
export type PairStartRequest = v.InferOutput<typeof PairStartRequest>;

/** 8 characters without ambiguous letters or digits (RFC 8628 §6.1), shown as XXXX-XXXX. */
export const UserCode = v.pipe(v.string(), v.regex(/^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$/, "bad user code"));
/** Secret, 256 bits, base64url. */
export const DeviceCode = v.pipe(v.string(), v.regex(/^[A-Za-z0-9_-]{43,128}$/, "bad device code"));
/** The device token: opaque, printable, no whitespace. Never logged, never in an event. */
export const DeviceToken = v.pipe(v.string(), v.regex(/^[A-Za-z0-9._~+/=-]{32,512}$/, "bad device token"));
export const DeviceId = v.pipe(v.string(), v.regex(/^[A-Za-z0-9-]{1,64}$/, "bad device id"));

export const PairStartResponse = v.object({
  deviceCode: DeviceCode,
  userCode: UserCode,
  verificationUri: ServerUrl,
  expiresIn: v.pipe(v.number(), v.integer(), v.minValue(1), v.maxValue(1800)),
  interval: v.pipe(v.number(), v.integer(), v.minValue(1), v.maxValue(60)),
});
export type PairStartResponse = v.InferOutput<typeof PairStartResponse>;

export const PairPollRequest = v.object({ deviceCode: DeviceCode });

export const PAIR_ERRORS = ["authorization_pending", "slow_down", "expired_token", "access_denied"] as const;
export const PairPollResponse = v.union([
  v.object({
    status: v.literal("approved"),
    deviceToken: DeviceToken,
    deviceId: DeviceId,
    /** The account the device joined (shown to the user, escaped). Older servers leave it out. */
    accountName: v.optional(v.pipe(v.string(), v.minLength(1), v.maxLength(200))),
  }),
  v.object({ error: v.picklist(PAIR_ERRORS) }),
]);
export type PairPollResponse = v.InferOutput<typeof PairPollResponse>;

/** POST /api/v1/devices/revoke (device token): the device revokes itself (`glassbox logout`). */
export const RevokeResponse = v.object({ revoked: v.literal(true) });

/**
 * GET /api/v1/rules?channel=<baseline|private>&engine=<x.y.z> (device token). The server answers
 * with the newest unexpired signed ruleset of the channel that this engine version can use, or
 * 204 when there is none; 304 when it matches If-None-Match. The body is the signed envelope.
 */
export const RULES_PATH = "/api/v1/rules";
/** Largest ruleset the device downloads (the engine refuses bigger envelopes too). */
export const RULES_MAX_BYTES = 4 * 1024 * 1024;
/** The engine version as sent: plain x.y.z (a pre-release suffix is left out). */
export const EngineVersionParam = v.pipe(v.string(), v.regex(/^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$/, "not an x.y.z version"));
export const RulesQuery = v.object({ channel: v.picklist(RULES_CHANNELS), engine: EngineVersionParam });
export type RulesQuery = v.InferOutput<typeof RulesQuery>;
