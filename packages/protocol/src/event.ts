// Glassbox event envelope (v1) and the upload batch.
//
// The hook writes envelopes to the local spool; the uploader re-validates them with these
// schemas before sending; the server validates them again. Object schemas strip unknown
// fields, so a field that isn't in the schema (for example a tenant id or a token) is
// never passed on.
//
// Content is metadata-only by default. `summary` carries redacted template inputs; full
// input/output appears only in `content`, which is opt-in and already redacted.
import * as v from "valibot";

/** Size limits, in UTF-8 bytes. */
export const LIMITS = {
  eventBytes: 64 * 1024,
  eventWithContentBytes: 128 * 1024,
  contentFieldBytes: 64 * 1024,
  batchEvents: 500,
  batchBytes: 1024 * 1024,
  findings: 100,
  tags: 64,
} as const;

const Text = (max: number) => v.pipe(v.string(), v.minLength(1), v.maxLength(max));

/** ULID (Crockford base32, 26 chars, first char 0-7). Also the idempotency key. */
export const EventId = v.pipe(v.string(), v.regex(/^[0-7][0-9A-HJKMNP-TV-Z]{25}$/, "not a ULID"));

/** RFC 3339 timestamp with seconds and an explicit offset. */
export const Timestamp = v.pipe(
  v.string(),
  v.regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/, "not an RFC 3339 timestamp"),
  v.check((s) => !Number.isNaN(Date.parse(s)), "not a real date"),
);

/** Claude Code session id. UUID in practice; only a safe character set is enforced. */
export const SessionId = v.pipe(v.string(), v.regex(/^[A-Za-z0-9-]{1,128}$/, "bad session id"));

/**
 * A path in a summary: project-relative, or `~/…/<basename>` for a file outside the
 * project. Absolute paths, drive letters, UNC paths and `..` segments are rejected,
 * because they leak user names and folder layout in the metadata-only default.
 */
export const SummaryPath = v.pipe(
  Text(512),
  v.check((p) => !/^([A-Za-z]:|[\\/]|~[^/\\])/.test(p), "absolute path"),
  v.check((p) => !p.split(/[\\/]/).includes(".."), "'..' segment"),
  v.check((p) => !/[\u0000-\u001f]/.test(p), "control character"),
);

/** A settings key path as reported by the hook: names only, never values. */
const SettingsKey = v.pipe(Text(128), v.regex(/^[A-Za-z0-9_$@.*:/()-]+$/, "not a plain key name"));

/**
 * A change to a Claude Code settings file (`settings_change` events). Key names only.
 * - level: cosmetic / ordinary (recorded, user warned) or dangerous (strict mode until the user
 *   confirms); "unchanged" when only formatting changed
 * - action: allowed; blocked (ConfigChange block); strict (strict mode started); reverted
 *   (the file is back to its approved content)
 * - via: which check saw it (ConfigChange, SessionStart, or the check before a tool call)
 */
export const SettingsChange = v.object({
  scope: v.picklist(["user", "project", "local", "managed", "skills", "unknown"]),
  level: v.picklist(["unchanged", "cosmetic", "ordinary", "dangerous"]),
  action: v.picklist(["allowed", "blocked", "strict", "reverted"]),
  via: v.picklist(["config-change", "session-start", "tool-call"]),
  changedKeys: v.pipe(v.array(SettingsKey), v.maxLength(50)),
  reasons: v.pipe(v.array(v.pipe(Text(32), v.regex(/^[a-z-]+$/))), v.maxLength(20)),
  firstSeen: v.optional(v.boolean()),
  blockedEarlier: v.optional(v.boolean()),
});

/** Template inputs. Every field is already redacted by the hook. */
export const SummaryFields = v.object({
  /** settings_change events only. */
  settings: v.optional(SettingsChange),
  /** Shell: command name + subcommand + flags only, never argument values. */
  cmd: v.optional(Text(200)),
  /** Shell exit code, when the payload has one (only failed commands carry one). */
  exitCode: v.optional(v.pipe(v.number(), v.integer(), v.minValue(0), v.maxValue(255))),
  interrupted: v.optional(v.boolean()),
  path: v.optional(SummaryPath),
  /** Read/Glob/Grep: the pattern's length only, never its text. */
  patternLength: v.optional(v.pipe(v.number(), v.integer(), v.minValue(0))),
  /** Network tools: host only, no path or query. */
  host: v.optional(v.pipe(Text(253), v.regex(/^[A-Za-z0-9.-]+(:\d{1,5})?$/, "host only"))),
  /** MCP tools. */
  server: v.optional(Text(128)),
  toolName: v.optional(Text(256)),
  /** Denies: the rule ids that fired. */
  ruleIds: v.optional(v.pipe(v.array(Text(32)), v.maxLength(20))),
});

const Finding = v.object({
  ruleId: Text(32),
  category: Text(64),
  severity: v.picklist(["info", "low", "medium", "high", "critical"]),
  location: Text(256),
  evidence: v.optional(v.pipe(v.string(), v.maxLength(200))),
});

const utf8 = (s: string) => new TextEncoder().encode(s).length;
const MaxBytes = (n: number) => v.check((s: string) => utf8(s) <= n, `over ${n} bytes`);

const TOOL_KINDS = ["tool_pre", "tool_post"] as const;

/**
 * What finally happened to a tool call (on `tool_post` events only).
 * - ran / failed: the tool ran (PostToolUse / PostToolUseFailure)
 * - blocked: Glassbox denied it
 * - blocked-no-one-to-ask: Glassbox asked, but nobody could answer (`-p` mode), so Claude
 *   Code refused it. Expected behaviour, not an error.
 * - asked-not-run: Glassbox asked and the call never ran (the user said No, or the turn
 *   ended without it)
 * - refused-not-run: Claude Code itself refused it (its own permission rules)
 * - unknown: no follow-up event arrived and Glassbox hadn't asked or denied
 */
export const OUTCOMES = ["ran", "failed", "blocked", "blocked-no-one-to-ask", "asked-not-run", "refused-not-run", "unknown"] as const;
export type Outcome = (typeof OUTCOMES)[number];

/** Plain labels for local display (`glassbox tail`). */
export const OUTCOME_LABELS: Readonly<Record<Outcome, string>> = {
  ran: "Ran",
  failed: "Ran; failed",
  blocked: "Blocked",
  "blocked-no-one-to-ask": "Blocked (no one to ask)",
  "asked-not-run": "Asked; not run",
  "refused-not-run": "Refused by Claude Code; not run",
  unknown: "Outcome unknown",
};

/** The two signed rule channels the device fetches (GET /api/v1/rules?channel=). */
export const RULES_CHANNELS = ["baseline", "private"] as const;
export type RulesChannel = (typeof RULES_CHANNELS)[number];

/**
 * What happened to a fetched or saved ruleset (`rules` events, and ~/.glassbox/rules/log.jsonl).
 * - updated: a new ruleset passed the full check and is now in use
 * - needs-newer-glassbox: signed by a key this Glassbox doesn't know, or needs a newer engine (kept the old rules)
 * - revoked-key: signed with a revoked key (a security event; refused unless a trusted signature is also valid)
 * - tampered: claims a trusted key but the signature doesn't match (refused)
 * - invalid: validly signed but not usable (bad rules, wrong channel); refused, kept the old rules
 * - downgrade: older than one already accepted (refused)
 * - expired: the ruleset in use has passed its expiry date; it stays in force until a newer one arrives
 */
export const RULES_OUTCOMES = ["updated", "needs-newer-glassbox", "revoked-key", "tampered", "invalid", "downgrade", "expired"] as const;
export type RulesOutcome = (typeof RULES_OUTCOMES)[number];

const rulesNoticeEntries = {
  channel: v.picklist(RULES_CHANNELS),
  outcome: v.picklist(RULES_OUTCOMES),
  sequence: v.optional(v.pipe(v.number(), v.safeInteger(), v.minValue(0))),
  keyIds: v.optional(v.pipe(v.array(v.pipe(Text(64), v.regex(/^[A-Za-z0-9._-]+$/, "not a key id"))), v.maxLength(10))),
};
export const RulesNotice = v.object(rulesNoticeEntries);
export type RulesNotice = v.InferOutput<typeof RulesNotice>;
/** One line of ~/.glassbox/rules/log.jsonl (shown by `glassbox tail`). */
export const RulesLogEntry = v.object({ ts: Timestamp, ...rulesNoticeEntries });
export type RulesLogEntry = v.InferOutput<typeof RulesLogEntry>;

/** Claude Code's tool_use_id: pairs a tool_pre event with its tool_post event. */
export const CallId = v.pipe(v.string(), v.regex(/^[A-Za-z0-9_-]{1,128}$/, "bad call id"));

const baseEntries = {
  v: v.literal(1),
  eventId: EventId,
  ts: Timestamp,
  sessionId: SessionId,
  kind: v.picklist(["session_start", "tool_pre", "tool_post", "session_stop", "session_end", "heartbeat", "degraded", "self_protection", "settings_change", "prompt", "rules"]),
  callId: v.optional(CallId),
  outcome: v.optional(v.picklist(OUTCOMES)),
  /** tool_post only: this call ran (or was refused) without a Glassbox check (PreToolUse didn't see it). */
  unchecked: v.optional(v.literal(true)),
  /**
   * session_stop only: the turn's tool calls, counted from Claude Code's transcript, and how many
   * of them Glassbox never checked. "unreadable": the transcript couldn't be read (no guess made).
   */
  turn: v.optional(v.object({
    toolUses: v.pipe(v.number(), v.integer(), v.minValue(0), v.maxValue(100_000)),
    unchecked: v.pipe(v.number(), v.integer(), v.minValue(0), v.maxValue(100_000)),
    transcript: v.picklist(["read", "unreadable"]),
  })),
  /** rules events only: what happened to a ruleset. */
  rules: v.optional(RulesNotice),
  /** false when the engine asked for a result rewrite that wasn't applied (output flag off, or no known shape). */
  resultRewriteApplied: v.optional(v.boolean()),
  tool: v.optional(v.object({ name: Text(256), server: v.optional(Text(128)), builtin: v.boolean() })),
  verdict: v.optional(v.picklist(["allow", "warn", "ask", "deny"])),
  /** What was actually returned to Claude Code (can differ from the verdict). */
  appliedAs: v.optional(v.picklist(["allow", "deny", "ask", "allow+note", "feedback"])),
  actionRisk: v.optional(v.object({
    level: v.picklist(["read", "write-reversible", "high-risk"]),
    tags: v.pipe(v.array(Text(64)), v.maxLength(LIMITS.tags)),
    unanalyzable: v.boolean(),
  })),
  findings: v.optional(v.pipe(v.array(Finding), v.maxLength(LIMITS.findings))),
  summary: SummaryFields,
  content: v.optional(v.object({
    input: v.optional(v.pipe(v.string(), MaxBytes(LIMITS.contentFieldBytes))),
    output: v.optional(v.pipe(v.string(), MaxBytes(LIMITS.contentFieldBytes))),
    truncated: v.boolean(),
  })),
  timing: v.object({
    totalMs: v.pipe(v.number(), v.minValue(0)),
    engineMs: v.pipe(v.number(), v.minValue(0)),
    /** The engine check took longer than its 100 ms default (the slow_check metric). */
    slowCheck: v.optional(v.boolean()),
    startupMs: v.optional(v.pipe(v.number(), v.minValue(0))),
  }),
  versions: v.object({ plugin: Text(50), engine: Text(50), ruleset: Text(100) }),
  mode: v.picklist(["autopilot", "balanced", "strict"]),
  degraded: v.boolean(),
  degradedReasons: v.optional(v.pipe(v.array(Text(64)), v.maxLength(20))),
  project: v.object({
    /** HMAC-SHA256 (hex) of the project's real path under a device-local salt. */
    idHash: v.pipe(v.string(), v.regex(/^[0-9a-f]{64}$/, "not a hex SHA-256")),
    /** Display label (folder basename), not a path. */
    label: v.pipe(Text(64), v.check((s) => !/[\\/]/.test(s), "label must not be a path")),
  }),
};

type Base = v.InferOutput<v.ObjectSchema<typeof baseEntries, undefined>>;
const isToolKind = (e: Base) => (TOOL_KINDS as readonly string[]).includes(e.kind);
const checkToolHasTool = (e: Base) => !isToolKind(e) || e.tool !== undefined;
const checkOutcomeOnPost = (e: Base) => e.outcome === undefined || e.kind === "tool_post";
const checkUncheckedOnPost = (e: Base) => e.unchecked === undefined || e.kind === "tool_post";
const checkTurn = (e: Base) => e.turn === undefined || (e.kind === "session_stop" && e.turn.unchecked <= e.turn.toolUses);
const checkRules = (e: Base) => (e.kind === "rules") === (e.rules !== undefined);
const checkDegraded = (e: Base) => e.degraded || e.degradedReasons === undefined;
const checkSize = (e: Base) => utf8(JSON.stringify(e)) <= (e.content === undefined ? LIMITS.eventBytes : LIMITS.eventWithContentBytes);

/**
 * What the hook writes to the local spool: an envelope without `deviceSeq`. Parallel hook
 * processes can't hand out a strictly increasing number without a lock on the hot path,
 * so the single-instance uploader assigns `deviceSeq` when it sends.
 */
export const SpoolEvent = v.pipe(
  v.object(baseEntries),
  v.check((e) => checkToolHasTool(e), "tool events need `tool`"),
  v.check((e) => checkOutcomeOnPost(e), "outcome only on tool_post"),
  v.check((e) => checkUncheckedOnPost(e), "unchecked only on tool_post"),
  v.check((e) => checkTurn(e), "turn counts only on session_stop, unchecked ≤ toolUses"),
  v.check((e) => checkRules(e), "rules events need `rules`, and only they carry it"),
  v.check((e) => checkDegraded(e), "degradedReasons without degraded"),
  v.check((e) => checkSize(e), "event too large"),
);
export type SpoolEvent = v.InferOutput<typeof SpoolEvent>;

export const EventEnvelope = v.pipe(
  v.object({ ...baseEntries, deviceSeq: v.pipe(v.number(), v.safeInteger(), v.minValue(0)) }),
  v.check((e) => checkToolHasTool(e), "tool events need `tool`"),
  v.check((e) => checkOutcomeOnPost(e), "outcome only on tool_post"),
  v.check((e) => checkUncheckedOnPost(e), "unchecked only on tool_post"),
  v.check((e) => checkTurn(e), "turn counts only on session_stop, unchecked ≤ toolUses"),
  v.check((e) => checkRules(e), "rules events need `rules`, and only they carry it"),
  v.check((e) => checkDegraded(e), "degradedReasons without degraded"),
  v.check((e) => checkSize(e), "event too large"),
);
export type EventEnvelope = v.InferOutput<typeof EventEnvelope>;

/**
 * POST /events body. The tenant and device come from the device token on the server,
 * never from the body: unknown fields such as `tenantId` are stripped.
 */
export const EventBatch = v.pipe(
  v.object({
    events: v.pipe(v.array(EventEnvelope), v.minLength(1), v.maxLength(LIMITS.batchEvents)),
  }),
  v.check((b) => new Set(b.events.map((e) => e.eventId)).size === b.events.length, "duplicate eventId in batch"),
  v.check((b) => utf8(JSON.stringify(b)) <= LIMITS.batchBytes, "batch too large"),
);
export type EventBatch = v.InferOutput<typeof EventBatch>;

export const EventBatchResponse = v.object({
  accepted: v.pipe(v.number(), v.safeInteger(), v.minValue(0)),
  duplicates: v.pipe(v.number(), v.safeInteger(), v.minValue(0)),
  rejected: v.pipe(v.array(v.object({ eventId: v.string(), code: Text(64) })), v.maxLength(LIMITS.batchEvents)),
});
export type EventBatchResponse = v.InferOutput<typeof EventBatchResponse>;
