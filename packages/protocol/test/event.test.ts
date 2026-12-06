import * as v from "valibot";
import { describe, expect, it } from "vitest";
import { EventBatch, EventBatchResponse, EventEnvelope, LIMITS, OUTCOME_LABELS, OUTCOMES, RULES_OUTCOMES, RulesLogEntry, SpoolEvent } from "../src/index.js";

let seq = 0;
const ulid = (n: number) => `01J${String(n).padStart(23, "0")}`;
function envelope(extra: Record<string, unknown> = {}): Record<string, unknown> {
  seq += 1;
  return {
    v: 1,
    eventId: ulid(seq),
    deviceSeq: seq,
    ts: "2026-11-25T10:00:00.123Z",
    sessionId: "00000000-0000-4000-8000-000000000001",
    kind: "tool_pre",
    tool: { name: "Bash", builtin: true },
    verdict: "allow",
    appliedAs: "allow",
    actionRisk: { level: "read", tags: ["exec.read"], unanalyzable: false },
    summary: { cmd: "npm test" },
    timing: { totalMs: 42, engineMs: 3 },
    versions: { plugin: "0.0.0", engine: "0.1.1", ruleset: "baseline" },
    mode: "balanced",
    degraded: false,
    project: { idHash: "a".repeat(64), label: "glassbox" },
    ...extra,
  };
}
const ok = (x: unknown) => v.safeParse(EventEnvelope, x).success;

describe("EventEnvelope", () => {
  it("accepts a valid tool event", () => {
    expect(v.safeParse(EventEnvelope, envelope()).issues).toBeUndefined();
  });

  it("requires `tool` on tool events", () => {
    const rest = envelope();
    delete rest["tool"];
    expect(ok(rest)).toBe(false);
    expect(ok({ ...rest, kind: "heartbeat" })).toBe(true);
  });

  it("accepts project-relative and ~/ summary paths", () => {
    for (const path of ["src/app.ts", "src\\auth\\token.ts", "~/…/notes.txt", "~/x/y.ts"]) {
      expect(ok(envelope({ summary: { path } })), path).toBe(true);
    }
  });

  it("checks timestamps, sequence numbers and ids", () => {
    for (const ts of ["2026-13-45T10:00:00Z", "2026-11-25 10:00:00Z", "2026-11-25T10:00:00", "yesterday"]) {
      expect(ok(envelope({ ts })), ts).toBe(false);
    }
    for (const deviceSeq of [-1, 1.5, 2 ** 53, Number.NaN]) {
      expect(ok(envelope({ deviceSeq })), String(deviceSeq)).toBe(false);
    }
  });

  it("only allows degradedReasons on degraded events", () => {
    expect(ok(envelope({ degraded: true, degradedReasons: ["ruleset-tampered"] }))).toBe(true);
    expect(ok(envelope({ degradedReasons: ["ruleset-tampered"] }))).toBe(false);
  });
});

describe("EventEnvelope: red team", () => {
  it("RT-PROTO-14: absolute paths can't leak through summary.path", () => {
    for (const path of ["C:\\Users\\bob\\secret.txt", "c:/Users/bob", "C:x", "/home/bob/.ssh/id_rsa", "\\\\server\\share\\x",
      "\\\\?\\C:\\x", "~bob/.ssh", "../outside.txt", "src/../../etc/passwd", "a\\..\\..\\b", "src/\u0000x"]) {
      expect(ok(envelope({ summary: { path } })), path).toBe(false);
    }
  });

  it("RT-PROTO-15: summary.host takes a host only, no path or query", () => {
    expect(ok(envelope({ summary: { host: "example.com" } }))).toBe(true);
    for (const host of ["example.com/a?token=x", "user:pw@example.com", "https://example.com"]) {
      expect(ok(envelope({ summary: { host } })), host).toBe(false);
    }
  });

  it("RT-PROTO-16: content limits count UTF-8 bytes, not characters", () => {
    const input = "€".repeat(30_000); // 30,000 chars, 90,000 bytes
    expect(input.length).toBeLessThan(LIMITS.contentFieldBytes);
    expect(ok(envelope({ content: { input, truncated: false } }))).toBe(false);
    expect(ok(envelope({ content: { input: "€".repeat(20_000), truncated: false } }))).toBe(true);
  });

  it("RT-PROTO-17: a whole event over the size limit is rejected even when each field is within its own", () => {
    const findings = Array.from({ length: LIMITS.findings }, (_, i) => ({
      // Multi-byte evidence: 200 characters (within the field limit), 600 bytes.
      ruleId: `CP-X-${String(i).padStart(3, "0")}`, category: "c".repeat(64), severity: "high", location: "l".repeat(256), evidence: "€".repeat(200),
    }));
    const big = envelope({ findings, summary: { cmd: "x".repeat(200), ruleIds: Array(20).fill("r".repeat(32)) } });
    expect(new TextEncoder().encode(JSON.stringify(big)).length).toBeGreaterThan(LIMITS.eventBytes);
    expect(ok(big)).toBe(false);
  });

  it("RT-PROTO-18: fields outside the schema (tenant, token) are stripped, not passed on", () => {
    const r = v.safeParse(EventEnvelope, envelope({ tenantId: "tenant-b", deviceToken: "gbx_secret" }));
    expect(r.success).toBe(true);
    expect(JSON.stringify(r.output)).not.toMatch(/tenant-b|gbx_secret/);
  });

  it("RT-PROTO-19: event ids must be ULIDs (no lower case, no I/L/O/U, no overflow)", () => {
    for (const eventId of [ulid(1).toLowerCase(), "01JIIIIIIIIIIIIIIIIIIIIIII", "01JLLLLLLLLLLLLLLLLLLLLLLL", "81J00000000000000000000000", `${ulid(1)}0`, ""]) {
      expect(ok(envelope({ eventId })), eventId).toBe(false);
    }
  });

  it("RT-PROTO-20: the project label is a name, not a path", () => {
    expect(ok(envelope({ project: { idHash: "a".repeat(64), label: "C:\\Users\\bob\\proj" } }))).toBe(false);
    expect(ok(envelope({ project: { idHash: "A".repeat(64), label: "proj" } }))).toBe(false);
  });
});

describe("EventBatch", () => {
  it("accepts a batch and strips a tenant id from the body (RT-PROTO-21)", () => {
    const r = v.safeParse(EventBatch, { tenantId: "tenant-b", events: [envelope(), envelope()] });
    expect(r.success).toBe(true);
    expect(r.output).not.toHaveProperty("tenantId");
  });

  it("RT-PROTO-22: a batch can't repeat an event id (replayed events inside one batch)", () => {
    const e = envelope();
    expect(v.safeParse(EventBatch, { events: [e, e] }).success).toBe(false);
  });

  it("enforces the event count limit", () => {
    expect(v.safeParse(EventBatch, { events: [] }).success).toBe(false);
    const many = Array.from({ length: LIMITS.batchEvents + 1 }, () => envelope({ kind: "heartbeat", tool: undefined, verdict: undefined, appliedAs: undefined, actionRisk: undefined }));
    expect(v.safeParse(EventBatch, { events: many }).success).toBe(false);
  });

  it("parses the server response", () => {
    expect(v.safeParse(EventBatchResponse, { accepted: 2, duplicates: 0, rejected: [] }).success).toBe(true);
  });
});

describe("outcome, callId and SpoolEvent", () => {
  it("records an outcome on tool_post only", () => {
    expect(ok(envelope({ kind: "tool_post", outcome: "asked-not-run", callId: "toolu_FIXTURE000000000001" }))).toBe(true);
    expect(ok(envelope({ kind: "tool_pre", outcome: "ran" }))).toBe(false);
    expect(ok(envelope({ kind: "tool_post", outcome: "maybe" }))).toBe(false);
  });

  it("has a plain label for every outcome", () => {
    for (const o of OUTCOMES) expect(OUTCOME_LABELS[o].length).toBeGreaterThan(0);
    expect(OUTCOME_LABELS["asked-not-run"]).toBe("Asked; not run");
    expect(OUTCOME_LABELS["blocked-no-one-to-ask"]).toBe("Blocked (no one to ask)");
  });

  it("RT-PROTO-29: callId takes an id, not text (no paths, spaces or control characters)", () => {
    for (const callId of ["../../x", "a b", "a\nb", "C:\\x", "x".repeat(129), ""]) {
      expect(ok(envelope({ kind: "tool_post", callId })), JSON.stringify(callId)).toBe(false);
    }
  });

  it("SpoolEvent is the envelope without deviceSeq (the uploader assigns it)", () => {
    const { deviceSeq: _seq, ...spool } = envelope();
    void _seq;
    expect(v.safeParse(SpoolEvent, spool).success).toBe(true);
    expect(v.safeParse(EventEnvelope, spool).success).toBe(false);
    const r = v.safeParse(SpoolEvent, { ...spool, deviceSeq: 5 });
    expect(r.success && "deviceSeq" in r.output).toBe(false);
  });
});

describe("evidence for 'protection may be off' (prompt events, unchecked calls, turn counts)", () => {
  const noTool = { tool: undefined, verdict: undefined, appliedAs: undefined, actionRisk: undefined };
  it("a prompt event: no text, nothing else needed", () => {
    expect(ok(envelope({ kind: "prompt", ...noTool }))).toBe(true);
  });
  it("unchecked: only `true`, and only on tool_post", () => {
    expect(ok(envelope({ kind: "tool_post", outcome: "ran", unchecked: true }))).toBe(true);
    expect(ok(envelope({ kind: "tool_post", outcome: "ran", unchecked: false }))).toBe(false);
    expect(ok(envelope({ kind: "tool_pre", unchecked: true }))).toBe(false);
  });
  it("turn counts: only on session_stop; whole numbers; unchecked never above toolUses; read or unreadable", () => {
    const stop = (turn: unknown) => envelope({ kind: "session_stop", ...noTool, turn });
    expect(ok(stop({ toolUses: 3, unchecked: 1, transcript: "read" }))).toBe(true);
    expect(ok(stop({ toolUses: 0, unchecked: 0, transcript: "unreadable" }))).toBe(true);
    for (const bad of [{ toolUses: 1, unchecked: 2, transcript: "read" }, { toolUses: -1, unchecked: 0, transcript: "read" }, { toolUses: 1.5, unchecked: 0, transcript: "read" }, { toolUses: 1, unchecked: 0, transcript: "maybe" }, { toolUses: 100_001, unchecked: 0, transcript: "read" }]) {
      expect(ok(stop(bad)), JSON.stringify(bad)).toBe(false);
    }
    expect(ok(envelope({ kind: "tool_post", outcome: "ran", turn: { toolUses: 1, unchecked: 0, transcript: "read" } }))).toBe(false);
  });
});

describe("rules events (part 2: fetched rulesets)", () => {
  const noTool = { tool: undefined, verdict: undefined, appliedAs: undefined, actionRisk: undefined, summary: {} };
  const rules = (r: unknown) => envelope({ kind: "rules", ...noTool, rules: r });
  const spoolOk = (x: Record<string, unknown>) => v.safeParse(SpoolEvent, Object.fromEntries(Object.entries(x).filter(([k]) => k !== "deviceSeq"))).success;

  it("every outcome is accepted on kind rules, with an optional sequence and key ids", () => {
    for (const outcome of RULES_OUTCOMES) {
      expect(ok(rules({ channel: "private", outcome })), outcome).toBe(true);
      expect(spoolOk(rules({ channel: "baseline", outcome, sequence: 7, keyIds: ["gbx-2026-a"] })), outcome).toBe(true);
    }
  });

  it("RT-RF-P1: `rules` only on kind rules, and kind rules needs it (both schemas)", () => {
    expect(ok(envelope({ rules: { channel: "private", outcome: "tampered" } }))).toBe(false);
    expect(spoolOk(envelope({ rules: { channel: "private", outcome: "tampered" } }))).toBe(false);
    expect(ok(envelope({ kind: "rules", ...noTool }))).toBe(false);
    expect(spoolOk(envelope({ kind: "rules", ...noTool }))).toBe(false);
  });

  it("RT-RF-P2: unknown channels, outcomes, bad key ids and junk sequences are refused", () => {
    for (const bad of [
      { channel: "admin", outcome: "updated" }, { channel: "private", outcome: "disabled" },
      { channel: "private", outcome: "updated", sequence: -1 }, { channel: "private", outcome: "updated", sequence: 1.5 },
      { channel: "private", outcome: "revoked-key", keyIds: ["a b"] }, { channel: "private", outcome: "revoked-key", keyIds: ["x".repeat(65)] },
      { channel: "private", outcome: "revoked-key", keyIds: Array.from({ length: 11 }, (_, i) => `k${i}`) },
      { channel: "private", outcome: "revoked-key", keyIds: ["\u202eevil"] },
    ]) expect(ok(rules(bad)), JSON.stringify(bad)).toBe(false);
  });

  it("the local log line has a timestamp and the same fields; unknown fields are dropped", () => {
    expect(v.parse(RulesLogEntry, { ts: "2026-12-06T10:00:00Z", channel: "private", outcome: "expired", sequence: 3, extra: 1 })).toEqual({ ts: "2026-12-06T10:00:00Z", channel: "private", outcome: "expired", sequence: 3 });
    expect(v.safeParse(RulesLogEntry, { channel: "private", outcome: "expired" }).success).toBe(false);
  });
});
