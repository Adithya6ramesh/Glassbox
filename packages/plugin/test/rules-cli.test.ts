// Part 2: rules notices in `glassbox tail` and the Rules line in `glassbox doctor`.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { rulesCheck, tailLines } from "../src/commands.js";

function home(): string {
  const h = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "gbx-rcli-")), ".glassbox");
  fs.mkdirSync(path.join(h, "rules"), { recursive: true });
  return h;
}
const log = (h: string, lines: unknown[]) => fs.writeFileSync(path.join(h, "rules", "log.jsonl"), lines.map((l) => (typeof l === "string" ? l : JSON.stringify(l))).join("\n") + "\n");

describe("rules in the CLI", () => {
  it("tail shows rules notices in plain words, in time order, and escapes hostile text", () => {
    const h = home();
    log(h, [
      { ts: "2026-12-06T10:00:00Z", channel: "private", outcome: "updated", sequence: 4 },
      "not json",
      { ts: "2026-12-06T11:00:00Z", channel: "private", outcome: "revoked-key", keyIds: ["gbx-2026-a"] },
      { ts: "2026-12-06T12:00:00Z", channel: "baseline", outcome: "tampered", extra: "\u001b[2J" },
      { ts: "2026-12-06T13:00:00Z", channel: "private", outcome: "revoked-key", keyIds: ["\u001b[2Jx"] },
    ]);
    const lines = tailLines(h);
    expect(lines).toHaveLength(3);
    expect(lines[0]).toMatch(/^10:00:00\s+rules\s+New your account's rules in use \(#4\)$/);
    expect(lines[1]).toContain("signed with a revoked key (gbx-2026-a)");
    expect(lines[2]).toContain("Baseline rules failed the signature check");
    for (const l of lines) expect(l).not.toMatch(/[\u0000-\u001f]/);
  });

  it("RT-RF-C1: a rules log that is a link is not read", () => {
    const h = home();
    const target = path.join(path.dirname(h), "fake.jsonl");
    fs.writeFileSync(target, JSON.stringify({ ts: "2026-12-06T10:00:00Z", channel: "private", outcome: "updated", sequence: 99 }) + "\n");
    try { fs.symlinkSync(target, path.join(h, "rules", "log.jsonl"), "file"); } catch { return; }
    expect(tailLines(h)).toEqual([]);
  });

  it("doctor: built-in rules when nothing was downloaded", () => {
    expect(rulesCheck(home())).toEqual([true, "Rules", "built-in rules (no downloaded rules yet)"]);
  });

  it("RT-RF-C2: doctor flags a saved rules file that was changed on disk", () => {
    const h = home();
    fs.writeFileSync(path.join(h, "rules", "private.json"), '{"format":"glassbox-ruleset-envelope/v1","payload":"e30=","signatures":[{"keyId":"gbx-2026-b","alg":"ed25519","sig":"' + "A".repeat(86) + '=="}]}');
    const [ok, , detail] = rulesCheck(h);
    expect(ok).toBe(false);
    expect(detail).toContain("changed, replaced or rolled back");
  });

  it("doctor: the last notice per channel; refused-for-security ones are marked, a later update clears them, needs-newer is a hint", () => {
    const h = home();
    log(h, [{ ts: "2026-12-06T10:00:00Z", channel: "private", outcome: "tampered" }]);
    expect(rulesCheck(h)[0]).toBe(false);
    log(h, [{ ts: "2026-12-06T10:00:00Z", channel: "private", outcome: "tampered" }, { ts: "2026-12-06T11:00:00Z", channel: "private", outcome: "updated", sequence: 5 }]);
    expect(rulesCheck(h)[0]).toBe(true);
    log(h, [{ ts: "2026-12-06T10:00:00Z", channel: "baseline", outcome: "needs-newer-glassbox" }]);
    const [ok, , detail] = rulesCheck(h);
    expect(ok).toBe(true);
    expect(detail).toContain("need a newer Glassbox");
  });
});
