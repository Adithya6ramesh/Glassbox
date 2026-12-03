// Owner-only permissions for ~/.glassbox, against the real OS (icacls / Get-Acl on Windows, modes on POSIX).
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { checkOwnerOnly, currentUserName, currentUserSid, icaclsEntries, makeOwnerOnly } from "../src/acl.js";

const win = process.platform === "win32";
const fresh = () => {
  const d = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "gbx-acl-")), ".glassbox");
  fs.mkdirSync(path.join(d, "spool"), { recursive: true });
  fs.writeFileSync(path.join(d, "device.key"), "x");
  return d;
};

describe("owner-only permissions", () => {
  it("RT-CLI-17: a freshly created folder isn't owner-only until fixed; after the fix it is, and the fix is idempotent", () => {
    const d = fresh();
    if (!win) { fs.chmodSync(d, 0o755); fs.chmodSync(path.join(d, "device.key"), 0o644); }
    expect(checkOwnerOnly(d).ownerOnly).toBe(false); // Windows: it inherits from the temp folder
    makeOwnerOnly(d);
    const r = checkOwnerOnly(d);
    expect(r.problems).toEqual([]);
    expect(r.ownerOnly).toBe(true);
    makeOwnerOnly(d);
    expect(checkOwnerOnly(d).ownerOnly).toBe(true);
  }, 120_000);

  it.runIf(win)("RT-CLI-18 (Windows): an extra grant (Everyone) is reported, and removed by the fix", () => {
    const d = fresh();
    makeOwnerOnly(d);
    execFileSync(path.join(process.env["SystemRoot"] ?? "C:\\Windows", "System32", "icacls.exe"), [d, "/grant", "*S-1-1-0:(OI)(CI)R", "/q"]);
    const bad = checkOwnerOnly(d);
    expect(bad.ownerOnly).toBe(false);
    expect(bad.problems.join(" ")).toMatch(/Everyone|S-1-1-0/);
    makeOwnerOnly(d);
    expect(checkOwnerOnly(d).ownerOnly).toBe(true);
  }, 120_000);

  it.runIf(win)("the SID and the name are read for the current user", () => {
    expect(currentUserSid()).toMatch(/^S-1-5-/);
    expect(currentUserName().length).toBeGreaterThan(0);
  });

  it("icacls output is parsed strictly: unexpected output means 'couldn't be read', never 'owner-only'", () => {
    const W = path.win32;
    const NL = String.fromCharCode(13, 10);
    const dir = W.join("C:", "Users", "u", ".glassbox");
    const me = W.join("HOST", "u");
    const sys = W.join("NT AUTHORITY", "SYSTEM");
    const good = [`${dir} ${me}:(OI)(CI)(F)`, "", "Successfully processed 1 files; Failed processing 0 files"].join(NL);
    expect(icaclsEntries(dir, good)).toEqual([{ name: me, flags: "(OI)(CI)(F)" }]);
    const inherited = [`${dir} ${sys}:(I)(OI)(CI)(F)`, `      ${me}:(I)(OI)(CI)(F)`, ""].join(NL);
    expect(icaclsEntries(dir, inherited)?.map((e) => e.name)).toEqual([sys, me]);
    for (const junk of ["", "Access is denied.", `${W.join("C:", "other")} ${me}:(F)`]) expect(icaclsEntries(dir, junk), junk).toBeNull();
  });

  it.runIf(!win)("RT-CLI-19 (POSIX): a link inside ~/.glassbox is reported and never followed or chmod-ed", () => {
    const d = fresh();
    const outside = path.join(path.dirname(d), "outside.txt");
    fs.writeFileSync(outside, "x");
    fs.chmodSync(outside, 0o644);
    fs.symlinkSync(outside, path.join(d, "link"));
    makeOwnerOnly(d);
    expect((fs.statSync(outside).mode & 0o777).toString(8)).toBe("644");
    expect(checkOwnerOnly(d).problems.join(" ")).toMatch(/is a link/);
  });
});
