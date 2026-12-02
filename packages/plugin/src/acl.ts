// Owner-only permissions for ~/.glassbox (plan §2.1, §2.3; Q8: warn and fix, never refuse to run).
//   POSIX: folders 0700, files 0600 (links are never followed or changed).
//   Windows: an ACL that grants only the current user's SID full control, with inheritance removed
//   (`icacls <dir> /inheritance:r /grant:r *<SID>:(OI)(CI)F`, then children reset to inherit it).
//   The SID, not the user name, so it works on localized Windows and for domain users.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const sys32 = () => path.join(process.env["SystemRoot"] ?? "C:\\Windows", "System32");
const run = (exe: string, args: string[]) => execFileSync(exe, args, { encoding: "utf8", timeout: 60_000, windowsHide: true, maxBuffer: 16 * 1024 * 1024 });

/** The current user's SID (Windows). */
export function currentUserSid(): string {
  const out = run(path.join(sys32(), "whoami.exe"), ["/user", "/fo", "csv", "/nh"]);
  const m = /"(S-1-[0-9-]+)"/.exec(out);
  if (!m) throw new Error("could not read the current user's SID");
  return m[1] as string;
}

export interface AclReport { ownerOnly: boolean; problems: string[] }

/** Check a folder: owner-only? (POSIX modes; Windows: protected ACL with only the user's SID.) */
export function checkOwnerOnly(dir: string, platform: NodeJS.Platform = process.platform): AclReport {
  if (platform !== "win32") {
    const problems: string[] = [];
    const walk = (p: string, depth: number) => {
      let st: fs.Stats;
      try { st = fs.lstatSync(p); } catch { return; }
      if (st.isSymbolicLink()) { problems.push(`${p} is a link`); return; }
      if (typeof process.getuid === "function" && st.uid !== process.getuid()) problems.push(`${p} belongs to another user`);
      if ((st.mode & 0o077) !== 0) problems.push(`${p} can be read or written by others (mode ${(st.mode & 0o777).toString(8)})`);
      if (st.isDirectory() && depth < 8) for (const n of fs.readdirSync(p)) walk(path.join(p, n), depth + 1);
    };
    walk(dir, 0);
    return { ownerOnly: problems.length === 0, problems };
  }
  const sid = currentUserSid();
  const ps = path.join(sys32(), "WindowsPowerShell", "v1.0", "powershell.exe");
  const script = "$a = Get-Acl -LiteralPath $env:GBX_ACL_PATH; $s = $a.Access | ForEach-Object { try { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { [string]$_.IdentityReference } }; [string]$a.AreAccessRulesProtected + '|' + (($s | Sort-Object -Unique) -join ',')";
  const out = execFileSync(ps, ["-NoProfile", "-NonInteractive", "-Command", script], { encoding: "utf8", timeout: 60_000, windowsHide: true, env: { ...process.env, GBX_ACL_PATH: dir } }).trim();
  const [prot, sids] = out.split("|");
  const list = (sids ?? "").split(",").filter(Boolean);
  const problems: string[] = [];
  if (prot !== "True") problems.push(`${dir} inherits permissions from its parent folder`);
  for (const s of list) if (s !== sid) problems.push(`${dir} also grants access to ${s}`);
  if (list.length === 0) problems.push(`${dir} has no access entry for you`);
  return { ownerOnly: problems.length === 0, problems };
}

/** Make a folder (and what's in it) owner-only. Returns what was changed. */
export function makeOwnerOnly(dir: string, platform: NodeJS.Platform = process.platform): string[] {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (platform !== "win32") {
    const fixed: string[] = [];
    const walk = (p: string, depth: number) => {
      let st: fs.Stats;
      try { st = fs.lstatSync(p); } catch { return; }
      if (st.isSymbolicLink() || (typeof process.getuid === "function" && st.uid !== process.getuid())) return; // never through a link or someone else's file
      const want = st.isDirectory() ? 0o700 : 0o600;
      if ((st.mode & 0o777) !== want) { fs.chmodSync(p, want); fixed.push(p); }
      if (st.isDirectory() && depth < 8) for (const n of fs.readdirSync(p)) walk(path.join(p, n), depth + 1);
    };
    walk(dir, 0);
    return fixed;
  }
  const sid = currentUserSid();
  const icacls = path.join(sys32(), "icacls.exe");
  run(icacls, [dir, "/inheritance:r", "/grant:r", `*${sid}:(OI)(CI)F`, "/q"]);
  // Remove every other explicit entry on the folder itself.
  const others = checkOwnerOnly(dir, platform).problems.map((p) => /grants access to (\S+)$/.exec(p)?.[1]).filter((x): x is string => Boolean(x));
  for (const o of others) run(icacls, [dir, "/remove:g", o.startsWith("S-1-") ? `*${o}` : o, "/q"]);
  if (fs.readdirSync(dir).length > 0) run(icacls, [path.join(dir, "*"), "/reset", "/t", "/c", "/q"]);
  return [dir];
}
