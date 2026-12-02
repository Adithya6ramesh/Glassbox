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

/** The current user's name as Windows prints it in ACLs ("DOMAIN\user"). */
export function currentUserName(): string {
  const out = run(path.join(sys32(), "whoami.exe"), ["/user", "/fo", "csv", "/nh"]);
  const m = /^"([^"]+)"/.exec(out.trim());
  if (!m) throw new Error("could not read the current user's name");
  return m[1] as string;
}

/** The entries of `icacls <dir>`, or null if the output isn't in the expected form. */
export function icaclsEntries(dir: string, out?: string): { name: string; flags: string }[] | null {
  const text = out ?? run(path.join(sys32(), "icacls.exe"), [dir]);
  const lines = text.split(String.fromCharCode(10)).map((l) => l.replace(/\r$/, ""));
  const entries: { name: string; flags: string }[] = [];
  for (let i = 0; i < lines.length; i++) {
    let t = lines[i] as string;
    if (i === 0) {
      if (!t.toLowerCase().startsWith(dir.toLowerCase())) return null;
      t = t.slice(dir.length);
    }
    t = t.trim();
    if (t === "") break;
    const k = t.lastIndexOf(":(");
    if (k <= 0) return i === 0 ? null : entries;
    entries.push({ name: t.slice(0, k).trim(), flags: t.slice(k + 1) });
  }
  return entries.length > 0 ? entries : null;
}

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
  // icacls lists "<path> <name>:(flags)" then one entry per indented line; "(I)" marks an
  // inherited entry. Names are compared with whoami's (same localization), without regard to case.
  const user = currentUserName().toLowerCase();
  const entries = icaclsEntries(dir);
  if (entries === null) return { ownerOnly: false, problems: [`${dir} permissions couldn't be read`] };
  const problems: string[] = [];
  if (entries.some((e) => e.flags.includes("(I)"))) problems.push(`${dir} inherits permissions from its parent folder`);
  for (const e of entries) if (e.name.toLowerCase() !== user) problems.push(`${dir} also grants access to ${e.name}`);
  if (!entries.some((e) => e.name.toLowerCase() === user)) problems.push(`${dir} has no access entry for you`);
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
  const user = currentUserName().toLowerCase();
  for (const e of icaclsEntries(dir) ?? []) if (e.name.toLowerCase() !== user) run(icacls, [dir, "/remove:g", e.name.startsWith("*") ? e.name : e.name, "/q"]);
  if (fs.readdirSync(dir).length > 0) run(icacls, [path.join(dir, "*"), "/reset", "/t", "/c", "/q"]);
  return [dir];
}
