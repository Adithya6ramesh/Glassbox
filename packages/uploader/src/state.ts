// Safe access to ~/.glassbox for the uploader: nothing is trusted unless it is a regular file (or
// real folder) owned by this user, and nothing is written through a link.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const myUid = (): number | null => (typeof process.getuid === "function" ? process.getuid() : null);

export class UnsafeState extends Error {
  constructor(what: string) {
    super(`unsafe state: ${what}`);
  }
}

/** "missing" | "ok" for a file or folder; throws UnsafeState for a link or another user's entry. */
export function check(p: string, kind: "file" | "dir"): "missing" | "ok" {
  let st: fs.Stats;
  try {
    st = fs.lstatSync(p);
  } catch {
    return "missing";
  }
  const uid = myUid();
  if (st.isSymbolicLink() || (uid !== null && st.uid !== uid) || (kind === "file" ? !st.isFile() : !st.isDirectory())) throw new UnsafeState(path.basename(p));
  return "ok";
}

export function ensureDir(dir: string): void {
  if (check(dir, "dir") === "missing") fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
}

/** A small text file, or null if missing. Links and other users' files throw. */
export function readText(file: string, max = 1024 * 1024): string | null {
  if (check(file, "file") === "missing") return null;
  const st = fs.statSync(file);
  if (st.size > max) throw new UnsafeState(`${path.basename(file)} too large`);
  return fs.readFileSync(file, "utf8");
}

export function readJson(file: string, max?: number): unknown {
  const t = readText(file, max);
  if (t === null) return undefined;
  try {
    return JSON.parse(t) as unknown;
  } catch {
    return undefined;
  }
}

/** Write whole (temp file, then rename), owner-only. Never through a link. */
export function writeAtomic(file: string, text: string): void {
  ensureDir(path.dirname(file));
  check(file, "file");
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  fs.writeFileSync(tmp, text, { flag: "wx", mode: 0o600 });
  try {
    fs.renameSync(tmp, file);
  } catch (e) {
    fs.rmSync(tmp, { force: true });
    throw e;
  }
}

export function removeFile(file: string): void {
  if (check(file, "file") === "ok") fs.unlinkSync(file);
}

/** One line in logs/uploader.log (rotated at 1 MiB). Callers pass no content and never the token. */
export function log(home: string, entry: Record<string, unknown>): void {
  try {
    const dir = path.join(home, "logs");
    ensureDir(dir);
    const file = path.join(dir, "uploader.log");
    if (check(file, "file") === "ok" && fs.statSync(file).size >= 1024 * 1024) {
      fs.rmSync(path.join(dir, "uploader.log.1"), { force: true });
      fs.renameSync(file, path.join(dir, "uploader.log.1"));
    }
    fs.appendFileSync(file, JSON.stringify({ ts: new Date(Date.now()).toISOString(), ...entry }) + "\n", { mode: 0o600 });
  } catch {
    // a log line is never worth failing an upload
  }
}
