// `glassbox-uploader kick`: registered as a Claude Code hook (SessionStart, Stop, SessionEnd), so
// Claude Code starts the uploader and the hook itself never starts a process. It starts a
// detached uploader only when the device is logged in and no live uploader holds the lock, and
// returns at once. The token is never passed on the command line or in the environment.
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { LOCK_STALE_MS } from "./upload.js";

export type KickResult = "started" | "running" | "not-logged-in" | "revoked" | "failed";

export interface KickEnv {
  glassboxHome: string;
  /** Absolute path of the uploader entry script (main.js / the bundle). */
  script: string;
  /** Home folder passed on to the uploader (--home), when it isn't the default. */
  homeArg?: string | undefined;
  now?: () => number;
  /** Tests: record instead of starting a process. */
  spawnFn?: (cmd: string, args: string[], opts: { detached: boolean; stdio: "ignore"; windowsHide: boolean }) => { unref(): void };
}

export function kick(env: KickEnv): KickResult {
  const now = env.now ?? (() => Date.now());
  try {
    const key = fs.lstatSync(path.join(env.glassboxHome, "device.key"), { throwIfNoEntry: false });
    if (!key?.isFile()) return "not-logged-in";
    if (fs.lstatSync(path.join(env.glassboxHome, "revoked.json"), { throwIfNoEntry: false })) return "revoked";
    const lock = fs.lstatSync(path.join(env.glassboxHome, "uploader.lock"), { throwIfNoEntry: false });
    if (lock && now() - lock.mtimeMs <= LOCK_STALE_MS) return "running";
    const args = [env.script, "run", ...(env.homeArg ? ["--home", env.homeArg] : [])];
    const opts = { detached: true, stdio: "ignore" as const, windowsHide: true };
    const child = env.spawnFn ? env.spawnFn(process.execPath, args, opts) : spawn(process.execPath, args, opts);
    child.unref();
    return "started";
  } catch {
    return "failed";
  }
}
