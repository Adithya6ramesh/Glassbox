#!/usr/bin/env node
// glassbox-uploader kick [--home <dir>]   (a Claude Code hook: start the uploader if needed; always exit 0, no output)
// glassbox-uploader run  [--home <dir>]   (the detached uploader itself)
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { kick } from "./kick.js";
import { runUploader } from "./upload.js";

const argv = process.argv.slice(2);
const mode = argv[0];
const next = argv[argv.indexOf("--home") + 1];
const homeArg = argv.includes("--home") && next !== undefined && !next.startsWith("--") ? next : undefined;
const glassboxHome = path.join(homeArg ?? os.homedir(), ".glassbox");

if (mode === "kick") {
  // Claude Code writes the hook payload to stdin: drain it (bounded) so it never blocks, then exit.
  process.stdin.on("error", () => undefined);
  process.stdin.resume();
  try {
    kick({ glassboxHome, script: fileURLToPath(import.meta.url), homeArg });
  } catch {
    // never fail Claude Code
  }
  setTimeout(() => process.exit(0), 50).unref();
  process.stdin.on("end", () => process.exit(0));
} else if (mode === "run") {
  runUploader({ glassboxHome }).then(() => process.exit(0), () => process.exit(0));
} else {
  process.exit(0);
}
