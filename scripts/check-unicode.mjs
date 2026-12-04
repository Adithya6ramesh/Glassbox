// Fails if a tracked text file contains invisible or direction-changing Unicode characters:
// format characters (Unicode category Cf: zero-width characters, bidi controls U+202A–U+202E
// and U+2066–U+2069, BOMs, tag characters, …), the line/paragraph separators U+2028/U+2029,
// and control characters other than tab, newline and carriage return (C0, DEL, C1).
// They can hide or reorder code in review ("Trojan Source"). Write them as escapes (\u202e)
// instead. Files that need them on purpose are listed, with a reason, in .unicode-allowlist.
//
//   node scripts/check-unicode.mjs            check every file git tracks
//   node scripts/check-unicode.mjs <files…>   check these files (the allow-list still applies)
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

// eslint-disable-next-line no-control-regex -- matching control characters is the point of this check
const BAD = /[\p{Cf}\u2028\u2029\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/u;
const BAD_ALL = new RegExp(BAD.source, "gu");
/** Not text: skipped. */
const BINARY = /\.(png|jpe?g|gif|ico|webp|woff2?|ttf|otf|pdf|zip|tgz|gz|br|wasm)$/i;

/** Every offending character in a text: 1-based line and column, and the code point. */
export function findInvisible(text) {
  const out = [];
  const lines = text.split("\n");
  lines.forEach((line, i) => {
    for (const m of line.matchAll(BAD_ALL)) {
      const cp = m[0].codePointAt(0);
      // A CR at the end of a line is a normal Windows line ending.
      if (cp === 0x0d) continue;
      out.push({ line: i + 1, column: [...line.slice(0, m.index)].length + 1, codePoint: `U+${cp.toString(16).toUpperCase().padStart(4, "0")}` });
    }
    // A CR in the middle of a line isn't a line ending.
    const cr = line.indexOf("\r");
    if (cr >= 0 && cr !== line.length - 1) out.push({ line: i + 1, column: [...line.slice(0, cr)].length + 1, codePoint: "U+000D" });
  });
  return out;
}

/** .unicode-allowlist: "<path>  # reason" per line; a reason is required. */
export function readAllowlist(file) {
  const allowed = new Map();
  if (!fs.existsSync(file)) return allowed;
  for (const raw of fs.readFileSync(file, "utf8").split("\n")) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) continue;
    const m = /^(\S+)\s+#\s*(\S.*)$/.exec(line);
    if (!m) throw new Error(`.unicode-allowlist: every entry needs a reason ("path  # why"): ${line}`);
    allowed.set(m[1], m[2]);
  }
  return allowed;
}

export function checkFiles(files, root, allowlist) {
  const problems = [];
  for (const f of files) {
    const rel = path.relative(root, path.resolve(root, f)).split(path.sep).join("/");
    if (BINARY.test(rel) || allowlist.has(rel)) continue;
    let buf;
    try { buf = fs.readFileSync(path.resolve(root, f)); } catch { continue; }
    if (buf.includes(0) && !/\.(md|ts|js|mjs|json|ya?ml|sql|txt|sh)$/i.test(rel)) continue; // an untyped binary file
    for (const p of findInvisible(buf.toString("utf8"))) problems.push({ file: rel, ...p });
  }
  return problems;
}

const isMain = process.argv[1] !== undefined && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) {
  const root = process.cwd();
  const files = process.argv.length > 2 ? process.argv.slice(2)
    : execFileSync("git", ["ls-files", "-z"], { encoding: "utf8" }).split("\0").filter(Boolean);
  const allowlist = readAllowlist(path.join(root, ".unicode-allowlist"));
  for (const a of allowlist.keys()) if (!files.includes(a) && process.argv.length <= 2) console.error(`note: .unicode-allowlist lists ${a}, which git doesn't track`);
  const problems = checkFiles(files, root, allowlist);
  for (const p of problems) console.error(`${p.file}:${p.line}:${p.column}: ${p.codePoint} (invisible or direction-changing character; write it as an escape)`);
  if (problems.length > 0) {
    console.error(`\n${problems.length} invisible or direction-changing character(s). Replace each with an escape such as \\u${problems[0].codePoint.slice(2).toLowerCase()}, or, for a fixture that needs it on purpose, add the file to .unicode-allowlist with a reason.`);
    process.exit(1);
  }
  console.log(`check-unicode: ${files.length} tracked files, none with invisible or direction-changing characters`);
}
