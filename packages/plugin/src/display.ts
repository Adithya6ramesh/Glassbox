// Showing values taken from settings files (hostile text) in a terminal: secrets masked, control
// and bidi characters made visible (so nothing can repaint the screen or hide text), capped.
import path from "node:path";
import { redact } from "@glassbox-ai/engine";

const UNSAFE = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]/g;

export function shown(value: unknown, max = 160): string {
  let text = typeof value === "string" ? value : (JSON.stringify(value) ?? String(value));
  try {
    const r = redact(text);
    if (typeof r.value === "string") text = r.value;
  } catch {
    text = "[hidden]";
  }
  text = text.replace(UNSAFE, (c) => `\\u{${c.charCodeAt(0).toString(16)}}`);
  return text.length <= max ? text : `${text.slice(0, max - 1)}…`;
}

/**
 * A file name for messages, never the full path: inside the project → "./…", inside the home
 * folder → "~/…", anywhere else → "…/<name>". Forward slashes, escaped.
 */
export function shortPath(file: string, homeDir: string, projectRoot: string, caseInsensitive = process.platform !== "linux"): string {
  const norm = (p: string) => { const r = path.resolve(p); return caseInsensitive ? r.toLowerCase() : r; };
  const f = norm(file);
  const under = (dir: string) => { const d = norm(dir); return f === d || f.startsWith(d.endsWith(path.sep) ? d : d + path.sep); };
  const rel = (dir: string) => path.relative(path.resolve(dir), path.resolve(file)).split(path.sep).join("/");
  if (under(projectRoot) && norm(projectRoot) !== norm(homeDir)) return shown(`./${rel(projectRoot)}`, 200);
  if (under(homeDir)) return shown(`~/${rel(homeDir)}`, 200);
  return shown(`…/${path.basename(file)}`, 200);
}
