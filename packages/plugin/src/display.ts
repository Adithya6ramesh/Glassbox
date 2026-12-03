// Showing values taken from settings files (hostile text) in a terminal: secrets masked, control
// and bidi characters made visible (so nothing can repaint the screen or hide text), capped.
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
