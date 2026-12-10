// Reading typed lines from the terminal, for the second lock's code (human.ts asks up to 3 times).
//
// One line reader for the whole confirmation, with a queue: lines that arrive together (Enter
// pressed twice quickly, a paste ending in a newline) are each kept for the next question. A new
// reader per question lost them: closing a reader drops what it had already read, so the next
// question waited for a line that had come and gone (found in Step 5 on a real Ubuntu terminal).
// End of input and Ctrl+C are a refusal at once. `close()` must be called when the check is over:
// an open reader keeps the terminal in its own mode and would swallow Ctrl+C later (for example
// during `glassbox login`'s "Waiting…").
import readline from "node:readline";
import type { Readable, Writable } from "node:stream";

export const PROMPT_TIMEOUT_MS = 120_000;

export interface Prompter {
  /** Show `text`, resolve with the next typed line; null on end of input, Ctrl+C, close() or the time limit. */
  ask(text: string): Promise<string | null>;
  close(): void;
}

export function makePrompter(input: Readable, output: Writable, timeoutMs = PROMPT_TIMEOUT_MS): Prompter {
  let rl: readline.Interface | null = null;
  let ended = false;
  const queued: string[] = [];
  let waiting: ((line: string | null) => void) | null = null;

  const settle = (line: string | null) => {
    const w = waiting;
    waiting = null;
    w?.(line);
  };
  const close = () => {
    ended = true;
    const r = rl;
    rl = null;
    r?.close();
    settle(null);
  };
  const open = (): readline.Interface | null => {
    if (rl || ended) return rl;
    rl = readline.createInterface({ input, output, terminal: true });
    rl.on("line", (line) => { if (waiting) settle(line); else queued.push(line); });
    rl.on("close", () => { ended = true; rl = null; settle(null); });
    rl.on("SIGINT", close); // Ctrl+C: a refusal, and the reader is gone
    return rl;
  };

  return {
    ask(text: string): Promise<string | null> {
      const r = open();
      if (r) { r.setPrompt(text); r.prompt(); } else output.write(text);
      if (queued.length > 0) {
        const line = queued.shift() as string;
        output.write("\n"); // the reader already showed the line as it arrived
        return Promise.resolve(line);
      }
      if (ended) return Promise.resolve(null);
      return new Promise((resolve) => {
        const timer = setTimeout(() => { if (waiting === done) settle(null); }, timeoutMs);
        const done = (line: string | null) => { clearTimeout(timer); resolve(line); };
        waiting = done;
      });
    },
    close,
  };
}
