// The real terminal prompt behind the second lock's typed code (human.ts asks up to 3 times).
// Found in Step 5 on a real Ubuntu terminal: the second try ended without reading a line, so a
// person got 2 tries, not 3. A new line reader per question dropped lines that had arrived
// together. These tests drive the prompt with a stream the way a terminal does.
import { PassThrough } from "node:stream";
import { describe, expect, it } from "vitest";
import { confirmHuman, type HumanCheckEnv } from "../src/human.js";
import { makePrompter } from "../src/prompt.js";

function streams() {
  const input = new PassThrough();
  const output = new PassThrough();
  output.resume(); // discard what is shown
  return { input, output };
}

const check = (over: Partial<HumanCheckEnv>): HumanCheckEnv => ({
  stdinIsTTY: true, stdoutIsTTY: true, env: {}, ancestors: () => [], write: () => {},
  prompt: async () => null, randomCode: () => "K7MQ2X", ...over,
});

describe("the terminal prompt", () => {
  it("three lines typed one after another are read as three answers", async () => {
    const { input, output } = streams();
    const p = makePrompter(input, output);
    const answers: (string | null)[] = [];
    for (const line of ["first", "second", "third"]) {
      const a = p.ask("> ");
      setImmediate(() => input.write(`${line}\n`));
      answers.push(await a);
    }
    p.close();
    expect(answers).toEqual(["first", "second", "third"]);
  });

  it("lines that arrive together (Enter pressed twice quickly, or a paste ending in a newline) aren't lost", async () => {
    const { input, output } = streams();
    const p = makePrompter(input, output);
    const first = p.ask("> ");
    input.write("\nWRONG1\nK7MQ2X\n");
    expect(await first).toBe("");
    expect(await p.ask("> ")).toBe("WRONG1");
    expect(await p.ask("> ")).toBe("K7MQ2X");
    p.close();
  });

  it("three wrong tries are allowed within the time limit; the third is read and refused, not cut short", async () => {
    const { input, output } = streams();
    const p = makePrompter(input, output, 2_000);
    let tries = 0;
    const prompt = async (text: string) => { tries++; const a = p.ask(text); setTimeout(() => input.write("WRONG\n"), 20); return a; };
    const r = await confirmHuman(check({ prompt, endPrompt: p.close }), "login");
    expect(tries).toBe(3);
    expect(r).toEqual({ ok: false, reason: "wrong-code" });
  });

  it("the right code on the third try passes", async () => {
    const { input, output } = streams();
    const p = makePrompter(input, output, 2_000);
    const typed = ["nope", "still no", "k7mq 2x"];
    const prompt = async (text: string) => { const a = p.ask(text); const t = typed.shift(); setTimeout(() => input.write(`${t}\n`), 20); return a; };
    expect(await confirmHuman(check({ prompt, endPrompt: p.close }), "login")).toEqual({ ok: true });
  });

  it("the right code typed ahead together with two wrong lines passes on the third try", async () => {
    const { input, output } = streams();
    const p = makePrompter(input, output, 2_000);
    input.write("A\nB\nK7MQ2X\n");
    expect(await confirmHuman(check({ prompt: p.ask, endPrompt: p.close }), "login")).toEqual({ ok: true });
  });

  it("no answer within the time limit is a refusal (null), not a hang", async () => {
    const { input, output } = streams();
    const p = makePrompter(input, output, 50);
    expect(await p.ask("> ")).toBeNull();
    p.close();
  });

  it("end of input is a refusal at once (null), not a 2-minute wait", async () => {
    const { input, output } = streams();
    const p = makePrompter(input, output);
    const a = p.ask("> ");
    input.end();
    expect(await a).toBeNull();
    expect(await p.ask("> ")).toBeNull();
  });

  it("Ctrl+C is a refusal at once, and the check ends", async () => {
    const { input, output } = streams();
    const p = makePrompter(input, output);
    let tries = 0;
    const prompt = async (text: string) => { tries++; const a = p.ask(text); setImmediate(() => input.write("\x03")); return a; };
    const r = await confirmHuman(check({ prompt, endPrompt: p.close }), "login");
    expect(tries).toBe(1);
    expect(r).toEqual({ ok: false, reason: "wrong-code" });
  });

  it("the terminal reader is released when the check is over, whatever the outcome (so Ctrl+C works again afterwards)", async () => {
    for (const lines of ["K7MQ2X\n", "A\nB\nC\n"]) {
      const { input, output } = streams();
      const p = makePrompter(input, output, 2_000);
      let released = 0;
      input.write(lines);
      await confirmHuman(check({ prompt: p.ask, endPrompt: () => { released++; p.close(); } }), "login");
      expect(released).toBe(1);
      expect(input.listenerCount("keypress")).toBe(0);
      expect(await p.ask("> ")).toBeNull(); // closed: nothing more is read
    }
  });

  it("read-only commands never touch the terminal: nothing listens on input until a question is asked", () => {
    const { input, output } = streams();
    makePrompter(input, output);
    expect(input.listenerCount("data") + input.listenerCount("keypress")).toBe(0);
  });
});
