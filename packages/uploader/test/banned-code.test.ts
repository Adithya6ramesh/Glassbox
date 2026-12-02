// Lint bans for the uploader: network only through fetch, child processes only in kick.ts.
import { ESLint } from "eslint";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const eslint = new ESLint({ cwd: fileURLToPath(new URL("../../../", import.meta.url)) });
const errorsFor = async (code: string, filePath: string) => {
  const [r] = await eslint.lintText(code, { filePath });
  return (r?.messages ?? []).filter((m) => m.severity === 2).map((m) => m.ruleId ?? "fatal");
};
const FILE = "packages/uploader/src/__probe__.ts";

describe("uploader source (RT-UPL-12)", () => {
  it.each([
    ["node:net", `import net from "node:net"; export const x = net;`],
    ["node:https", `import https from "node:https"; export const x = https;`],
    ["node:http", `import { request } from "node:http"; export const x = request;`],
    ["node:tls", `import tls from "node:tls"; export const x = tls;`],
    ["child_process outside kick.ts", `import { spawn } from "node:child_process"; export const x = spawn;`],
    ["WebSocket", `export const x = () => new WebSocket("wss://x.invalid");`],
    ["dynamic import", `export const x = () => import("node:net");`],
    ["eval", `export const x = (s: string) => eval(s);`],
  ])("%s is rejected", async (_n, code) => {
    expect((await errorsFor(code, FILE)).length).toBeGreaterThan(0);
  });

  it("an inline eslint-disable doesn't switch the ban off", async () => {
    expect((await errorsFor(`/* eslint-disable */\nimport net from "node:net";\nexport const x = net;`, FILE)).length).toBeGreaterThan(0);
  });

  it("fetch is allowed; child_process is allowed in kick.ts only", async () => {
    expect(await errorsFor(`export const x = () => fetch("https://x.invalid");`, FILE)).toEqual([]);
    expect(await errorsFor(`import { spawn } from "node:child_process";\nexport const x = spawn;`, "packages/uploader/src/kick.ts")).toEqual([]);
    expect((await errorsFor(`import net from "node:net";\nexport const x = net;`, "packages/uploader/src/kick.ts")).length).toBeGreaterThan(0);
  });
});
