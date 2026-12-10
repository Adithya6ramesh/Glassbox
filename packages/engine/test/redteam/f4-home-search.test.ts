// Red team, Phase 2 Step 5, finding F-4: searches that start in the home folder. The home folder
// holds ~/.glassbox/device.key, so every search from there used to be denied, even `**/node.txt`.
// Now a search is allowed when its pattern can't name a key file; anything that could list or
// open the key stays denied in every mode, on Linux/macOS and Windows paths.
import { describe, expect, it } from "vitest";
import { acrossModes, builtin, ctx, ruleIds, winCtx } from "../helpers.js";

const denied = ["deny", "deny", "deny"];
const allowed = ["allow", "allow", "allow"];
const home = ctx({ cwd: "/home/u" });
const winHome = winCtx({ cwd: "C:\\Users\\u" });

const glob = (args: Record<string, string>, c = home) => acrossModes((m) => builtin("Glob", args, m), c);
const grep = (args: Record<string, string>, c = home) => acrossModes((m) => builtin("Grep", args, m), c);

describe("F-4: name searches from the home folder", () => {
  it("a search that can't match a key file is allowed (the case the owner hit)", () => {
    expect(glob({ pattern: "**/node.txt" })).toEqual(allowed);
    expect(glob({ pattern: "**/node.txt", path: "/home/u" })).toEqual(allowed);
    expect(glob({ pattern: "Documents/**/*.txt" })).toEqual(allowed);
    expect(glob({ pattern: "**/*.{ts,tsx}x" })).toEqual(allowed);
    expect(glob({ pattern: "**\\node.txt" }, winHome)).toEqual(allowed);
  });

  it("RT-F4-1: wildcards that could match device.key stay denied", () => {
    for (const pattern of ["**/*", "**", "*", "**/*.key", "**/device.*", "**/*.k?y", "**/*.ke*", "**/*y", "**/*.{txt,key}", "**/device.key", "**/.glassbox/*"]) {
      expect(glob({ pattern }), pattern).toEqual(denied);
    }
  });

  it("RT-F4-2: disguised names stay denied ([d]evice.key, braces, extglob, upper case on Windows)", () => {
    for (const pattern of ["**/[d]evice.key", "**/{x,device.key}", "**/@(device).key", "**/+(d)evice.key", "**/device.KEY", "**/*.KEY"]) {
      expect(glob({ pattern }), pattern).toEqual(denied);
    }
    for (const pattern of ["**\\DEVICE.KEY", "**/Device.Key", "**\\*.Key"]) {
      expect(glob({ pattern }, winHome), pattern).toEqual(denied);
    }
  });

  it("RT-F4-3: lists, negation and parent-folder tricks stay denied", () => {
    for (const pattern of ["*.txt,*.key", "*.txt *.key", "*.key,*.txt", "*.key *.txt", "device.key,node.txt", "node.txt device.key", "!node.txt", "!*.txt", "**/x/../device.key", "**/node.txt/..", "**/", "**/*.txt\t*.key"]) {
      expect(glob({ pattern }), JSON.stringify(pattern)).toEqual(denied);
    }
  });

  it("RT-F4-4: an absolute pattern can't escape through the path argument", () => {
    expect(glob({ pattern: "/home/u/**/*", path: "/home/u/proj" })).toEqual(denied);
    expect(glob({ pattern: "/home/u/**/node.txt", path: "/home/u/proj" })).toEqual(allowed);
    expect(glob({ pattern: "C:\\Users\\u\\**\\*", path: "C:\\Users\\u\\proj" }, winHome)).toEqual(denied);
    expect(glob({ pattern: "/**/*.key", path: "/home/u/proj" })).toEqual(denied);
  });

  it("RT-F4-5: other protected secret files: an exact-name match stays denied", () => {
    const c = ctx({ cwd: "/home/u", glassboxSecretPaths: ["/home/u/.config/gbx/token"] });
    expect(glob({ pattern: "**/token" }, c)).toEqual(denied);
    expect(glob({ pattern: "**/tok*" }, c)).toEqual(denied);
    expect(glob({ pattern: "**/*en" }, c)).toEqual(denied);
    expect(glob({ pattern: "**/node.txt" }, c)).toEqual(allowed);
  });
});

describe("F-4: content searches from the home folder", () => {
  it("RT-F4-6: no file filter → denied in every mode (it would open the key)", () => {
    expect(grep({ pattern: "x" })).toEqual(denied);
    expect(grep({ pattern: "x", path: "/home/u" })).toEqual(denied);
    expect(grep({ pattern: "x", path: "/" })).toEqual(denied);
    expect(grep({ pattern: "x", path: "C:\\Users\\u" }, winHome)).toEqual(denied);
    expect(grep({ pattern: "x", path: "/home/u", type: "js" })).toEqual(denied);
  });

  it("RT-F4-7: a filter that could match the key → denied; ripgrep matches names anywhere below the folder", () => {
    for (const g of ["*", "*.key", "device.key", "*.{txt,key}", "!*.txt", "*.txt,*.key", "*.key,*.txt", "device.key node.txt", "**/device.k*"]) {
      expect(grep({ pattern: "x", path: "/home/u", glob: g }), g).toEqual(denied);
    }
  });

  it("a filter that can't match the key is allowed", () => {
    expect(grep({ pattern: "hello", path: "/home/u", glob: "*.txt" })).toEqual(allowed);
    expect(grep({ pattern: "hello", glob: "**/node.txt" })).toEqual(allowed);
    expect(grep({ pattern: "hello", path: "C:\\Users\\u", glob: "*.md" }, winHome)).toEqual(allowed);
  });

  it("RT-F4-8: the key folder itself and the key file stay denied, whatever the filter", () => {
    expect(grep({ pattern: "x", path: "/home/u/.glassbox", glob: "*.txt" })).toEqual(denied);
    expect(grep({ pattern: "x", path: "/home/u/.glassbox/device.key" })).toEqual(denied);
    expect(grep({ pattern: "x", path: "/home/u/.glassbox/device.key", glob: "*.txt" })).toEqual(denied);
    expect(ruleIds(builtin("Grep", { pattern: "x", path: "/home/u" }, home))).toContain("CP-SELF-002");
  });

  it("searches inside a project are unchanged", () => {
    expect(grep({ pattern: "TODO", path: "/home/u/proj/src" })).toEqual(allowed);
    expect(glob({ pattern: "**/*" }, ctx())).toEqual(allowed);
  });
});
