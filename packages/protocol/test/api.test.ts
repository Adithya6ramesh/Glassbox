// Device pairing and device API shapes (plan §6.2, RFC 8628 style). Both the CLI and the server
// validate with these; unknown fields are dropped, and a token is never accepted where a code is.
import * as v from "valibot";
import { describe, expect, it } from "vitest";
import { DeviceToken, EngineVersionParam, PairPollRequest, PairPollResponse, PairStartRequest, PairStartResponse, RevokeResponse, RULES_MAX_BYTES, RULES_PATH, RulesQuery, ServerUrl } from "../src/index.js";

const ok = <T extends v.GenericSchema>(s: T, x: unknown) => v.safeParse(s, x).success;

describe("PairStartRequest", () => {
  it("accepts a device name, platform and plugin version; drops unknown fields", () => {
    const r = v.parse(PairStartRequest, { deviceName: "Laptop", platform: "win32", pluginVersion: "0.1.0", tenantId: "x" });
    expect(r).toEqual({ deviceName: "Laptop", platform: "win32", pluginVersion: "0.1.0" });
  });

  it("RT-PROTO-30: rejects control characters and overlong names (shown on the confirm screen)", () => {
    for (const deviceName of ["a\u001b[2Jb", "x\ny", "", "x".repeat(65), "\u202eevil"]) expect(ok(PairStartRequest, { deviceName, platform: "linux", pluginVersion: "0.1.0" }), JSON.stringify(deviceName)).toBe(false);
    expect(ok(PairStartRequest, { deviceName: "a", platform: "plan9", pluginVersion: "0.1.0" })).toBe(false);
  });
});

describe("PairStartResponse", () => {
  const good = { deviceCode: "a".repeat(43), userCode: "WDJB-MJHT", verificationUri: "https://glassbox.example/pair", expiresIn: 600, interval: 5 };
  it("accepts the RFC 8628 shape", () => {
    expect(ok(PairStartResponse, good)).toBe(true);
  });
  it("user codes use the unambiguous alphabet, XXXX-XXXX", () => {
    for (const userCode of ["WDJB-MJH0", "WDJBMJHT", "wdjb-mjht", "WDJB-MJHI", "WDJB-MJHT-"]) expect(ok(PairStartResponse, { ...good, userCode }), userCode).toBe(false);
  });
  it("RT-PROTO-31: the verification URL must be https (or http on loopback, for local testing)", () => {
    for (const u of ["http://glassbox.example/pair", "javascript:alert(1)", "file:///etc/passwd", "https://user:pw@glassbox.example/"]) expect(ok(PairStartResponse, { ...good, verificationUri: u }), u).toBe(false);
    expect(ok(PairStartResponse, { ...good, verificationUri: "http://127.0.0.1:8080/pair" })).toBe(true);
  });
  it("bounded timings", () => {
    expect(ok(PairStartResponse, { ...good, expiresIn: 0 })).toBe(false);
    expect(ok(PairStartResponse, { ...good, expiresIn: 7200 })).toBe(false);
    expect(ok(PairStartResponse, { ...good, interval: 0 })).toBe(false);
  });
});

describe("PairPollResponse", () => {
  it("approved carries the device token once, with the device id", () => {
    expect(ok(PairPollResponse, { status: "approved", deviceToken: `gbx_${"A".repeat(40)}`, deviceId: "00000000-0000-4000-8000-000000000001" })).toBe(true);
  });
  it("approved may name the account the device joined (shown to the user); an older server leaves it out", () => {
    const base = { status: "approved", deviceToken: `gbx_${"A".repeat(40)}`, deviceId: "d-1" };
    const p = v.parse(PairPollResponse, { ...base, accountName: "adithya6ramesh", tenantId: "x" });
    expect(p).toEqual({ ...base, accountName: "adithya6ramesh" }); // unknown fields still stripped
    expect(ok(PairPollResponse, base)).toBe(true);
    for (const accountName of ["", "x".repeat(201), 42]) expect(ok(PairPollResponse, { ...base, accountName }), String(accountName).slice(0, 10)).toBe(false);
  });
  it("the RFC 8628 errors", () => {
    for (const error of ["authorization_pending", "slow_down", "expired_token", "access_denied"]) expect(ok(PairPollResponse, { error }), error).toBe(true);
    expect(ok(PairPollResponse, { error: "something_else" })).toBe(false);
  });
  it("RT-PROTO-32: a token with whitespace, control characters or a huge size is refused", () => {
    for (const deviceToken of ["a b", "x\u0000y", "x".repeat(10_000), "short"]) expect(ok(DeviceToken, deviceToken), deviceToken.slice(0, 20)).toBe(false);
  });
  it("PairPollRequest takes the device code only", () => {
    expect(v.parse(PairPollRequest, { deviceCode: "a".repeat(43), userCode: "WDJB-MJHT" })).toEqual({ deviceCode: "a".repeat(43) });
  });
  it("RevokeResponse", () => {
    expect(ok(RevokeResponse, { revoked: true })).toBe(true);
  });
});

describe("ServerUrl (config.json `server`)", () => {
  it("https, or http on a loopback address only", () => {
    for (const u of ["https://glassbox.example", "https://glassbox.example:8443/", "http://127.0.0.1:3000", "http://localhost:3000", "http://[::1]:3000"]) expect(ok(ServerUrl, u), u).toBe(true);
  });
  it("RT-PROTO-33: no plain http to a real host, no credentials, query or fragment, no other schemes", () => {
    for (const u of ["http://glassbox.example", "http://127.0.0.1.evil.example", "http://localhost.evil.example", "https://u:p@glassbox.example", "https://glassbox.example/?x=1", "https://glassbox.example/#x", "ftp://x", "glassbox.example", "https://", "http://0.0.0.0:80"]) {
      expect(ok(ServerUrl, u), u).toBe(false);
    }
  });
});

describe("rules fetch request (GET /api/v1/rules)", () => {
  it("channel and a plain x.y.z engine version; nothing else is kept", () => {
    expect(RULES_PATH).toBe("/api/v1/rules");
    expect(RULES_MAX_BYTES).toBe(4 * 1024 * 1024);
    expect(v.parse(RulesQuery, { channel: "private", engine: "0.1.7", token: "x" })).toEqual({ channel: "private", engine: "0.1.7" });
  });

  it("RT-RF-P3: malformed engine versions and channels are refused (the server answers 400)", () => {
    for (const engine of ["", "0.1", "0.1.7-rc.1", "v0.1.7", "01.1.7", "0.1.7 ", "1234567.0.0", "0.1.7\n", "0..7"]) expect(ok(EngineVersionParam, engine), JSON.stringify(engine)).toBe(false);
    expect(ok(RulesQuery, { channel: "baseline;", engine: "0.1.7" })).toBe(false);
  });
});
