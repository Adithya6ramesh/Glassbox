// Ed25519 signature checks with Node's built-in crypto (OpenSSL), for saved rulesets. The engine's
// own check (@noble/curves, strict RFC 8032) gives the same answers, but costs about 40 ms on its
// first use in a fresh process, and every hook call is a fresh process; this one costs under 1 ms.
// Parity with the engine's check is tested (test/ed25519-native.test.ts), including tampered,
// malformed, non-canonical and small-order signatures and keys. It never decides which keys are
// trusted: the engine passes only the trusted key it is checking.
import crypto from "node:crypto";

export function nativeEd25519Verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
  if (signature.length !== 64 || publicKey.length !== 32) return false;
  try {
    const key = crypto.createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(publicKey).toString("base64url") }, format: "jwk" });
    return crypto.verify(null, message, key, signature);
  } catch {
    return false;
  }
}
