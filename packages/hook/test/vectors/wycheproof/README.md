# Wycheproof Ed25519 test vectors (third-party test data)

`ed25519_test.json` is an unmodified copy of `testvectors_v1/ed25519_test.json` from Project
Wycheproof (https://github.com/C2SP/wycheproof), commit
`c0cfeee0654850a5f407628a00381e6e685227cd` (2026-11-29).

- SHA-256: `ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3`
  (checked by `../../ed25519-native.test.ts`, so a changed copy fails the tests).
- License: Apache License 2.0, the same license as this repository (see `LICENSE` at the
  repository root). Copyright the Project Wycheproof authors.
- Inert data: the tests only parse it as JSON and pass its hex strings to the two Ed25519 checks.
  Nothing in it is run.

To update: download the file at a newer commit, then update the commit and SHA-256 here and in
the test.
