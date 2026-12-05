# Test fixtures

Test-only keys and certificates, copied from `crates/jose/tests/fixtures/`; see the READMEs there
for how they were made. Never use them elsewhere.

- `es256.pem`, `es256b.pem`: two different P-256 private keys (PKCS#8)
- `rsa2048.pem`: an RSA 2048 private key, for the "unsupported key" tests
- `x5c/es256.crt.pem` (leaf of `es256.pem`, issued by `x5c/ca.crt.pem`), `x5c/es256b.crt.pem`
  (self-signed, `es256b.pem`), `x5c/ca.crt.pem`: certificates for the `x5chain` tests
