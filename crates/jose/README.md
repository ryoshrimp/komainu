# komainu-jose

A small JOSE implementation for [komainu](https://github.com/ryoshrimp/komainu), an embeddable
OAuth 2.0 authorization server. It exists so that komainu can issue and verify JWT access tokens
and OpenID Connect ID tokens. It is published on its own and usable without komainu, but its scope
is whatever komainu needs, not a general-purpose JOSE library.

Cryptography is done by RustCrypto (`rsa`, `p256`, `sha2`, `aes-gcm`); the only primitives written here are the Concat KDF and the AES Key Wrap (RFC 3394) of JWE, on top of `sha2` and `aes`.

## What it does

- Algorithms: RS256 and ES256
- Keys: generation (ES256, RSA 2048/3072/4096), PKCS#8 (PEM/DER) private keys, SPKI (PEM/DER)
  public keys, public-key JWK and JWK Set, RFC 7638 thumbprints and RFC 9278 JWK Thumbprint URIs
- Confirmation: the RFC 7800 `cnf` claim (`jwk`, `jkt` and `x5t#S256` members) as `Confirmation`
- JWS Compact Serialization: sign and verify
- `x5c`: `CertificateChain` reads X.509 certificates (DER or PEM) and `SignOptions::x5c` writes
  them into the JWS header (RFC 7515 §4.1.6), after checking that the first certificate holds the
  signing key's public key. The chain is only parsed, never validated (no signatures, validity
  periods or trust anchors). A token with `x5c` is larger, so raise `max_token_len` (default
  8192 bytes) when verifying one
- JWE Compact Serialization: encrypt and decrypt with `ECDH-ES`, `ECDH-ES+A128KW`,
  `ECDH-ES+A256KW` (P-256) or `RSA-OAEP-256`, and `A128GCM` or `A256GCM`. `zip=DEF` can be
  written, and is read only when `DecryptOptions::allowed_zip` allows it; `crit` is rejected
- JWT: encode and decode with `iss`, `aud` and `exp` required, `nbf` and `iat` checked when
  present, optional `typ` requirement. The current time is passed in by the caller

The algorithm is bound to the key, not to the token: a token is only verified with a key of the
algorithm named in its header, and `alg: none` is never accepted. Duplicate JSON keys, padded or
non-canonical base64url, and `crit` headers are rejected.

```rust
use komainu_jose::{SigningKey, jws::{self, SignOptions, VerifyOptions}};

fn main() -> Result<(), komainu_jose::JoseError> {
    let key = SigningKey::generate_es256()?;
    let token = jws::sign(b"hello", &key, &SignOptions::new())?;
    let verified = jws::verify(&token, &[key.verifying_key()], &VerifyOptions::new())?;
    assert_eq!(verified.payload, b"hello");
    Ok(())
}
```

## What it does not do

- JWE (encryption)
- Other algorithms: EdDSA, RS384/RS512, PS256 and friends, ES384/ES512, HS256 and friends
  (`alg: none` is never supported)
- JWS JSON Serialization, unencoded payloads (RFC 7797), nested JWTs
- Private keys as JWK
- Fetching or trusting keys named by `jku`, `x5u`, `jwk` or `x5c` headers (they are ignored when
  verifying)
- Key storage, rotation, `jwks_uri` endpoints, HTTP access of any kind
- Reading headers before verification

## X.509 (`x509`)

The `x509` module makes a PKCS#10 certificate signing request for an ES256 key
(`certificate_signing_request`) and checks a `CertificateChain` against `TrustAnchors` at a given time
(`validate_chain`): signatures (ECDSA with SHA-256, SHA-384 or SHA-512 by a P-256, P-384 or P-521
key, RSASSA-PKCS1-v1_5 by an RSA key of 2048 bits or more), names, validity, CA constraints and
critical extensions (the main points of RFC 5280 §6). `CertificateProfile::MdocDocumentSigner`
also checks the Document Signer profile of ISO/IEC 18013-5 Annex B.1.4. Revocation (CRL, OCSP) is
not checked and nothing does I/O. With the feature `test-util`, `x509::test_util::TestCa` issues test
certificates at run time; it is not for production use.

## Fuzzing

Fuzz targets (`jws_verify`, `jwt_decode`, `jwk_parse`) live in `fuzz/` and need nightly Rust and
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz):

```sh
cd crates/jose
cargo +nightly fuzz run jws_verify
```

## License

Licensed under either of Apache License 2.0 or MIT at your option.
