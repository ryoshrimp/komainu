# komainu-sd-jwt

SD-JWT ([RFC 9901](https://www.rfc-editor.org/rfc/rfc9901), Selective Disclosure for JSON Web
Tokens) issuance for [komainu](https://github.com/ryoshrimp/komainu), an embeddable OAuth 2.0
authorization server. It is published on its own and usable without komainu. It is the base for
verifiable credential issuance (SD-JWT VC, OpenID4VCI), which is not built yet.

You pass the claims as JSON and the places to hide as JSON Pointers (RFC 6901). The crate makes the
Disclosures, replaces the values with digests, adds decoy digests, and returns the payload to sign.
Signing is done with a `komainu-jose` key, or elsewhere (for example by a key service) with the JWS
attached afterwards.

## What it does

- Selective disclosure of object properties and array elements, including nested and recursive
  Disclosures (RFC 9901 section 4.2.6)
- Decoy digests in every object that has `_sd` (1 to 3 by default; configurable)
- The Holder's public key as `cnf` (RFC 7800)
- Salts from the OS CSPRNG (128 bits); `sha-256` as `_sd_alg`
- Signing with a `komainu-jose` `SigningKey` (RS256, ES256), or attaching a JWS made elsewhere
- Compact Serialization: `<JWS>~<Disclosure>~...~<Disclosure>~`

```rust
use komainu_jose::{SigningKey, jws::{self, SignOptions, VerifyOptions}};
use komainu_sd_jwt::SdJwtBuilder;
use serde_json::json;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let issuer_key = SigningKey::generate_es256()?;

    let unsigned = SdJwtBuilder::new(json!({
        "iss": "https://issuer.example",
        "given_name": "Alice",
        "family_name": "Möbius",
        "nationalities": ["DE", "FR"],
    }))
    .disclosable("/family_name")
    .disclosable("/nationalities/1")
    .build()?;

    let sd_jwt = unsigned.sign(&issuer_key, &SignOptions::new().typ("example+sd-jwt"))?;
    // Send this to the Holder.
    let compact = sd_jwt.to_compact_string();
    assert!(compact.ends_with('~'));

    // The Issuer-signed JWT is an ordinary JWS.
    let verified = jws::verify(
        sd_jwt.issuer_signed_jwt(),
        &[issuer_key.verifying_key()],
        &VerifyOptions::new(),
    )?;
    assert!(!String::from_utf8(verified.payload)?.contains("Möbius"));
    assert_eq!(sd_jwt.disclosures().len(), 2);
    Ok(())
}
```

To sign elsewhere, sign `unsigned.payload()` as a JWS and pass the result to
`UnsignedSdJwt::attach`.

## What is up to the caller

- `typ` (for example `dc+sd-jwt`) is set with `SignOptions::typ`
- `iat`, `exp` and `nbf` are written as given. Rounding or randomizing them to avoid
  fingerprinting (RFC 9901 section 10.1) is the caller's job
- One `build` makes one credential, with fresh salts. For a batch, call it once per credential,
  each with its own Holder key
- `iss`, `aud` (as a whole), `exp`, `nbf` and `cnf` cannot be made disclosable (section 9.7)

## What it does not do

- The Holder side (choosing Disclosures, Key Binding JWT) and the Verifier side
- SD-JWT VC, Token Status List
- JWS JSON Serialization
- Hash functions other than `sha-256`
- Key storage, HTTP, anything asynchronous

## License

Licensed under either of Apache License 2.0 or MIT at your option.
