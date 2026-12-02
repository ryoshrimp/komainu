# komainu-sd-jwt

SD-JWT ([RFC 9901](https://www.rfc-editor.org/rfc/rfc9901), Selective Disclosure for JSON Web
Tokens) issuance for [komainu](https://github.com/ryoshrimp/komainu), an embeddable OAuth 2.0
authorization server. It is published on its own and usable without komainu. It is the base for
verifiable credential issuance (SD-JWT VC, OpenID4VCI).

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

## SD-JWT VC

The `vc` module issues SD-JWT VCs
([draft-ietf-oauth-sd-jwt-vc-28](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-sd-jwt-vc-28)).
`SdJwtVcBuilder` takes `vct` and the SD-JWT VC claims (`iss`, `sub`, `iat`, `nbf`, `exp`,
`vct#integrity`, `aka_vcts`, `status`) through setters, rejects those names in the claims, and
refuses to make `vct`, `vct#integrity`, `aka_vcts` and `status` selectively disclosable. Signing
always sets `typ: dc+sd-jwt`. The Holder's key goes in `cnf` as `jwk` only.

```rust
use komainu_jose::{Kid, SigningKey};
use komainu_sd_jwt::vc::SdJwtVcBuilder;
use serde_json::json;
use time::OffsetDateTime;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The `kid` lets a Verifier find the key in the Issuer's JWT VC Issuer Metadata.
    let issuer_key = SigningKey::generate_es256()?.with_kid(Kid::try_new("key-1".to_owned())?);
    let holder_key = SigningKey::generate_es256()?.verifying_key();

    let sd_jwt = SdJwtVcBuilder::new(
        "https://credentials.example/identity",
        json!({"given_name": "Alice", "family_name": "Möbius"}),
    )
    .issuer("https://issuer.example")
    .expires_at(OffsetDateTime::from_unix_timestamp(4_102_444_800)?)
    .holder_key(&holder_key)
    .disclosable("/family_name")
    .build()?
    .sign(&issuer_key)?;
    assert_eq!(sd_jwt.disclosures().len(), 1);
    Ok(())
}
```

To put the certificate chain in the `x5c` header, read it with
`komainu_jose::CertificateChain` and call `sign_with_x5c`. Leave `iss` out unless it is tied to the
certificate. The chain is not validated.

```rust,ignore
let chain = CertificateChain::from_pem(&std::fs::read_to_string("chain.pem")?)?;
let sd_jwt = SdJwtVcBuilder::new(vct, claims).build()?.sign_with_x5c(&issuer_key, &chain)?;
```

A working example is the `f9_x5c` test in `tests/vc.rs`. To sign elsewhere, sign `payload()` with
`typ` `dc+sd-jwt` and pass the JWS to `UnsignedSdJwtVc::attach`. The `status` value and the Type
Metadata document are made by the caller.

## What is up to the caller

- With `SdJwtBuilder`, `typ` (for example `dc+sd-jwt`) is set with `SignOptions::typ`; the `vc`
  module fixes it to `dc+sd-jwt`
- `iat`, `exp` and `nbf` are written as given. Rounding or randomizing them to avoid
  fingerprinting (RFC 9901 section 10.1) is the caller's job
- One `build` makes one credential, with fresh salts. For a batch, call it once per credential,
  each with its own Holder key
- `iss`, `aud` (as a whole), `exp`, `nbf` and `cnf` cannot be made disclosable (section 9.7)

## What it does not do

- The Holder side (choosing Disclosures, Key Binding JWT) and the Verifier side
- Token Status List (`status` is written as given) and SD-JWT VC Type Metadata
- JWS JSON Serialization
- Hash functions other than `sha-256`
- Key storage, HTTP, anything asynchronous

## License

Licensed under either of Apache License 2.0 or MIT at your option.
