# komainu-mdoc

The issuer side of mdoc (ISO/IEC 18013-5) for [komainu](https://github.com/ryoshrimp/komainu), an
embeddable OAuth 2.0 authorization server. It is published on its own and usable without komainu,
but its scope is whatever komainu needs.

## What it does

- Builds `IssuerSignedItem`s (random `digestID`s, 32 random bytes each), the Mobile Security Object
  (SHA-256 `valueDigests`, `deviceKeyInfo`, `validityInfo`, an optional `status`) and `issuerAuth`
  (a COSE_Sign1 with the certificate chain in `x5chain`)
- Signs in the process (`IssuerSignedBuilder::sign`) or elsewhere (`prepare`, `to_be_signed`,
  `attach_signature`)
- Reads an `IssuerSigned` back and checks the signature, the MSO and every digest
  (`IssuerSigned::verify`)

## What it does not do

- Choosing keys, trusting certificates and checking their validity period: see
  `komainu_jose::x509`
- Device authentication, `DeviceResponse` and presentation
- SHA-384 and SHA-512 digests, decoy digests and `expectedUpdate`

## Example

```rust
use komainu_cose::CoseKey;
use komainu_jose::SigningKey;
use komainu_jose::x509::test_util::{DsOptions, TestCa, TestCurve};
use komainu_mdoc::{IssuerSignedBuilder, Value, ValidityInfo};
use time::{Duration, OffsetDateTime};

let now = OffsetDateTime::now_utc();
let ca = TestCa::iaca(TestCurve::P256, now);
let ds_key = SigningKey::generate_es256()?;
let chain = ca.issue(&ds_key.verifying_key(), &DsOptions::default(), now);
let device_key = CoseKey::from_verifying_key(&SigningKey::generate_es256()?.verifying_key())?;
let validity = ValidityInfo {
    signed: now,
    valid_from: now,
    valid_until: now + Duration::days(30),
};

let issuer_signed = IssuerSignedBuilder::new("org.iso.18013.5.1.mDL", device_key, validity)
    .element("org.iso.18013.5.1", "family_name", Value::from("Doe"))
    .sign(&ds_key, &chain)?;
let bytes = issuer_signed.to_vec();

let read = komainu_mdoc::IssuerSigned::from_slice(&bytes)?;
let mso = read.verify("org.iso.18013.5.1.mDL")?;
assert_eq!(mso.doc_type, "org.iso.18013.5.1.mDL");
# Ok::<(), Box<dyn std::error::Error>>(())
```
