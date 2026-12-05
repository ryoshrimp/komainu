# komainu-cose

A small CBOR and COSE implementation for [komainu](https://github.com/ryoshrimp/komainu), an
embeddable OAuth 2.0 authorization server. It exists so that komainu can issue mdoc credentials
(ISO/IEC 18013-5). It is published on its own and usable without komainu, but its scope is whatever
komainu needs, not a general-purpose CBOR or COSE library.

## What it does

- CBOR (RFC 8949): the `cbor::Value` data model, encoding with Core Deterministic Encoding
  (shortest heads, definite lengths, map keys sorted by their encoded bytes), strict decoding,
  and tag 24 (encoded CBOR data item) helpers
- Decoding rejects trailing bytes, reserved additional information, invalid UTF-8, duplicate map
  keys (compared by their encoded bytes) and nesting deeper than `cbor::MAX_DEPTH`. Lengths are
  checked against the remaining input before anything is allocated. Non-shortest heads and map keys
  that are not in deterministic order are accepted
- COSE_Sign1 (RFC 9052 §4.2) with ES256 (RFC 9053 §2.1): signing with a `komainu-jose` key,
  signing elsewhere (`Sign1Builder::unsigned`, `UnsignedSign1::to_be_signed` and
  `attach_signature`), decoding (tagged or untagged), verification, detached payloads and
  external AAD
- Headers (RFC 9052 §3.1): `alg`, `crit`, `kid` and `x5chain` (RFC 9360) are typed; other labels
  are kept as `cbor::Value`. Verification requires `alg` in the protected header and honors `crit`
- COSE_Key (RFC 9052 §7, RFC 9053 §7.1): EC2 P-256 public keys, converted from and to
  `komainu_jose::VerifyingKey`. Reading also accepts the compressed form of `y`

## What it does not do

- Floating-point numbers, `undefined`, other simple values and indefinite-length items are
  rejected as unsupported
- No serde integration and no diagnostic notation
- Algorithms other than ES256; COSE_Sign, COSE_Mac and COSE_Encrypt; private keys in COSE_Key
- Validating certificate chains: `x5chain` is read, and when signing it must hold the signing key,
  but choosing the key to verify with is up to the caller

## Examples

CBOR:

```rust
use komainu_cose::cbor::Value;

let value = Value::Map(vec![
    (Value::from("b"), Value::from(vec![Value::from(2), Value::from(3)])),
    (Value::from("a"), Value::from(1)),
]);
let bytes = value.to_vec().unwrap();
// {"a": 1, "b": [2, 3]}
assert_eq!(bytes, [0xa2, 0x61, 0x61, 0x01, 0x61, 0x62, 0x82, 0x02, 0x03]);

let decoded = Value::from_slice(&bytes).unwrap();
assert_eq!(decoded.to_vec().unwrap(), bytes);
```

Sign a payload wrapped in tag 24 (as an mdoc MSO is) and verify it:

```rust
use komainu_cose::cbor::Value;
use komainu_cose::{CoseSign1, Sign1Builder};
use komainu_jose::SigningKey;

let key = SigningKey::generate_es256().unwrap();

// The payload is a CBOR value in a tag 24 byte string.
let mso = Value::Map(vec![(Value::from("version"), Value::from("1.0"))]);
let payload = Value::embed(&mso).unwrap().to_vec().unwrap();

let sign1 = Sign1Builder::new(payload).sign(&key).unwrap();
let bytes = sign1.to_tagged_vec();

// Verify with the issuer's public key; `x5chain` or `kid` can help the caller pick it.
let received = CoseSign1::from_slice(&bytes).unwrap();
received.verify(&key.verifying_key(), &[]).unwrap();

let embedded = Value::from_slice(received.payload().unwrap()).unwrap();
assert_eq!(embedded.unembed().unwrap(), mso);
```
