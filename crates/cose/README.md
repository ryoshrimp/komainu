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

## What it does not do

- Floating-point numbers, `undefined`, other simple values and indefinite-length items are
  rejected as unsupported
- No serde integration and no diagnostic notation
- COSE itself (COSE_Sign1, COSE_Key) is not in this release of the crate yet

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
