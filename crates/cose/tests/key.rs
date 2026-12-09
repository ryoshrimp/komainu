//! COSE_Key (F-15, F-16).

use komainu_cose::CoseError;
use komainu_cose::CoseKey;
use komainu_cose::cbor::Value;
use komainu_jose::{Kid, Secret, SigningKey, VerifyingKey};

const ES: &str = include_str!("fixtures/es256.pem");
const RSA: &str = include_str!("fixtures/rsa2048.pem");

fn key(pem: &str) -> SigningKey {
    SigningKey::from_pkcs8_pem(&Secret::new(pem.to_owned())).unwrap()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn int(n: i64) -> Value {
    Value::from(n)
}

fn bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

/// RFC 9052 Appendix C.7.1, the key with kid "11".
const X: &str = "bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff";
const Y: &str = "20138bf82dc1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e";

fn c71(entries: &[(i64, Value)]) -> Value {
    Value::Map(entries.iter().map(|(k, v)| (int(*k), v.clone())).collect())
}

fn c71_full() -> Vec<(i64, Value)> {
    vec![
        (-1, int(1)),
        (-2, bytes(&hex(X))),
        (-3, bytes(&hex(Y))),
        (1, int(2)),
        (2, bytes(b"11")),
    ]
}

fn replace(mut entries: Vec<(i64, Value)>, label: i64, value: Option<Value>) -> Value {
    entries.retain(|(k, _)| *k != label);
    if let Some(v) = value {
        entries.push((label, v));
    }
    c71(&entries)
}

// F-15

#[test]
fn writes_a_cose_key() {
    let vk = key(ES).verifying_key();
    let (x, y) = vk.p256_coordinates().unwrap();
    let cose = CoseKey::from_verifying_key(&vk).unwrap();
    assert_eq!(cose.kid(), None);
    assert_eq!(cose.verifying_key(), &vk);
    assert_eq!(
        cose.to_value(),
        Value::Map(vec![
            (int(1), int(2)),
            (int(-1), int(1)),
            (int(-2), bytes(&x)),
            (int(-3), bytes(&y)),
        ])
    );
    // Encoded in deterministic order: 1, -1, -2, -3.
    assert_eq!(&cose.to_vec()[..6], [0xa4, 0x01, 0x02, 0x20, 0x01, 0x21]);
    assert_eq!(CoseKey::from_slice(&cose.to_vec()).unwrap(), cose);
}

#[test]
fn writes_the_kid() {
    let vk = key(ES)
        .verifying_key()
        .with_kid(Kid::try_new("key-1".to_owned()).unwrap());
    let cose = CoseKey::from_verifying_key(&vk).unwrap();
    assert_eq!(cose.kid(), Some(&b"key-1"[..]));
    // The key itself is rebuilt without a kid.
    assert_eq!(cose.verifying_key().kid(), None);
    let Value::Map(entries) = cose.to_value() else {
        panic!()
    };
    assert_eq!(entries.len(), 5);
    assert_eq!(entries[1], (int(2), bytes(b"key-1")));
    let again = CoseKey::from_slice(&cose.to_vec()).unwrap();
    assert_eq!(again, cose);
}

#[test]
fn rejects_an_rsa_key() {
    let err = CoseKey::from_verifying_key(&key(RSA).verifying_key()).unwrap_err();
    assert!(matches!(err, CoseError::UnsupportedKey(_)), "{err:?}");
}

// F-16

#[test]
fn reads_rfc9052_c7_1() {
    let cose = CoseKey::from_value(&c71(&c71_full())).unwrap();
    let expected = VerifyingKey::from_p256_coordinates(&hex(X), &hex(Y)).unwrap();
    assert_eq!(cose.verifying_key(), &expected);
    assert_eq!(cose.kid(), Some(&b"11"[..]));
    // It writes back the same map in deterministic order.
    let decoded = CoseKey::from_slice(&cose.to_vec()).unwrap();
    assert_eq!(decoded, cose);
}

#[test]
fn reads_the_compressed_form() {
    let y = hex(Y);
    let odd = y[31] & 1 == 1;
    let compressed = replace(c71_full(), -3, Some(Value::Bool(odd)));
    let cose = CoseKey::from_value(&compressed).unwrap();
    let uncompressed = CoseKey::from_value(&c71(&c71_full())).unwrap();
    assert_eq!(cose.verifying_key(), uncompressed.verifying_key());
    // The other sign bit is another point (or none): not the same key.
    let flipped = replace(c71_full(), -3, Some(Value::Bool(!odd)));
    if let Ok(other) = CoseKey::from_value(&flipped) {
        assert_ne!(other.verifying_key(), uncompressed.verifying_key());
    }
}

#[test]
fn ignores_other_labels_and_accepts_alg() {
    let mut entries = c71_full();
    entries.push((3, int(-7)));
    entries.push((4, Value::Array(vec![int(2)])));
    entries.push((5, bytes(b"iv")));
    entries.push((-99, Value::Null));
    CoseKey::from_value(&c71(&entries)).unwrap();
}

#[test]
fn checks_key_ops_for_verify() {
    let with = |ops: Value| CoseKey::from_value(&replace(c71_full(), 4, Some(ops)));
    let array = |items: Vec<i64>| Value::Array(items.into_iter().map(int).collect());
    assert!(with(array(vec![2])).is_ok());
    assert!(with(array(vec![1, 2])).is_ok());
    for bad in [array(vec![1]), array(vec![]), int(2), Value::from("verify")] {
        assert!(
            matches!(with(bad), Err(CoseError::InvalidKey("key_ops"))),
            "key_ops"
        );
    }
}

#[test]
fn rejects_bad_cose_keys() {
    let full = c71_full;
    let err = |value: Value| CoseKey::from_value(&value).unwrap_err();

    assert!(matches!(err(int(1)), CoseError::InvalidKey("not a map")));
    // kty, crv
    assert!(matches!(
        err(replace(full(), 1, Some(int(1)))),
        CoseError::UnsupportedKey("kty")
    ));
    assert!(matches!(
        err(replace(full(), 1, None)),
        CoseError::InvalidKey("kty")
    ));
    assert!(matches!(
        err(replace(full(), -1, Some(int(2)))),
        CoseError::UnsupportedKey("crv")
    ));
    assert!(matches!(
        err(replace(full(), -1, None)),
        CoseError::InvalidKey("crv")
    ));
    // x, y
    for bad in [bytes(&[0; 31]), bytes(&[0; 33]), Value::from("x"), int(1)] {
        assert!(matches!(
            err(replace(full(), -2, Some(bad.clone()))),
            CoseError::InvalidKey("x")
        ));
        assert!(matches!(
            err(replace(full(), -3, Some(bad))),
            CoseError::InvalidKey("y")
        ));
    }
    assert!(matches!(
        err(replace(full(), -2, None)),
        CoseError::InvalidKey("x")
    ));
    assert!(matches!(
        err(replace(full(), -3, None)),
        CoseError::InvalidKey("y")
    ));
    // Not on the curve.
    let mut y = hex(Y);
    y[31] ^= 1;
    assert!(matches!(
        err(replace(full(), -3, Some(bytes(&y)))),
        CoseError::InvalidKey("point")
    ));
    // A private key.
    assert!(matches!(
        err(replace(full(), -4, Some(bytes(&[1; 32])))),
        CoseError::InvalidKey("private key")
    ));
    // alg, kid
    assert!(matches!(
        err(replace(full(), 3, Some(int(-8)))),
        CoseError::UnsupportedAlgorithm
    ));
    assert!(matches!(
        err(replace(full(), 2, Some(Value::from("11")))),
        CoseError::InvalidKey("kid")
    ));
}
