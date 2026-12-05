//! F-1..F-6: CBOR encoding, decoding, tag 24 and round trips.

use komainu_cose::cbor::{CborError, ENCODED_CBOR_TAG, Integer, MAX_DEPTH, Value};
use proptest::prelude::*;

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn int(n: i128) -> Value {
    Value::Integer(Integer::try_from(n).unwrap())
}

fn text(s: &str) -> Value {
    Value::from(s)
}

fn bytes(b: &[u8]) -> Value {
    Value::from(b)
}

fn arr(items: Vec<Value>) -> Value {
    Value::Array(items)
}

fn tag(n: u64, v: Value) -> Value {
    Value::Tag(n, Box::new(v))
}

/// RFC 8949 Appendix A, minus floating-point numbers, `undefined`, simple values and
/// indefinite lengths.
fn appendix_a() -> Vec<(Value, &'static str)> {
    vec![
        (int(0), "00"),
        (int(1), "01"),
        (int(10), "0a"),
        (int(23), "17"),
        (int(24), "1818"),
        (int(25), "1819"),
        (int(100), "1864"),
        (int(1000), "1903e8"),
        (int(1_000_000), "1a000f4240"),
        (int(1_000_000_000_000), "1b000000e8d4a51000"),
        (int(18_446_744_073_709_551_615), "1bffffffffffffffff"),
        (
            tag(2, bytes(&hex("010000000000000000"))),
            "c249010000000000000000",
        ),
        (int(-18_446_744_073_709_551_616), "3bffffffffffffffff"),
        (
            tag(3, bytes(&hex("010000000000000000"))),
            "c349010000000000000000",
        ),
        (int(-1), "20"),
        (int(-10), "29"),
        (int(-100), "3863"),
        (int(-1000), "3903e7"),
        (Value::Bool(false), "f4"),
        (Value::Bool(true), "f5"),
        (Value::Null, "f6"),
        (
            tag(0, text("2013-03-21T20:04:00Z")),
            "c074323031332d30332d32315432303a30343a30305a",
        ),
        (tag(1, int(1_363_896_240)), "c11a514b67b0"),
        (tag(23, bytes(&hex("01020304"))), "d74401020304"),
        (tag(24, bytes(&hex("6449455446"))), "d818456449455446"),
        (
            tag(32, text("http://www.example.com")),
            "d82076687474703a2f2f7777772e6578616d706c652e636f6d",
        ),
        (bytes(&[]), "40"),
        (bytes(&hex("01020304")), "4401020304"),
        (text(""), "60"),
        (text("a"), "6161"),
        (text("IETF"), "6449455446"),
        (text("\"\\"), "62225c"),
        (text("\u{00fc}"), "62c3bc"),
        (text("\u{6c34}"), "63e6b0b4"),
        (text("\u{10151}"), "64f0908591"),
        (arr(vec![]), "80"),
        (arr(vec![int(1), int(2), int(3)]), "83010203"),
        (
            arr(vec![
                int(1),
                arr(vec![int(2), int(3)]),
                arr(vec![int(4), int(5)]),
            ]),
            "8301820203820405",
        ),
        (
            arr((1..=25).map(int).collect()),
            "98190102030405060708090a0b0c0d0e0f101112131415161718181819",
        ),
        (Value::Map(vec![]), "a0"),
        (
            Value::Map(vec![(int(1), int(2)), (int(3), int(4))]),
            "a201020304",
        ),
        (
            Value::Map(vec![
                (text("a"), int(1)),
                (text("b"), arr(vec![int(2), int(3)])),
            ]),
            "a26161016162820203",
        ),
        (
            arr(vec![text("a"), Value::Map(vec![(text("b"), text("c"))])]),
            "826161a161626163",
        ),
        (
            Value::Map(
                ["a", "b", "c", "d", "e"]
                    .into_iter()
                    .map(|k| (text(k), text(&k.to_uppercase())))
                    .collect(),
            ),
            "a56161614161626142616361436164614461656145",
        ),
    ]
}

#[test]
fn f1_appendix_a_encodes() {
    for (value, expected) in appendix_a() {
        assert_eq!(value.to_vec().unwrap(), hex(expected), "{expected}");
    }
}

#[test]
fn f2_map_keys_are_sorted_bytewise() {
    let keys = [
        Value::Bool(false),
        arr(vec![int(-1)]),
        arr(vec![int(100)]),
        text("aa"),
        text("z"),
        int(-1),
        int(100),
        int(10),
    ];
    let map = |keys: Vec<Value>| Value::Map(keys.into_iter().map(|k| (k, int(0))).collect());
    let encoded = map(keys.to_vec()).to_vec().unwrap();
    let decoded = Value::from_slice(&encoded).unwrap();
    let order: Vec<&Value> = decoded.as_map().unwrap().iter().map(|(k, _)| k).collect();
    let expected = [
        int(10),
        int(100),
        int(-1),
        text("z"),
        text("aa"),
        arr(vec![int(100)]),
        arr(vec![int(-1)]),
        Value::Bool(false),
    ];
    assert_eq!(order, expected.iter().collect::<Vec<_>>());

    let mut reversed = keys.to_vec();
    reversed.reverse();
    assert_eq!(map(reversed).to_vec().unwrap(), encoded);
}

#[test]
fn f3_appendix_a_decodes() {
    for (value, hex_str) in appendix_a() {
        assert_eq!(
            Value::from_slice(&hex(hex_str)).unwrap(),
            value,
            "{hex_str}"
        );
    }
}

#[test]
fn f3_non_shortest_and_unsorted_are_accepted() {
    assert_eq!(Value::from_slice(&hex("1800")).unwrap(), int(0));
    assert_eq!(Value::from_slice(&hex("5800")).unwrap(), bytes(&[]));
    let unsorted = Value::from_slice(&hex("a202000100")).unwrap();
    assert_eq!(
        unsorted,
        Value::Map(vec![(int(2), int(0)), (int(1), int(0))])
    );
    assert_eq!(unsorted.to_vec().unwrap(), hex("a201000200"));
}

#[test]
fn f4_rejects() {
    let deep = format!("{}00", "81".repeat(MAX_DEPTH + 1));
    let cases: Vec<(&str, CborError)> = vec![
        ("", CborError::UnexpectedEnd),
        ("18", CborError::UnexpectedEnd),
        ("1a0000", CborError::UnexpectedEnd),
        ("62c3", CborError::UnexpectedEnd),
        ("8200", CborError::UnexpectedEnd),
        ("a1000000", CborError::TrailingBytes),
        ("0000", CborError::TrailingBytes),
        ("1c", CborError::Malformed("")),
        ("1d", CborError::Malformed("")),
        ("1e", CborError::Malformed("")),
        ("5f", CborError::Unsupported("")),
        ("9f", CborError::Unsupported("")),
        ("bf", CborError::Unsupported("")),
        ("7f", CborError::Unsupported("")),
        ("ff", CborError::Malformed("")),
        ("f9", CborError::UnexpectedEnd),
        ("fa0000", CborError::UnexpectedEnd),
        ("fb3ff1", CborError::UnexpectedEnd),
        ("f97e00", CborError::Unsupported("")),
        ("fa47c35000", CborError::Unsupported("")),
        ("fb3ff199999999999a", CborError::Unsupported("")),
        ("f7", CborError::Unsupported("")),
        ("f0", CborError::Unsupported("")),
        ("f820", CborError::Unsupported("")),
        ("f8ff", CborError::Unsupported("")),
        ("f800", CborError::Malformed("")),
        ("f818", CborError::Malformed("")),
        ("f81f", CborError::Malformed("")),
        ("62c328", CborError::InvalidUtf8),
        ("a201000100", CborError::DuplicateKey),
        ("5bffffffffffffffff", CborError::UnexpectedEnd),
        ("9bffffffffffffffff", CborError::UnexpectedEnd),
        ("bbffffffffffffffff", CborError::UnexpectedEnd),
        (deep.as_str(), CborError::TooDeep),
    ];
    for (input, expected) in cases {
        let got = Value::from_slice(&hex(input)).unwrap_err();
        // The messages are not part of the contract: compare the variants only.
        assert_eq!(
            std::mem::discriminant(&got),
            std::mem::discriminant(&expected),
            "{input}: {got:?}"
        );
    }
}

#[test]
fn f4_duplicate_keys_are_found_by_encoded_bytes() {
    // 1 and a non-shortest 1.
    assert_eq!(
        Value::from_slice(&hex("a20100180100")),
        Err(CborError::DuplicateKey)
    );
    // Maps with the same entries in a different order.
    assert_eq!(
        Value::from_slice(&hex("a2a20100020000a20200010000")),
        Err(CborError::DuplicateKey)
    );
}

#[test]
fn f4_depth_boundary() {
    let ok = format!("{}00", "81".repeat(MAX_DEPTH));
    assert!(Value::from_slice(&hex(&ok)).is_ok());
}

#[test]
fn encoding_duplicate_keys_fails() {
    let map = Value::Map(vec![(int(1), int(0)), (int(1), int(1))]);
    assert_eq!(map.to_vec(), Err(CborError::DuplicateKey));
}

#[test]
fn integer_range() {
    assert!(Integer::try_from(i128::from(u64::MAX)).is_ok());
    assert!(Integer::try_from(-(1i128 << 64)).is_ok());
    assert_eq!(
        Integer::try_from(1i128 << 64),
        Err(CborError::IntegerOutOfRange)
    );
    assert_eq!(
        Integer::try_from(-(1i128 << 64) - 1),
        Err(CborError::IntegerOutOfRange)
    );
    assert_eq!(Integer::from(5u8).as_i64(), Some(5));
    assert_eq!(Integer::from(-5i8).as_u64(), None);
}

#[test]
fn f6_embed_and_unembed() {
    let v = Value::Map(vec![(int(1), text("x")), (int(2), int(3))]);
    let embedded = Value::embed(&v).unwrap();
    assert_eq!(
        embedded,
        Value::Tag(
            ENCODED_CBOR_TAG,
            Box::new(Value::Bytes(v.to_vec().unwrap()))
        )
    );
    assert_eq!(embedded.unembed().unwrap(), v);

    assert_eq!(int(1).unembed(), Err(CborError::NotEmbeddedCbor));
    assert_eq!(
        tag(24, text("x")).unembed(),
        Err(CborError::NotEmbeddedCbor)
    );
    assert_eq!(
        tag(25, bytes(&[0])).unembed(),
        Err(CborError::NotEmbeddedCbor)
    );
    // Not CBOR: a reserved head, and two items.
    assert!(tag(24, bytes(&[0x1c])).unembed().is_err());
    assert_eq!(
        tag(24, bytes(&[0, 0])).unembed(),
        Err(CborError::TrailingBytes)
    );
}

#[test]
fn accessors() {
    let m = Value::Map(vec![(text("a"), int(1)), (text("a"), int(2))]);
    assert_eq!(m.get(&text("a")), Some(&int(1)));
    assert_eq!(m.get(&text("b")), None);
    assert_eq!(int(1).get(&int(1)), None);
    assert_eq!(int(7).as_integer().unwrap().get(), 7);
    assert_eq!(bytes(&[1]).as_bytes(), Some(&[1u8][..]));
    assert_eq!(text("x").as_text(), Some("x"));
    assert_eq!(arr(vec![]).as_array(), Some(&[][..]));
    assert!(m.as_map().is_some());
    assert_eq!(Value::Bool(true).as_bool(), Some(true));
    assert!(Value::Null.is_null());
    assert!(!int(0).is_null());
}

fn leaf() -> impl Strategy<Value = Value> {
    prop_oneof![
        (-(1i128 << 64)..(1i128 << 64)).prop_map(int),
        proptest::collection::vec(any::<u8>(), 0..8).prop_map(Value::Bytes),
        ".{0,6}".prop_map(Value::Text),
        any::<bool>().prop_map(Value::Bool),
        Just(Value::Null),
    ]
}

fn key() -> impl Strategy<Value = Value> {
    prop_oneof![
        (-1000i128..1000).prop_map(int),
        "[a-c]{0,3}".prop_map(Value::Text),
    ]
}

fn value() -> impl Strategy<Value = Value> {
    leaf().prop_recursive(4, 64, 4, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            (any::<u8>(), inner.clone()).prop_map(|(t, v)| Value::Tag(u64::from(t), Box::new(v))),
            proptest::collection::vec((key(), inner), 0..4).prop_map(|entries| {
                let mut seen = std::collections::HashSet::new();
                Value::Map(
                    entries
                        .into_iter()
                        .filter(|(k, _)| seen.insert(k.to_vec().unwrap()))
                        .collect(),
                )
            }),
        ]
    })
}

/// Sorts every map's entries by the encoded key.
fn sorted(v: Value) -> Value {
    match v {
        Value::Array(a) => Value::Array(a.into_iter().map(sorted).collect()),
        Value::Tag(t, v) => Value::Tag(t, Box::new(sorted(*v))),
        Value::Map(m) => {
            let mut m: Vec<_> = m.into_iter().map(|(k, v)| (sorted(k), sorted(v))).collect();
            m.sort_by_key(|(k, _)| k.to_vec().unwrap());
            Value::Map(m)
        }
        other => other,
    }
}

proptest! {
    #[test]
    fn f5_round_trip(v in value()) {
        let encoded = v.to_vec().unwrap();
        let decoded = Value::from_slice(&encoded).unwrap();
        prop_assert_eq!(decoded.to_vec().unwrap(), encoded);
        let v = sorted(v);
        prop_assert_eq!(Value::from_slice(&v.to_vec().unwrap()).unwrap(), v);
    }

    #[test]
    fn from_slice_never_panics(data in proptest::collection::vec(any::<u8>(), 0..64)) {
        let _ = Value::from_slice(&data);
    }
}
