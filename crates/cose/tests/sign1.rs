//! COSE_Sign1: signing, verification, decoding and headers (F-7 to F-14).

use komainu_cose::cbor::{CborError, Value};
use komainu_cose::{Algorithm, CoseError, CoseSign1, HeaderMap, Label, Sign1Builder, label};
use komainu_jose::{CertificateChain, Kid, Secret, SigningKey, VerifyingKey};

const ES: &str = include_str!("fixtures/es256.pem");
const ES_B: &str = include_str!("fixtures/es256b.pem");
const RSA: &str = include_str!("fixtures/rsa2048.pem");
const LEAF_PEM: &str = include_str!("fixtures/x5c/es256.crt.pem");
const CA_PEM: &str = include_str!("fixtures/x5c/ca.crt.pem");
const ES_B_CRT: &str = include_str!("fixtures/x5c/es256b.crt.pem");

fn key(pem: &str) -> SigningKey {
    SigningKey::from_pkcs8_pem(&Secret::new(pem.to_owned())).unwrap()
}

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

fn int(n: i64) -> Value {
    Value::from(n)
}

fn map(entries: Vec<(Value, Value)>) -> Value {
    Value::Map(entries)
}

fn header_with_chain(chain: &CertificateChain) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.set_x5chain(chain);
    h
}

/// RFC 9052 Appendix C.2.1.
const C21_HEX: &str = "d28443a10126a10442313154546869732069732074686520636f6e74656e742e5840\
    8eb33e4ca31d1c465ab05aac34cc6b23d58fef5c083106c4d25a91aef0b0117e\
    2af9a291aa32e14ab834dc56ed2a223444547e01f11d3b0916e5a4c345cacb36";

/// RFC 9052 Appendix C.7.1, the key with kid "11".
fn c71_key() -> VerifyingKey {
    VerifyingKey::from_p256_coordinates(
        &hex("bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff"),
        &hex("20138bf82dc1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e"),
    )
    .unwrap()
}

/// A COSE_Sign1 array from raw parts, decoded with `from_value`.
fn parse(
    protected: Value,
    unprotected: Value,
    payload: Value,
    signature: Value,
) -> Result<CoseSign1, CoseError> {
    CoseSign1::from_value(&Value::Array(vec![
        protected,
        unprotected,
        payload,
        signature,
    ]))
}

/// A COSE_Sign1 with the given protected header map and a 64-byte dummy signature.
fn with_protected(protected: Value, unprotected: Value) -> Result<CoseSign1, CoseError> {
    parse(
        bytes(&protected.to_vec().unwrap()),
        unprotected,
        bytes(b"payload"),
        bytes(&[0; 64]),
    )
}

fn es256_header() -> Vec<(Value, Value)> {
    vec![(int(1), int(-7))]
}

// F-7

#[test]
fn signs_with_es256() {
    let key = key(ES);
    let sign1 = Sign1Builder::new(b"payload".to_vec()).sign(&key).unwrap();
    assert_eq!(sign1.protected_bytes(), hex("a10126"));
    assert_eq!(sign1.signature().len(), 64);
    assert_eq!(sign1.payload(), Some(&b"payload"[..]));

    let encoded = sign1.to_vec();
    let Value::Array(items) = Value::from_slice(&encoded).unwrap() else {
        panic!("not an array");
    };
    assert_eq!(items.len(), 4);
    assert_eq!(items[0], bytes(&hex("a10126")));
    assert_eq!(&encoded[..6], hex("8443a10126a0"));

    let tagged = sign1.to_tagged_vec();
    assert_eq!(tagged[0], 0xd2);
    assert_eq!(&tagged[1..], &encoded[..]);
    sign1.verify(&key.verifying_key(), &[]).unwrap();
}

#[test]
fn rejects_an_rsa_signing_key() {
    let err = Sign1Builder::new(b"p".to_vec())
        .sign(&key(RSA))
        .unwrap_err();
    assert!(matches!(err, CoseError::UnsupportedKey(_)), "{err:?}");
}

// F-8

#[test]
fn sig_structure_matches_rfc9052() {
    let unsigned = Sign1Builder::new(b"This is the content.".to_vec())
        .unsigned(Algorithm::Es256)
        .unwrap();
    let mut expected = hex("846a5369676e61747572653143a101264054");
    expected.extend_from_slice(b"This is the content.");
    assert_eq!(unsigned.to_be_signed(), expected);
    assert_eq!(unsigned.algorithm(), Algorithm::Es256);
}

// F-9

#[test]
fn attaches_an_external_signature() {
    let key = key(ES);
    let unsigned = Sign1Builder::new(b"payload".to_vec())
        .unsigned(Algorithm::Es256)
        .unwrap();
    let signature = key.sign_message(unsigned.to_be_signed()).unwrap();
    let sign1 = unsigned.attach_signature(signature).unwrap();
    sign1.verify(&key.verifying_key(), &[]).unwrap();
}

#[test]
fn attach_signature_checks_the_length() {
    for len in [0, 63, 65] {
        let unsigned = Sign1Builder::new(b"p".to_vec())
            .unsigned(Algorithm::Es256)
            .unwrap();
        let err = unsigned.attach_signature(vec![0; len]).unwrap_err();
        assert!(matches!(err, CoseError::InvalidSignature), "{len}: {err:?}");
    }
}

#[test]
fn attach_signature_without_x5chain_does_not_verify() {
    let unsigned = Sign1Builder::new(b"p".to_vec())
        .unsigned(Algorithm::Es256)
        .unwrap();
    let sign1 = unsigned.attach_signature(vec![0; 64]).unwrap();
    let err = sign1.verify(&key(ES).verifying_key(), &[]).unwrap_err();
    assert!(matches!(err, CoseError::InvalidSignature));
}

#[test]
fn attach_signature_checks_against_the_x5chain() {
    let chain = CertificateChain::from_pem(&format!("{LEAF_PEM}{CA_PEM}")).unwrap();
    let build = || {
        Sign1Builder::new(b"p".to_vec())
            .unprotected(header_with_chain(&chain))
            .unsigned(Algorithm::Es256)
            .unwrap()
    };

    let good = build();
    let signature = key(ES).sign_message(good.to_be_signed()).unwrap();
    good.attach_signature(signature).unwrap();

    // Another key, and a corrupted signature, are both CertificateKeyMismatch.
    let other = build();
    let signature = key(ES_B).sign_message(other.to_be_signed()).unwrap();
    let err = other.attach_signature(signature).unwrap_err();
    assert!(matches!(err, CoseError::CertificateKeyMismatch), "{err:?}");

    let corrupted = build();
    let mut signature = key(ES).sign_message(corrupted.to_be_signed()).unwrap();
    signature[0] ^= 1;
    let err = corrupted.attach_signature(signature).unwrap_err();
    assert!(matches!(err, CoseError::CertificateKeyMismatch), "{err:?}");

    let wrong_length = build();
    let err = wrong_length.attach_signature(vec![0; 10]).unwrap_err();
    assert!(matches!(err, CoseError::InvalidSignature));
}

// F-10

#[test]
fn verifies_rfc9052_c2_1() {
    let sign1 = CoseSign1::from_slice(&hex(C21_HEX)).unwrap();
    assert_eq!(sign1.payload(), Some(&b"This is the content."[..]));
    assert_eq!(sign1.unprotected().kid(), Some(&b"11"[..]));
    sign1.verify(&c71_key(), &[]).unwrap();
    // Re-encoding keeps the bytes (the RFC example is deterministic).
    assert_eq!(sign1.to_tagged_vec(), hex(C21_HEX));
    // Another key does not verify.
    let err = sign1.verify(&key(ES).verifying_key(), &[]).unwrap_err();
    assert!(matches!(err, CoseError::InvalidSignature));
    // Nor does other external data.
    let err = sign1.verify(&c71_key(), b"x").unwrap_err();
    assert!(matches!(err, CoseError::InvalidSignature));
}

#[test]
fn any_changed_part_fails_verification() {
    let key = key(ES);
    let vk = key.verifying_key();
    let mut protected = HeaderMap::new();
    protected.set_kid(vec![0x01, 0x02]);
    let sign1 = Sign1Builder::new(b"payload".to_vec())
        .protected(protected)
        .external_aad(b"aad".to_vec())
        .sign(&key)
        .unwrap();
    sign1.verify(&vk, b"aad").unwrap();
    assert_eq!(sign1.protected().kid(), Some(&[1, 2][..]));

    let rebuild = |protected: Vec<u8>, payload: Vec<u8>, signature: Vec<u8>| {
        parse(
            bytes(&protected),
            sign1.unprotected().to_value(),
            bytes(&payload),
            bytes(&signature),
        )
        .unwrap()
    };
    let protected = sign1.protected_bytes().to_vec();
    let payload = sign1.payload().unwrap().to_vec();
    let signature = sign1.signature().to_vec();
    let check = |s: CoseSign1, aad: &[u8]| {
        let err = s.verify(&vk, aad).unwrap_err();
        assert!(matches!(err, CoseError::InvalidSignature), "{err:?}");
    };

    // The unchanged parts verify.
    rebuild(protected.clone(), payload.clone(), signature.clone())
        .verify(&vk, b"aad")
        .unwrap();

    let mut changed_payload = payload.clone();
    changed_payload[0] ^= 1;
    check(
        rebuild(protected.clone(), changed_payload, signature.clone()),
        b"aad",
    );

    let position = protected
        .windows(2)
        .position(|w| w == [0x01, 0x02])
        .unwrap();
    let mut changed_protected = protected.clone();
    changed_protected[position + 1] = 0x03;
    check(
        rebuild(changed_protected, payload.clone(), signature.clone()),
        b"aad",
    );

    check(
        rebuild(protected.clone(), payload.clone(), signature.clone()),
        b"aae",
    );

    let mut changed_signature = signature.clone();
    changed_signature[63] ^= 1;
    check(
        rebuild(protected.clone(), payload.clone(), changed_signature),
        b"aad",
    );

    // Another key.
    let err = sign1
        .verify(&self::key(ES_B).verifying_key(), b"aad")
        .unwrap_err();
    assert!(matches!(err, CoseError::InvalidSignature));
}

#[test]
fn a_signature_of_the_wrong_length_is_invalid() {
    let sign1 = parse(
        bytes(&hex("a10126")),
        map(vec![]),
        bytes(b"p"),
        bytes(&[0; 63]),
    )
    .unwrap();
    let err = sign1.verify(&key(ES).verifying_key(), &[]).unwrap_err();
    assert!(matches!(err, CoseError::InvalidSignature));
}

// F-11

fn verify_err(sign1: Result<CoseSign1, CoseError>) -> CoseError {
    sign1
        .unwrap()
        .verify(&key(ES).verifying_key(), &[])
        .unwrap_err()
}

#[test]
fn checks_alg() {
    let err = verify_err(with_protected(map(vec![]), map(vec![])));
    assert!(matches!(err, CoseError::MissingAlgorithm), "{err:?}");

    // An empty protected header (h'') is the same.
    let sign1 = parse(bytes(&[]), map(vec![]), bytes(b"p"), bytes(&[0; 64]));
    assert!(matches!(verify_err(sign1), CoseError::MissingAlgorithm));

    let err = verify_err(with_protected(map(vec![]), map(es256_header())));
    assert!(matches!(err, CoseError::AlgorithmNotProtected), "{err:?}");

    let err = verify_err(with_protected(map(vec![(int(1), int(-8))]), map(vec![])));
    assert!(matches!(err, CoseError::UnsupportedAlgorithm), "{err:?}");

    let err = verify_err(with_protected(
        map(vec![(int(1), Value::from("ES256"))]),
        map(vec![]),
    ));
    assert!(matches!(err, CoseError::UnsupportedAlgorithm), "{err:?}");
}

#[test]
fn rejects_a_non_es256_key() {
    let sign1 = with_protected(map(es256_header()), map(vec![])).unwrap();
    let rsa = key(RSA).verifying_key();
    let err = sign1.verify(&rsa, &[]).unwrap_err();
    assert!(matches!(err, CoseError::UnsupportedKey(_)), "{err:?}");
}

#[test]
fn checks_crit() {
    let protected = |crit: Value, extra: Vec<(Value, Value)>| {
        let mut entries = es256_header();
        entries.push((int(2), crit));
        entries.extend(extra);
        with_protected(map(entries), map(vec![]))
    };
    let invalid = |sign1| {
        let err = verify_err(sign1);
        assert!(matches!(err, CoseError::InvalidHeader(_)), "{err:?}");
    };
    let array = |items: Vec<Value>| Value::Array(items);

    // A label that is understood and present: passes the crit check (fails at the signature).
    let sign1 = protected(array(vec![int(1)]), vec![]);
    assert!(matches!(verify_err(sign1), CoseError::InvalidSignature));
    let sign1 = protected(array(vec![int(4)]), vec![(int(4), bytes(b"k"))]);
    assert!(matches!(verify_err(sign1), CoseError::InvalidSignature));

    // Not present in the protected header.
    invalid(protected(array(vec![int(4)]), vec![]));
    // Not understood.
    invalid(protected(array(vec![int(99)]), vec![(int(99), int(0))]));
    invalid(protected(
        array(vec![Value::from("x")]),
        vec![(Value::from("x"), int(0))],
    ));
    // Empty, or not an array, or an element that is not a label.
    invalid(protected(array(vec![]), vec![]));
    invalid(protected(int(1), vec![]));
    invalid(protected(array(vec![bytes(b"x")]), vec![]));
    // In the unprotected header.
    invalid(with_protected(
        map(es256_header()),
        map(vec![(int(2), array(vec![int(1)]))]),
    ));
}

// F-12

#[test]
fn detached_payload() {
    let key = key(ES);
    let vk = key.verifying_key();
    let sign1 = Sign1Builder::new(b"payload".to_vec())
        .detached()
        .sign(&key)
        .unwrap();
    assert_eq!(sign1.payload(), None);
    assert_eq!(&sign1.to_vec()[..7], hex("8443a10126a0f6"));
    let Value::Array(items) = sign1.to_value() else {
        panic!()
    };
    assert_eq!(items[2], Value::Null);

    sign1.verify_detached(&vk, b"payload", &[]).unwrap();
    let err = sign1.verify_detached(&vk, b"other", &[]).unwrap_err();
    assert!(matches!(err, CoseError::InvalidSignature));
    let err = sign1.verify(&vk, &[]).unwrap_err();
    assert!(matches!(err, CoseError::PayloadMismatch));

    // The same after decoding.
    let decoded = CoseSign1::from_slice(&sign1.to_vec()).unwrap();
    decoded.verify_detached(&vk, b"payload", &[]).unwrap();

    let attached = Sign1Builder::new(b"payload".to_vec()).sign(&key).unwrap();
    let err = attached.verify_detached(&vk, b"payload", &[]).unwrap_err();
    assert!(matches!(err, CoseError::PayloadMismatch));
}

// F-13

#[test]
fn decodes_tagged_and_untagged() {
    let key = key(ES);
    let sign1 = Sign1Builder::new(b"payload".to_vec()).sign(&key).unwrap();
    for encoded in [sign1.to_vec(), sign1.to_tagged_vec()] {
        let decoded = CoseSign1::from_slice(&encoded).unwrap();
        assert_eq!(decoded, sign1);
        decoded.verify(&key.verifying_key(), &[]).unwrap();
    }
}

#[test]
fn rejects_a_malformed_structure() {
    let ok_protected = || bytes(&hex("a10126"));
    let cases: Vec<Value> = vec![
        // Another tag.
        Value::Tag(
            19,
            Box::new(Value::Array(vec![
                ok_protected(),
                map(vec![]),
                bytes(b"p"),
                bytes(&[0; 64]),
            ])),
        ),
        // Not four elements.
        Value::Array(vec![ok_protected(), map(vec![]), bytes(b"p")]),
        Value::Array(vec![
            ok_protected(),
            map(vec![]),
            bytes(b"p"),
            bytes(&[0; 64]),
            Value::Null,
        ]),
        int(1),
        // Wrong element types.
        Value::Array(vec![int(1), map(vec![]), bytes(b"p"), bytes(&[0; 64])]),
        Value::Array(vec![ok_protected(), int(1), bytes(b"p"), bytes(&[0; 64])]),
        Value::Array(vec![ok_protected(), map(vec![]), int(1), bytes(&[0; 64])]),
        Value::Array(vec![ok_protected(), map(vec![]), bytes(b"p"), Value::Null]),
        // The protected header is not a map.
        Value::Array(vec![
            bytes(&hex("80")),
            map(vec![]),
            bytes(b"p"),
            bytes(&[0; 64]),
        ]),
        // A label that is neither an integer nor text.
        Value::Array(vec![
            ok_protected(),
            map(vec![(bytes(b"k"), int(0))]),
            bytes(b"p"),
            bytes(&[0; 64]),
        ]),
        Value::Array(vec![
            bytes(&map(vec![(Value::Bool(true), int(0))]).to_vec().unwrap()),
            map(vec![]),
            bytes(b"p"),
            bytes(&[0; 64]),
        ]),
        // The same label in both headers.
        Value::Array(vec![
            ok_protected(),
            map(vec![(int(1), int(-7))]),
            bytes(b"p"),
            bytes(&[0; 64]),
        ]),
    ];
    for case in cases {
        let err = CoseSign1::from_value(&case).unwrap_err();
        assert!(matches!(err, CoseError::Malformed(_)), "{case:?}: {err:?}");
    }
}

#[test]
fn rejects_duplicate_keys_in_headers() {
    let dup = || vec![(int(4), bytes(b"a")), (int(4), bytes(b"b"))];
    // Unprotected, built without decoding.
    let err = parse(
        bytes(&hex("a10126")),
        map(dup()),
        bytes(b"p"),
        bytes(&[0; 64]),
    )
    .unwrap_err();
    assert!(
        matches!(err, CoseError::Cbor(CborError::DuplicateKey)),
        "{err:?}"
    );
    // Protected, from the bytes (`a2 04 41 61 04 41 62`).
    let err = parse(
        bytes(&hex("a2044161044162")),
        map(vec![]),
        bytes(b"p"),
        bytes(&[0; 64]),
    )
    .unwrap_err();
    assert!(
        matches!(err, CoseError::Cbor(CborError::DuplicateKey)),
        "{err:?}"
    );
    // Inside a header value.
    let err = parse(
        bytes(&hex("a10126")),
        map(vec![(int(99), map(dup()))]),
        bytes(b"p"),
        bytes(&[0; 64]),
    )
    .unwrap_err();
    assert!(
        matches!(err, CoseError::Cbor(CborError::DuplicateKey)),
        "{err:?}"
    );
}

#[test]
fn an_empty_protected_header_is_empty() {
    let sign1 = parse(bytes(&[]), map(vec![]), bytes(b"p"), bytes(&[0; 64])).unwrap();
    assert!(sign1.protected().is_empty());
    assert!(sign1.protected_bytes().is_empty());
    assert_eq!(&sign1.to_vec()[..3], hex("8440a0"));
}

#[test]
fn a_protected_header_that_holds_an_empty_map_is_accepted() {
    // `41a0`: a byte string that holds the empty map.
    let sign1 = parse(bytes(&hex("a0")), map(vec![]), bytes(b"p"), bytes(&[0; 64])).unwrap();
    assert!(sign1.protected().is_empty());
    assert_eq!(sign1.protected_bytes(), hex("a0"));
    assert_eq!(&sign1.to_vec()[..3], hex("8441a0"));
}

#[test]
fn keeps_the_protected_bytes_as_received() {
    // Two protected maps that are valid but not what the encoder would write: keys not in
    // deterministic order (`{4: h'01', 1: -7}`) and a non-shortest head (`{1: -7}` with the key
    // as `1801`).
    for protected in ["a2044101 0126", "a1180126"] {
        let protected = hex(protected);
        let sign1 = parse(bytes(&protected), map(vec![]), bytes(b"p"), bytes(&[0; 64])).unwrap();
        assert_eq!(sign1.protected_bytes(), protected);
        let Value::Array(items) = Value::from_slice(&sign1.to_vec()).unwrap() else {
            panic!()
        };
        assert_eq!(items[0], bytes(&protected));
    }
}

// Builder checks

#[test]
fn the_builder_rejects_alg_and_shared_labels() {
    let with = |label: i64, value: Value| {
        let mut h = HeaderMap::new();
        h.insert(label, value);
        h
    };
    let err = Sign1Builder::new(b"p".to_vec())
        .protected(with(label::ALG, int(-7)))
        .unsigned(Algorithm::Es256)
        .unwrap_err();
    assert!(matches!(err, CoseError::InvalidHeader(_)), "{err:?}");
    let err = Sign1Builder::new(b"p".to_vec())
        .unprotected(with(label::ALG, int(-7)))
        .sign(&key(ES))
        .unwrap_err();
    assert!(matches!(err, CoseError::InvalidHeader(_)), "{err:?}");
    let err = Sign1Builder::new(b"p".to_vec())
        .protected(with(label::CONTENT_TYPE, int(0)))
        .unprotected(with(label::CONTENT_TYPE, int(1)))
        .sign(&key(ES))
        .unwrap_err();
    assert!(matches!(err, CoseError::InvalidHeader(_)), "{err:?}");
}

#[test]
fn headers_round_trip_through_the_builder() {
    let key = key(ES);
    let mut protected = HeaderMap::new();
    protected.insert(label::CONTENT_TYPE, Value::from("application/example"));
    let mut unprotected = HeaderMap::new();
    unprotected.set_kid(b"kid-1".to_vec());
    unprotected.insert("custom", Value::from(1));
    let sign1 = Sign1Builder::new(b"p".to_vec())
        .protected(protected)
        .unprotected(unprotected)
        .sign(&key)
        .unwrap();
    let decoded = CoseSign1::from_slice(&sign1.to_vec()).unwrap();
    assert_eq!(
        decoded.protected().algorithm().unwrap(),
        Some(Algorithm::Es256)
    );
    assert_eq!(
        decoded.protected().get(&Label::Int(label::CONTENT_TYPE)),
        Some(&Value::from("application/example"))
    );
    assert_eq!(decoded.unprotected().kid(), Some(&b"kid-1"[..]));
    assert_eq!(
        decoded.unprotected().get(&Label::from("custom")),
        Some(&Value::from(1))
    );
    decoded.verify(&key.verifying_key(), &[]).unwrap();
}

// F-14

#[test]
fn x5chain_is_written_and_read() {
    let one = CertificateChain::from_pem(LEAF_PEM).unwrap();
    let two = CertificateChain::from_pem(&format!("{LEAF_PEM}{CA_PEM}")).unwrap();

    let mut h = HeaderMap::new();
    h.set_x5chain(&one);
    assert_eq!(
        h.get(&Label::Int(label::X5CHAIN)),
        Some(&Value::Bytes(one.certificates()[0].clone()))
    );
    assert_eq!(h.x5chain().unwrap(), Some(one.clone()));

    let mut h = HeaderMap::new();
    h.set_x5chain(&two);
    let Some(Value::Array(items)) = h.get(&Label::Int(label::X5CHAIN)) else {
        panic!("not an array");
    };
    assert_eq!(items.len(), 2);
    assert_eq!(h.x5chain().unwrap(), Some(two));

    // An array of one is read as well.
    let mut h = HeaderMap::new();
    h.insert(
        label::X5CHAIN,
        Value::Array(vec![Value::Bytes(one.certificates()[0].clone())]),
    );
    assert_eq!(h.x5chain().unwrap(), Some(one));

    assert_eq!(HeaderMap::new().x5chain().unwrap(), None);
}

#[test]
fn x5chain_rejects_other_shapes() {
    for value in [
        Value::Array(vec![]),
        Value::Array(vec![Value::from(1)]),
        Value::Array(vec![bytes(b"x"), Value::from("t")]),
        Value::from("text"),
        Value::Null,
    ] {
        let mut h = HeaderMap::new();
        h.insert(label::X5CHAIN, value.clone());
        let err = h.x5chain().unwrap_err();
        assert!(
            matches!(err, CoseError::InvalidHeader("x5chain")),
            "{value:?}: {err:?}"
        );
    }
    // Bytes that are not a certificate are a jose error.
    let mut h = HeaderMap::new();
    h.insert(label::X5CHAIN, bytes(b"not a certificate"));
    assert!(matches!(h.x5chain().unwrap_err(), CoseError::Jose(_)));
}

#[test]
fn signing_checks_the_x5chain_key() {
    let chain = CertificateChain::from_pem(&format!("{LEAF_PEM}{CA_PEM}")).unwrap();
    let key = key(ES);
    // In either header.
    for protected in [true, false] {
        let build = |chain: &CertificateChain| {
            let builder = Sign1Builder::new(b"p".to_vec());
            if protected {
                builder.protected(header_with_chain(chain))
            } else {
                builder.unprotected(header_with_chain(chain))
            }
        };
        let sign1 = build(&chain).sign(&key).unwrap();
        let decoded = CoseSign1::from_slice(&sign1.to_vec()).unwrap();
        let headers = if protected {
            decoded.protected()
        } else {
            decoded.unprotected()
        };
        assert_eq!(headers.x5chain().unwrap(), Some(chain.clone()));
        decoded.verify(&key.verifying_key(), &[]).unwrap();

        let other = CertificateChain::from_pem(ES_B_CRT).unwrap();
        let err = build(&other).sign(&key).unwrap_err();
        assert!(matches!(err, CoseError::CertificateKeyMismatch), "{err:?}");
    }
    // A key with a kid still matches the certificate.
    let kid_key = key.with_kid(Kid::try_new("k".to_owned()).unwrap());
    let sign1 = Sign1Builder::new(b"p".to_vec())
        .unprotected(header_with_chain(&chain))
        .sign(&kid_key)
        .unwrap();
    sign1.verify(&kid_key.verifying_key(), &[]).unwrap();
}

// A malformed x5chain is rejected by the builder.
#[test]
fn the_builder_rejects_a_bad_x5chain() {
    let mut h = HeaderMap::new();
    h.insert(label::X5CHAIN, Value::Array(vec![]));
    let err = Sign1Builder::new(b"p".to_vec())
        .unprotected(h)
        .sign(&key(ES))
        .unwrap_err();
    assert!(
        matches!(err, CoseError::InvalidHeader("x5chain")),
        "{err:?}"
    );
}

#[test]
fn algorithm_values() {
    assert_eq!(Algorithm::Es256.value(), -7);
    assert_eq!(Algorithm::from_value(-7), Some(Algorithm::Es256));
    assert_eq!(Algorithm::from_value(-8), None);
}

#[test]
fn header_map_basics() {
    let mut h = HeaderMap::new();
    assert!(h.is_empty());
    assert_eq!(h.insert(label::KID, bytes(b"a")), None);
    assert_eq!(h.insert(label::KID, bytes(b"b")), Some(bytes(b"a")));
    h.insert("t", Value::Null);
    assert_eq!(h.len(), 2);
    assert_eq!(h.iter().count(), 2);
    assert_eq!(h.kid(), Some(&b"b"[..]));
    assert_eq!(h.remove(&Label::from("t")), Some(Value::Null));
    assert_eq!(h.remove(&Label::from("t")), None);
    h.insert(label::KID, Value::from(1));
    assert_eq!(h.kid(), None);
    assert_eq!(h.algorithm().unwrap(), None);
}
