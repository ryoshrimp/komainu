//! F-1..F-5, N-1, N-3, N-5: building, signing, reading back and verifying an `IssuerSigned`.

use komainu_cose::cbor::Value;
use komainu_cose::{CoseKey, CoseSign1};
use komainu_jose::x509::test_util::{DsOptions, TestCa, TestCurve};
use komainu_jose::{CertificateChain, SigningKey};
use komainu_mdoc::{
    IssuerSigned, IssuerSignedBuilder, MdocError, MobileSecurityObject, ValidityInfo,
};
use proptest::prelude::*;
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

const DOC_TYPE: &str = "org.iso.18013.5.1.mDL";
const NS: &str = "org.iso.18013.5.1";
const NS2: &str = "org.iso.18013.5.1.US";

struct Setup {
    key: SigningKey,
    chain: CertificateChain,
    device_key: CoseKey,
    validity: ValidityInfo,
}

fn setup() -> Setup {
    let now = OffsetDateTime::now_utc();
    let ca = TestCa::iaca(TestCurve::P256, now);
    let key = SigningKey::generate_es256().unwrap();
    let chain = ca.issue(&key.verifying_key(), &DsOptions::default(), now);
    let device = SigningKey::generate_es256().unwrap();
    Setup {
        key,
        chain,
        device_key: CoseKey::from_verifying_key(&device.verifying_key()).unwrap(),
        validity: ValidityInfo {
            signed: now,
            valid_from: now,
            valid_until: now + Duration::days(30),
        },
    }
}

fn date(s: &str) -> Value {
    Value::Tag(1004, Box::new(Value::from(s)))
}

fn nested() -> Value {
    Value::Map(vec![
        (Value::from("issue_date"), date("2020-01-01")),
        (Value::from("vehicle_category_code"), Value::from("A")),
    ])
}

fn builder(s: &Setup) -> IssuerSignedBuilder {
    IssuerSignedBuilder::new(DOC_TYPE, s.device_key.clone(), s.validity.clone())
        .element(NS, "birth_date", date("1990-05-06"))
        .element(NS, "portrait", Value::from(&[1u8, 2, 3][..]))
        .element(NS2, "driving_privileges", Value::Array(vec![nested()]))
}

fn signed() -> (Setup, IssuerSigned) {
    let s = setup();
    let issuer_signed = builder(&s).sign(&s.key, &s.chain).unwrap();
    (s, issuer_signed)
}

fn text(s: &str) -> Value {
    Value::from(s)
}

fn get<'a>(v: &'a mut Value, key: &str) -> &'a mut Value {
    let Value::Map(entries) = v else {
        panic!("not a map")
    };
    &mut entries.iter_mut().find(|(k, _)| *k == text(key)).unwrap().1
}

/// Decodes, applies `f` and encodes again.
fn tamper(bytes: &[u8], f: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut v = Value::from_slice(bytes).unwrap();
    f(&mut v);
    v.to_vec().unwrap()
}

/// The first `IssuerSignedItem` of `NS` as a mutable map.
fn first_item(v: &mut Value, f: impl FnOnce(&mut Value)) {
    let items = get(get(v, "nameSpaces"), NS);
    let Value::Array(items) = items else { panic!() };
    let mut item = items[0].unembed().unwrap();
    f(&mut item);
    items[0] = Value::embed(&item).unwrap();
}

#[test]
fn round_trip_and_verify() {
    let (s, issuer_signed) = signed();
    let bytes = issuer_signed.to_vec();
    let read = IssuerSigned::from_slice(&bytes).unwrap();
    let mso = read.verify(DOC_TYPE).unwrap();
    assert_eq!(mso.doc_type, DOC_TYPE);
    assert_eq!(mso.device_key, s.device_key);
    assert_eq!(read.to_vec(), bytes);

    let items = read.items().unwrap();
    let got: Vec<_> = items
        .iter()
        .map(|(ns, i)| {
            (
                ns.as_str(),
                i.element_identifier.as_str(),
                i.element_value.clone(),
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            (NS, "birth_date", date("1990-05-06")),
            (NS, "portrait", Value::from(&[1u8, 2, 3][..])),
            (NS2, "driving_privileges", Value::Array(vec![nested()])),
        ]
    );
    for (ns, item) in &items {
        assert_eq!(item.random.len(), 32);
        assert!(item.digest_id < 1 << 31);
        assert!(mso.value_digests[ns].contains_key(&item.digest_id));
    }
}

#[test]
fn digests_are_over_the_tag_24_item() {
    let (_, issuer_signed) = signed();
    let mso = issuer_signed.verify(DOC_TYPE).unwrap();
    let value = issuer_signed.to_value();
    let spaces = value.get(&text("nameSpaces")).unwrap().as_map().unwrap();
    let mut count = 0;
    for (ns, items) in spaces {
        let ns = ns.as_text().unwrap();
        for item in items.as_array().unwrap() {
            let encoded = item.to_vec().unwrap();
            assert_eq!(&encoded[..3], &[0xd8, 0x18, 0x58], "tag 24, then a bstr");
            let digest: [u8; 32] = Sha256::digest(&encoded).into();
            let id = item.unembed().unwrap();
            let id = id.get(&text("digestID")).unwrap().as_integer().unwrap();
            assert_eq!(
                mso.value_digests[ns][&u32::try_from(id.get()).unwrap()],
                digest
            );
            count += 1;
        }
    }
    assert_eq!(count, 3);
}

#[test]
fn digest_ids_are_unique_per_name_space() {
    let s = setup();
    let mut b = IssuerSignedBuilder::new(DOC_TYPE, s.device_key.clone(), s.validity.clone());
    for i in 0..200 {
        b = b.element(NS, format!("e{i}"), Value::from(i));
    }
    let issuer_signed = b.sign(&s.key, &s.chain).unwrap();
    let mso = issuer_signed.verify(DOC_TYPE).unwrap();
    assert_eq!(mso.value_digests[NS].len(), 200);
    let randoms: std::collections::HashSet<_> = issuer_signed
        .items()
        .unwrap()
        .into_iter()
        .map(|(_, i)| i.random)
        .collect();
    assert_eq!(randoms.len(), 200);
}

#[test]
fn mso_keys_and_types() {
    let s = setup();
    let status = Value::Map(vec![(
        text("status_list"),
        Value::Map(vec![
            (text("idx"), Value::from(7u64)),
            (text("uri"), text("https://x/s")),
        ]),
    )]);
    let issuer_signed = builder(&s)
        .status(status.clone())
        .sign(&s.key, &s.chain)
        .unwrap();
    let mso = issuer_signed.verify(DOC_TYPE).unwrap();
    assert_eq!(mso.status.as_ref(), Some(&status));

    let value = mso.to_value();
    let keys: Vec<_> = value
        .as_map()
        .unwrap()
        .iter()
        .map(|(k, _)| k.as_text().unwrap().to_owned())
        .collect();
    assert_eq!(
        keys,
        [
            "version",
            "digestAlgorithm",
            "valueDigests",
            "deviceKeyInfo",
            "docType",
            "validityInfo",
            "status"
        ]
    );
    assert_eq!(value.get(&text("version")), Some(&text("1.0")));
    assert_eq!(value.get(&text("digestAlgorithm")), Some(&text("SHA-256")));
    let device_key_info = value.get(&text("deviceKeyInfo")).unwrap();
    assert_eq!(
        device_key_info.get(&text("deviceKey")),
        Some(&s.device_key.to_value())
    );
    let validity = value.get(&text("validityInfo")).unwrap();
    for k in ["signed", "validFrom", "validUntil"] {
        let Some(Value::Tag(0, t)) = validity.get(&text(k)) else {
            panic!("{k}")
        };
        assert!(t.as_text().unwrap().ends_with('Z'));
    }
    let digests = value.get(&text("valueDigests")).unwrap();
    let ids = digests.get(&text(NS)).unwrap().as_map().unwrap();
    assert!(
        ids.iter()
            .all(|(k, v)| k.as_integer().is_some() && v.as_bytes().unwrap().len() == 32)
    );
    assert_eq!(MobileSecurityObject::from_value(&value).unwrap(), mso);
    // Without a status there is no `status` key.
    let (_, plain) = signed();
    assert!(
        plain
            .verify(DOC_TYPE)
            .unwrap()
            .to_value()
            .get(&text("status"))
            .is_none()
    );
}

#[test]
fn issuer_auth_layout_and_interop() {
    let (s, issuer_signed) = signed();
    let auth = issuer_signed.issuer_auth();
    // alg = ES256 protected, x5chain unprotected.
    assert_eq!(
        auth.protected().to_value(),
        Value::Map(vec![(Value::from(1i64), Value::from(-7i64))])
    );
    assert_eq!(auth.unprotected().len(), 1);
    assert_eq!(auth.unprotected().x5chain().unwrap().unwrap(), s.chain);
    // An independent read of issuerAuth.
    let sign1 = CoseSign1::from_slice(&auth.to_vec()).unwrap();
    sign1.verify(s.chain.leaf_key(), &[]).unwrap();
    assert_eq!(sign1.signature().len(), 64);
    // The payload is the MSO in tag 24.
    let payload = Value::from_slice(sign1.payload().unwrap()).unwrap();
    assert!(matches!(&payload, Value::Tag(24, b) if b.as_bytes().is_some()));
    assert_eq!(
        MobileSecurityObject::from_value(&payload.unembed().unwrap()).unwrap(),
        issuer_signed.verify(DOC_TYPE).unwrap()
    );
}

#[test]
fn external_signing() {
    let s = setup();
    let unsigned = builder(&s).prepare(&s.chain).unwrap();
    assert_eq!(unsigned.mso().doc_type, DOC_TYPE);
    let signature = s.key.sign_message(unsigned.to_be_signed()).unwrap();
    let issuer_signed = unsigned.attach_signature(&signature).unwrap();
    issuer_signed.verify(DOC_TYPE).unwrap();

    let unsigned = builder(&s).prepare(&s.chain).unwrap();
    let other = SigningKey::generate_es256().unwrap();
    let wrong = other.sign_message(unsigned.to_be_signed()).unwrap();
    assert!(matches!(
        unsigned.attach_signature(&wrong),
        Err(MdocError::Cose(_))
    ));

    // `sign` with a key that is not the certificate's key.
    assert!(matches!(
        builder(&s).sign(&other, &s.chain),
        Err(MdocError::Cose(_))
    ));
}

#[test]
fn verify_fails_on_changes() {
    let (_, issuer_signed) = signed();
    let bytes = issuer_signed.to_vec();
    let fails = |expected: fn(&MdocError) -> bool, b: Vec<u8>| {
        let error = IssuerSigned::from_slice(&b)
            .and_then(|i| i.verify(DOC_TYPE))
            .expect_err("verification must fail");
        expected(&error)
    };
    let digest: fn(&MdocError) -> bool = |e| matches!(e, MdocError::DigestMismatch(..));
    let cose: fn(&MdocError) -> bool = |e| matches!(e, MdocError::Cose(_));

    assert!(matches!(
        issuer_signed.verify("other.doctype"),
        Err(MdocError::DocTypeMismatch)
    ));

    // A changed value, random, digestID and identifier.
    assert!(matches!(
        IssuerSigned::from_slice(&tamper(&bytes, |v| first_item(v, |i| {
            *get(i, "elementValue") = date("1991-05-06");
        })))
        .unwrap()
        .verify(DOC_TYPE),
        Err(MdocError::DigestMismatch(..))
    ));
    assert!(fails(
        digest,
        tamper(&bytes, |v| first_item(v, |i| {
            *get(i, "random") = Value::from(vec![0u8; 32]);
        }))
    ));
    assert!(fails(
        digest,
        tamper(&bytes, |v| first_item(v, |i| {
            *get(i, "digestID") = Value::from(1u32 << 30);
        }))
    ));
    assert!(fails(
        digest,
        tamper(&bytes, |v| first_item(v, |i| {
            *get(i, "elementIdentifier") = text("family_name");
        }))
    ));

    // An added element.
    assert!(fails(
        digest,
        tamper(&bytes, |v| {
            let Value::Array(items) = get(get(v, "nameSpaces"), NS) else {
                panic!()
            };
            let extra = Value::embed(&Value::Map(vec![
                (text("digestID"), Value::from(5u32)),
                (text("random"), Value::from(vec![0u8; 32])),
                (text("elementIdentifier"), text("extra")),
                (text("elementValue"), Value::Bool(true)),
            ]))
            .unwrap();
            items.push(extra);
        })
    ));

    // A changed MSO (docType): the signature no longer verifies.
    assert!(fails(
        cose,
        tamper(&bytes, |v| {
            let auth = get(v, "issuerAuth");
            let Value::Array(parts) = auth else { panic!() };
            let mut mso = Value::from_slice(parts[2].as_bytes().unwrap())
                .unwrap()
                .unembed()
                .unwrap();
            *get(&mut mso, "docType") = text("other.doctype");
            parts[2] = Value::Bytes(Value::embed(&mso).unwrap().to_vec().unwrap());
        })
    ));
    // A changed signature.
    assert!(fails(
        cose,
        tamper(&bytes, |v| {
            let Value::Array(parts) = get(v, "issuerAuth") else {
                panic!()
            };
            let mut sig = parts[3].as_bytes().unwrap().to_vec();
            sig[10] ^= 1;
            parts[3] = Value::Bytes(sig);
        })
    ));
}

#[test]
fn an_mso_digest_that_changed_fails() {
    // Sign an MSO whose digest of one element is wrong, with a valid signature.
    let s = setup();
    let good = builder(&s).sign(&s.key, &s.chain).unwrap();
    let mut mso = good.verify(DOC_TYPE).unwrap();
    mso.value_digests
        .get_mut(NS)
        .unwrap()
        .values_mut()
        .next()
        .unwrap()[0] ^= 1;
    let mut value = good.to_value();
    let Value::Array(parts) = get(&mut value, "issuerAuth") else {
        panic!()
    };
    parts[2] = Value::Bytes(Value::embed(&mso.to_value()).unwrap().to_vec().unwrap());
    // Re-sign the changed payload.
    let sign1 = CoseSign1::from_value(&Value::Array(parts.clone())).unwrap();
    let rebuilt = komainu_cose::Sign1Builder::new(sign1.payload().unwrap())
        .unprotected(sign1.unprotected().clone())
        .sign(&s.key)
        .unwrap();
    *get(&mut value, "issuerAuth") = rebuilt.to_value();
    let read = IssuerSigned::from_slice(&value.to_vec().unwrap()).unwrap();
    assert!(matches!(
        read.verify(DOC_TYPE),
        Err(MdocError::DigestMismatch(..))
    ));
}

#[test]
fn selective_disclosure_is_allowed() {
    let (_, issuer_signed) = signed();
    let bytes = tamper(&issuer_signed.to_vec(), |v| {
        let Value::Array(items) = get(get(v, "nameSpaces"), NS) else {
            panic!()
        };
        items.pop();
    });
    let read = IssuerSigned::from_slice(&bytes).unwrap();
    assert_eq!(read.items().unwrap().len(), 2);
    read.verify(DOC_TYPE).unwrap();
}

#[test]
fn builder_errors() {
    let s = setup();
    let new = || IssuerSignedBuilder::new(DOC_TYPE, s.device_key.clone(), s.validity.clone());
    let prepare = |b: IssuerSignedBuilder| b.prepare(&s.chain).map(|_| ());
    assert!(matches!(prepare(new()), Err(MdocError::Empty)));
    assert!(matches!(
        prepare(new().element("", "a", Value::Null)),
        Err(MdocError::EmptyName)
    ));
    assert!(matches!(
        prepare(new().element(NS, "", Value::Null)),
        Err(MdocError::EmptyName)
    ));
    assert!(matches!(
        prepare(new().element(NS, "a", Value::Null).element(NS, "a", Value::Null)),
        Err(MdocError::DuplicateElement(n, i)) if n == NS && i == "a"
    ));
    // The same identifier in two name spaces is fine.
    prepare(
        new()
            .element(NS, "a", Value::Null)
            .element(NS2, "a", Value::Null),
    )
    .unwrap();

    let with = |signed: i64, from: i64, until: i64| {
        let t = s.validity.signed;
        let v = ValidityInfo {
            signed: t + Duration::seconds(signed),
            valid_from: t + Duration::seconds(from),
            valid_until: t + Duration::seconds(until),
        };
        IssuerSignedBuilder::new(DOC_TYPE, s.device_key.clone(), v).element(NS, "a", Value::Null)
    };
    prepare(with(0, 0, 10)).unwrap();
    prepare(with(0, 5, 10)).unwrap();
    for (a, b, c) in [(0, 0, 0), (1, 0, 10), (0, 10, 10), (0, 11, 10)] {
        assert!(
            matches!(prepare(with(a, b, c)), Err(MdocError::InvalidValidity)),
            "{a} {b} {c}"
        );
    }
}

#[test]
fn tdates_are_utc_seconds() {
    let s = setup();
    let base = OffsetDateTime::from_unix_timestamp(1796400123)
        .unwrap()
        .replace_nanosecond(987_654_000)
        .unwrap()
        .to_offset(time::UtcOffset::from_hms(9, 0, 0).unwrap());
    let v = ValidityInfo {
        signed: base,
        valid_from: base,
        valid_until: base + Duration::days(1),
    };
    let issuer_signed = IssuerSignedBuilder::new(DOC_TYPE, s.device_key.clone(), v)
        .element(NS, "a", Value::Null)
        .sign(&s.key, &s.chain)
        .unwrap();
    let mso = issuer_signed.verify(DOC_TYPE).unwrap();
    let info = mso.to_value();
    let validity = info.get(&text("validityInfo")).unwrap();
    assert_eq!(
        validity.get(&text("signed")),
        Some(&Value::Tag(0, Box::new(text("2026-12-04T16:02:03Z"))))
    );
    assert_eq!(
        validity.get(&text("validUntil")),
        Some(&Value::Tag(0, Box::new(text("2026-12-05T16:02:03Z"))))
    );
    assert_eq!(
        mso.validity_info.signed,
        OffsetDateTime::from_unix_timestamp(1796400123).unwrap()
    );
}

#[test]
fn from_slice_rejects_bad_shapes() {
    let (_, issuer_signed) = signed();
    let value = issuer_signed.to_value();
    let enc = |v: &Value| v.to_vec().unwrap();
    assert!(IssuerSigned::from_slice(&enc(&Value::Null)).is_err());
    // An extra key.
    let mut v = value.clone();
    let Value::Map(m) = &mut v else { panic!() };
    m.push((text("extra"), Value::Null));
    assert!(IssuerSigned::from_slice(&enc(&v)).is_err());
    // An element that is not tag 24.
    let bytes = tamper(&issuer_signed.to_vec(), |v| {
        let Value::Array(items) = get(get(v, "nameSpaces"), NS) else {
            panic!()
        };
        items[0] = Value::Bytes(vec![1]);
    });
    assert!(IssuerSigned::from_slice(&bytes).is_err());
    // No x5chain.
    let bytes = tamper(&issuer_signed.to_vec(), |v| {
        let Value::Array(parts) = get(v, "issuerAuth") else {
            panic!()
        };
        parts[1] = Value::Map(vec![]);
    });
    assert!(matches!(
        IssuerSigned::from_slice(&bytes).unwrap().verify(DOC_TYPE),
        Err(MdocError::Cose(_))
    ));
}

proptest! {
    #[test]
    fn arbitrary_bytes_do_not_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(read) = IssuerSigned::from_slice(&bytes) {
            let _ = read.items();
            let _ = read.verify(DOC_TYPE);
        }
    }

    #[test]
    fn mutated_issuer_signed_does_not_panic(index in 0usize..4096, xor in 1u8..=255) {
        let (_, issuer_signed) = fixture();
        let mut bytes = issuer_signed.to_vec();
        let i = index % bytes.len();
        bytes[i] ^= xor;
        if let Ok(read) = IssuerSigned::from_slice(&bytes) {
            let _ = read.items();
            let _ = read.verify(DOC_TYPE);
        }
    }
}

fn fixture() -> &'static (Setup, IssuerSigned) {
    static F: std::sync::OnceLock<(Setup, IssuerSigned)> = std::sync::OnceLock::new();
    F.get_or_init(signed)
}
