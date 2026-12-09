use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use komainu_jose::SigningKey;
use komainu_jose::jws::{self, SignOptions, VerifyOptions};
use komainu_sd_jwt::{Decoys, SdJwtBuilder, SdJwtError, UnsignedSdJwt};
use proptest::prelude::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn payload(u: &UnsignedSdJwt) -> Value {
    serde_json::from_slice(u.payload()).unwrap()
}

fn decode(d: &str) -> Value {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(d).unwrap()).unwrap()
}

fn sd(v: &Value) -> Vec<String> {
    v["_sd"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn f1_basic_build() {
    let u = SdJwtBuilder::new(json!({"given_name":"Alice","family_name":"Möbius"}))
        .disclosable("/family_name")
        .build()
        .unwrap();
    let p = payload(&u);
    assert!(p.get("family_name").is_none());
    assert_eq!(p["given_name"], "Alice");
    assert_eq!(p["_sd_alg"], "sha-256");
    let digests = sd(&p);
    assert!((2..=4).contains(&digests.len()));
    assert_eq!(u.disclosures().len(), 1);
    assert!(digests.iter().any(|d| d == u.disclosures()[0].digest()));
    assert_eq!(u.disclosures()[0].claim_name(), Some("family_name"));
}

#[test]
fn f2_digest_matches_disclosure() {
    let u = SdJwtBuilder::new(json!({"a": 1}))
        .disclosable("/a")
        .build()
        .unwrap();
    let d = &u.disclosures()[0];
    let expected = URL_SAFE_NO_PAD.encode(Sha256::digest(d.as_str().as_bytes()));
    assert_eq!(d.digest(), expected);
    let arr = decode(d.as_str());
    assert_eq!(arr.as_array().unwrap().len(), 3);
    assert_eq!(arr[1], "a");
    assert_eq!(arr[2], 1);
}

#[test]
fn f3_array_element() {
    let u = SdJwtBuilder::new(json!({"nationalities":["DE","FR","US"]}))
        .disclosable("/nationalities/1")
        .build()
        .unwrap();
    let p = payload(&u);
    let arr = p["nationalities"].as_array().unwrap();
    assert_eq!(arr[0], "DE");
    assert_eq!(arr[2], "US");
    assert_eq!(arr[1], json!({"...": u.disclosures()[0].digest()}));
    let d = decode(u.disclosures()[0].as_str());
    assert_eq!(d.as_array().unwrap().len(), 2);
    assert_eq!(d[1], "FR");
    assert_eq!(u.disclosures()[0].claim_name(), None);
    assert!(p.get("_sd").is_none(), "no object candidate, so no _sd");
}

#[test]
fn f4_recursive() {
    let u = SdJwtBuilder::new(json!({"address":{"street":"Main","city":"X"}}))
        .disclosables(["/address/street", "/address"])
        .build()
        .unwrap();
    let p = payload(&u);
    assert!(p.get("address").is_none());
    assert_eq!(u.disclosures().len(), 2);
    let addr = u
        .disclosures()
        .iter()
        .find(|d| d.claim_name() == Some("address"))
        .unwrap();
    let value = &decode(addr.as_str())[2];
    assert_eq!(value["city"], "X");
    assert!(value.get("street").is_none());
    let street = u
        .disclosures()
        .iter()
        .find(|d| d.claim_name() == Some("street"))
        .unwrap();
    assert!(sd(value).iter().any(|d| d == street.digest()));
    // deepest first
    assert_eq!(u.disclosures()[0].claim_name(), Some("street"));
}

#[test]
fn f4_skipped_ancestor() {
    let u = SdJwtBuilder::new(json!({"a":{"b":{"c":1}}}))
        .disclosables(["/a/b/c", "/a"])
        .build()
        .unwrap();
    let a = u
        .disclosures()
        .iter()
        .find(|d| d.claim_name() == Some("a"))
        .unwrap();
    let value = &decode(a.as_str())[2];
    assert!(value["b"]["_sd"].is_array());
    let c = u
        .disclosures()
        .iter()
        .find(|d| d.claim_name() == Some("c"))
        .unwrap();
    assert!(sd(&value["b"]).iter().any(|d| d == c.digest()));
    assert!(value.get("_sd").is_none());
}

#[test]
fn f4_object_in_array() {
    let u = SdJwtBuilder::new(json!({"arr":[{"x":1},{"y":2}]}))
        .disclosables(["/arr/0/x", "/arr/0"])
        .build()
        .unwrap();
    let el = u
        .disclosures()
        .iter()
        .find(|d| d.claim_name().is_none())
        .unwrap();
    let value = &decode(el.as_str())[1];
    let x = u
        .disclosures()
        .iter()
        .find(|d| d.claim_name() == Some("x"))
        .unwrap();
    assert!(sd(value).iter().any(|d| d == x.digest()));
    assert_eq!(payload(&u)["arr"][0], json!({"...": el.digest()}));
    assert_eq!(payload(&u)["arr"][1], json!({"y":2}));
}

#[test]
fn f5_decoys() {
    let claims = json!({"a":1,"b":2});
    for _ in 0..30 {
        let p = payload(
            &SdJwtBuilder::new(claims.clone())
                .disclosable("/a")
                .build()
                .unwrap(),
        );
        assert!((2..=4).contains(&sd(&p).len()));
    }
    let p = payload(
        &SdJwtBuilder::new(claims.clone())
            .disclosable("/a")
            .decoys(Decoys::None)
            .build()
            .unwrap(),
    );
    assert_eq!(sd(&p).len(), 1);
    let p = payload(
        &SdJwtBuilder::new(claims)
            .disclosable("/a")
            .decoys(Decoys::between(5, 5))
            .build()
            .unwrap(),
    );
    assert_eq!(sd(&p).len(), 6);
}

#[test]
fn f6_sd_sorted() {
    let claims: Value = (0..20).map(|i| (format!("k{i}"), json!(i))).collect();
    let b = SdJwtBuilder::new(claims).disclosables((0..20).map(|i| format!("/k{i}")));
    let p = payload(&b.build().unwrap());
    let digests = sd(&p);
    let mut sorted = digests.clone();
    sorted.sort();
    assert_eq!(digests, sorted);
}

fn es256() -> SigningKey {
    SigningKey::generate_es256().unwrap()
}

#[test]
fn f7_holder_key() {
    let vk = es256().verifying_key();
    let u = SdJwtBuilder::new(json!({"a":1}))
        .holder_key(&vk)
        .build()
        .unwrap();
    let p = payload(&u);
    let expected: Value = serde_json::from_str(&vk.to_jwk()).unwrap();
    assert_eq!(p["cnf"], json!({"jwk": expected}));
    assert!(p.get("_sd").is_none());
    assert_eq!(p["_sd_alg"], "sha-256");
}

#[test]
fn f8_sign() {
    let key = es256();
    let u = SdJwtBuilder::new(json!({"a":1,"b":2}))
        .disclosables(["/a", "/b"])
        .build()
        .unwrap();
    let sd_jwt = u
        .sign(&key, &SignOptions::new().typ("example+sd-jwt"))
        .unwrap();
    let compact = sd_jwt.to_compact_string();
    let parts: Vec<&str> = compact.split('~').collect();
    assert_eq!(parts.len(), 4);
    assert_eq!(parts[3], "");
    assert_eq!(parts[0], sd_jwt.issuer_signed_jwt());
    assert_eq!(parts[1], sd_jwt.disclosures()[0].as_str());
    let verified = jws::verify(parts[0], &[key.verifying_key()], &VerifyOptions::new()).unwrap();
    assert_eq!(verified.header.typ(), Some("example+sd-jwt"));

    let none = SdJwtBuilder::new(json!({"a":1})).build().unwrap();
    let compact = none
        .sign(&key, &SignOptions::new())
        .unwrap()
        .to_compact_string();
    assert!(compact.ends_with('~') && compact.matches('~').count() == 1);
}

#[test]
fn f9_attach() {
    let key = es256();
    let u = SdJwtBuilder::new(json!({"a":1}))
        .disclosable("/a")
        .build()
        .unwrap();
    let jws = jws::sign(u.payload(), &key, &SignOptions::new()).unwrap();
    let sd_jwt = u.clone().attach(jws.clone()).unwrap();
    assert_eq!(sd_jwt.issuer_signed_jwt(), jws);

    let other = jws::sign(b"{}", &key, &SignOptions::new()).unwrap();
    for bad in [other, "a.b".to_owned(), "a.b.c.d".to_owned(), String::new()] {
        assert!(matches!(
            u.clone().attach(bad),
            Err(SdJwtError::JwsMismatch)
        ));
    }
    let p = URL_SAFE_NO_PAD.encode(u.payload());
    let h = URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#);
    assert!(matches!(
        u.attach(format!("{h}.{p}.c2ln")),
        Err(SdJwtError::JwsMismatch)
    ));
}

fn err(b: SdJwtBuilder) -> SdJwtError {
    b.build().unwrap_err()
}

#[test]
fn f10_rejections() {
    let claims = json!({"a":1,"nested":{"x":[1,2]},"aud":["v1","v2"],"s":"x"});
    let b = || SdJwtBuilder::new(claims.clone());
    assert!(matches!(
        err(SdJwtBuilder::new(json!([1]))),
        SdJwtError::ClaimsNotObject
    ));
    for k in ["_sd", "...", "_sd_alg"] {
        let e = err(SdJwtBuilder::new(json!({"n":[{k:1}]})));
        match e {
            SdJwtError::ReservedClaimName { pointer, name } => {
                assert_eq!(pointer, format!("/n/0/{k}"));
                assert_eq!(name, k);
            }
            e => panic!("{e:?}"),
        }
    }
    let vk = es256().verifying_key();
    assert!(matches!(
        err(SdJwtBuilder::new(json!({"cnf":{}})).holder_key(&vk)),
        SdJwtError::CnfConflict
    ));
    assert!(matches!(
        err(b().disclosable("a")),
        SdJwtError::InvalidPointer { .. }
    ));
    assert!(matches!(
        err(b().disclosable("/a~2")),
        SdJwtError::InvalidPointer { .. }
    ));
    assert!(matches!(
        err(b().disclosable("/nested/x/01")),
        SdJwtError::InvalidPointer { .. }
    ));
    assert!(matches!(
        err(b().disclosable("/nested/x/-")),
        SdJwtError::InvalidPointer { .. }
    ));
    assert!(matches!(err(b().disclosable("")), SdJwtError::RootPointer));
    assert!(matches!(
        err(b().disclosable("/zz")),
        SdJwtError::PointerNotFound { .. }
    ));
    assert!(matches!(
        err(b().disclosable("/nested/x/2")),
        SdJwtError::PointerNotFound { .. }
    ));
    assert!(matches!(
        err(b().disclosable("/a/b")),
        SdJwtError::PointerNotFound { .. }
    ));
    match err(b().disclosable("/a").disclosable("/s").disclosable("/a")) {
        SdJwtError::DuplicatePointer { pointer } => assert_eq!(pointer, "/a"),
        e => panic!("{e:?}"),
    }
    for (ptr, name) in [
        ("/iss", "iss"),
        ("/exp", "exp"),
        ("/nbf", "nbf"),
        ("/cnf", "cnf"),
        ("/cnf/jwk", "cnf"),
        ("/cnf/jwk/x", "cnf"),
        ("/aud", "aud"),
        ("/aud/0/x", "aud"),
    ] {
        match err(b().disclosable(ptr)) {
            SdJwtError::CriticalClaim { name: n } => assert_eq!(n, name, "{ptr}"),
            e => panic!("{ptr}: {e:?}"),
        }
    }
    assert!(matches!(
        err(SdJwtBuilder::new(json!({"aud":"v"})).disclosable("/aud/0")),
        SdJwtError::CriticalClaim { .. }
    ));
    assert!(matches!(
        err(b().disclosable("/a").decoys(Decoys::between(3, 2))),
        SdJwtError::InvalidDecoys { min: 3, max: 2 }
    ));
    assert!(b().disclosable("/aud/0").build().is_ok());
}

#[test]
fn n3_no_leaks() {
    let u = SdJwtBuilder::new(json!({"secret":"hunter2"}))
        .disclosable("/secret")
        .build()
        .unwrap();
    let key = es256();
    let sd_jwt = u.clone().sign(&key, &SignOptions::new()).unwrap();
    let encoded = u.disclosures()[0].as_str().to_owned();
    let salt = decode(&encoded)[0].as_str().unwrap().to_owned();
    for text in [
        format!("{u:?}"),
        format!("{sd_jwt:?}"),
        format!("{:?}", u.disclosures()),
    ] {
        assert!(!text.contains("hunter2") && !text.contains(&salt) && !text.contains(&encoded));
    }
    let e = SdJwtBuilder::new(json!({"secret":"hunter2"}))
        .disclosable("/nope")
        .build()
        .unwrap_err();
    assert!(!e.to_string().contains("hunter2"));
}

// F-11

fn restore(v: &Value, ds: &HashMap<String, Value>) -> Value {
    match v {
        Value::Object(map) => {
            if map.len() == 1
                && let Some(Value::String(digest)) = map.get("...")
                && let Some(d) = ds.get(digest)
            {
                return restore(&d[1], ds);
            }
            let mut out = serde_json::Map::new();
            for (k, child) in map {
                if k == "_sd" {
                    for digest in child.as_array().unwrap() {
                        if let Some(d) = ds.get(digest.as_str().unwrap()) {
                            out.insert(d[1].as_str().unwrap().to_owned(), restore(&d[2], ds));
                        }
                    }
                } else {
                    out.insert(k.clone(), restore(child, ds));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(|i| restore(i, ds)).collect()),
        other => other.clone(),
    }
}

fn restore_all(u: &UnsignedSdJwt, holder: bool) -> Value {
    let ds: HashMap<String, Value> = u
        .disclosures()
        .iter()
        .map(|d| (d.digest().to_owned(), decode(d.as_str())))
        .collect();
    let mut p = payload(u);
    p.as_object_mut().unwrap().remove("_sd_alg").unwrap();
    if holder {
        p.as_object_mut().unwrap().remove("cnf").unwrap();
    }
    restore(&p, &ds)
}

fn json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::from),
        any::<i32>().prop_map(Value::from),
        "[a-zé ]{0,6}".prop_map(Value::from),
    ];
    leaf.prop_recursive(3, 24, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            prop::collection::btree_map("k[a-z/~]{0,2}", inner, 0..4)
                .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

fn escape(k: &str) -> String {
    k.replace('~', "~0").replace('/', "~1")
}

fn paths(v: &Value, prefix: &str, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, c) in m {
                let p = format!("{prefix}/{}", escape(k));
                out.push(p.clone());
                paths(c, &p, out);
            }
        }
        Value::Array(a) => {
            for (i, c) in a.iter().enumerate() {
                let p = format!("{prefix}/{i}");
                out.push(p.clone());
                paths(c, &p, out);
            }
        }
        _ => {}
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn f11_round_trip(
        claims in prop::collection::btree_map("k[a-z/~]{0,2}", json_value(), 0..5),
        mask in prop::collection::vec(any::<bool>(), 64),
        holder in any::<bool>(),
    ) {
        let claims = Value::Object(claims.into_iter().collect());
        let mut all = Vec::new();
        paths(&claims, "", &mut all);
        let chosen: Vec<String> = all
            .into_iter()
            .enumerate()
            .filter(|(i, _)| mask[i % 64])
            .map(|(_, p)| p)
            .collect();
        let mut b = SdJwtBuilder::new(claims.clone()).disclosables(chosen.clone());
        if holder {
            b = b.holder_key(&es256_pub());
        }
        let u = b.build().unwrap();
        prop_assert_eq!(u.disclosures().len(), chosen.len());
        prop_assert_eq!(restore_all(&u, holder), claims);
    }
}

fn es256_pub() -> komainu_jose::VerifyingKey {
    use std::sync::OnceLock;
    static KEY: OnceLock<komainu_jose::VerifyingKey> = OnceLock::new();
    KEY.get_or_init(|| es256().verifying_key()).clone()
}
