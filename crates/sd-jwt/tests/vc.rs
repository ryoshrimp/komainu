use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use komainu_jose::jws::{self, SignOptions, VerifyOptions};
use komainu_jose::{CertificateChain, JoseError, Secret, SigningKey};
use komainu_sd_jwt::vc::{SdJwtVcBuilder, TYP, UnsignedSdJwtVc};
use komainu_sd_jwt::{Decoys, SdJwtError};
use serde_json::{Map, Value, json};
use time::OffsetDateTime;

const VCT: &str = "https://credentials.example/identity";

fn key(pem: &str) -> SigningKey {
    SigningKey::from_pkcs8_pem(&Secret::new(pem.to_owned())).unwrap()
}

fn es256() -> SigningKey {
    key(include_str!("fixtures/es256.pem"))
}

fn payload(u: &UnsignedSdJwtVc) -> Value {
    serde_json::from_slice(u.payload()).unwrap()
}

fn base() -> SdJwtVcBuilder {
    SdJwtVcBuilder::new(VCT, json!({"given_name": "Alice"}))
}

fn at(secs: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(secs).unwrap()
}

#[test]
fn f1_vct_and_disclosure() {
    let u = base().disclosable("/given_name").build().unwrap();
    let p = payload(&u);
    assert_eq!(p["vct"], VCT);
    assert_eq!(p["_sd_alg"], "sha-256");
    assert!(p["_sd"].is_array());
    assert!(p.get("given_name").is_none());
    assert_eq!(u.disclosures().len(), 1);
}

#[test]
fn f2_setters() {
    let mut status = Map::new();
    status.insert("status_list".to_owned(), json!({"idx": 1}));
    let p = payload(
        &base()
            .issuer("https://other.example")
            .issuer("https://issuer.example")
            .subject("user-1")
            .issued_at(at(1_700_000_000))
            .not_before(at(1_700_000_001))
            .expires_at(
                OffsetDateTime::from_unix_timestamp_nanos(1_800_000_000_999_999_999).unwrap(),
            )
            .vct_integrity("sha256-abc=")
            .aka_vcts(["a"])
            .aka_vcts(["https://credentials.example/base"])
            .status(status)
            .build()
            .unwrap(),
    );
    assert_eq!(p["iss"], "https://issuer.example");
    assert_eq!(p["sub"], "user-1");
    assert_eq!(p["iat"], 1_700_000_000);
    assert_eq!(p["nbf"], 1_700_000_001);
    assert_eq!(p["exp"], 1_800_000_000);
    assert_eq!(p["vct#integrity"], "sha256-abc=");
    assert_eq!(p["aka_vcts"], json!(["https://credentials.example/base"]));
    assert_eq!(p["status"], json!({"status_list": {"idx": 1}}));
    let p = payload(&base().build().unwrap());
    for name in [
        "iss",
        "sub",
        "iat",
        "nbf",
        "exp",
        "vct#integrity",
        "aka_vcts",
        "status",
        "cnf",
    ] {
        assert!(p.get(name).is_none(), "{name}");
    }
}

#[test]
fn f3_claim_conflict() {
    for name in [
        "vct",
        "vct#integrity",
        "aka_vcts",
        "iss",
        "sub",
        "iat",
        "nbf",
        "exp",
        "cnf",
        "status",
    ] {
        let err = SdJwtVcBuilder::new(VCT, json!({ name: 1 }))
            .build()
            .unwrap_err();
        assert!(
            matches!(&err, SdJwtError::VcClaimConflict { name: n } if n == name),
            "{name}"
        );
    }
    // Nested names are fine.
    let b = SdJwtVcBuilder::new(VCT, json!({"address": {"iss": "x"}}));
    assert!(b.build().is_ok());
}

fn invalid(b: SdJwtVcBuilder, expected: &str) {
    match b.build() {
        Err(SdJwtError::InvalidVcClaim { name }) => assert_eq!(name, expected),
        other => panic!("{expected}: {other:?}"),
    }
}

#[test]
fn f4_value_checks() {
    invalid(SdJwtVcBuilder::new("", json!({})), "vct");
    invalid(SdJwtVcBuilder::new("a\u{7f}b", json!({})), "vct");
    invalid(SdJwtVcBuilder::new("a\u{85}b", json!({})), "vct");
    invalid(base().issuer("").subject("ok"), "iss");
    invalid(base().issuer("a\nb"), "iss");
    invalid(base().subject(""), "sub");
    invalid(base().subject("a\u{0}"), "sub");
    invalid(base().aka_vcts(Vec::<String>::new()), "aka_vcts");
    invalid(base().aka_vcts([""]), "aka_vcts");
    invalid(base().aka_vcts(["a\tb"]), "aka_vcts");
    invalid(base().aka_vcts([VCT]), "aka_vcts");
    invalid(base().aka_vcts(["a", "b", "a"]), "aka_vcts");
    invalid(base().status(Map::new()), "status");
    for bad in [
        "",
        " ",
        "sha1-abc",
        "sha256",
        "sha256-",
        "sha256-a!c",
        "sha256-a=b",
        "sha256-a===",
        "sha256-abc sha1-abc",
        "sha256-abc?a b ",
        "sha256-abc?é",
    ] {
        invalid(base().vct_integrity(bad), "vct#integrity");
    }
    for good in [
        "sha256-abc=",
        " sha384-a+/-_== \tsha512-xyz ",
        "sha256-abc?foo?bar",
        "sha256-abc?",
    ] {
        base()
            .vct_integrity(good)
            .build()
            .unwrap_or_else(|e| panic!("{good}: {e}"));
    }
}

#[test]
fn f5_critical_claims() {
    let claims = json!({"address": {"x": 1}});
    let mut status = Map::new();
    status.insert("status_list".to_owned(), json!({"idx": 1}));
    for pointer in [
        "/vct",
        "/vct#integrity",
        "/aka_vcts",
        "/aka_vcts/0",
        "/status",
        "/status/status_list",
        "/iss",
        "/nbf",
        "/exp",
        "/cnf",
    ] {
        let b = SdJwtVcBuilder::new(VCT, claims.clone())
            .issuer("i")
            .vct_integrity("sha256-a")
            .aka_vcts(["a"])
            .status(status.clone())
            .disclosable(pointer);
        let name = pointer[1..].split('/').next().unwrap().to_owned();
        match b.build() {
            Err(SdJwtError::CriticalClaim { name: n }) => assert_eq!(n, name, "{pointer}"),
            other => panic!("{pointer}: {other:?}"),
        }
    }
    let u = base()
        .subject("user-1")
        .issued_at(at(1_700_000_000))
        .disclosables(["/sub", "/iat"])
        .build()
        .unwrap();
    let p = payload(&u);
    assert!(p.get("sub").is_none() && p.get("iat").is_none());
    assert_eq!(u.disclosures().len(), 2);
}

fn has_sd(v: &Value) -> bool {
    match v {
        Value::Object(m) => m.contains_key("_sd") || m.values().any(has_sd),
        Value::Array(a) => a.iter().any(has_sd),
        _ => false,
    }
}

#[test]
fn f6_no_sd_without_disclosables() {
    for decoys in [Decoys::default(), Decoys::between(2, 3), Decoys::None] {
        let u = SdJwtVcBuilder::new(VCT, json!({"a": {"b": 1}}))
            .decoys(decoys)
            .build()
            .unwrap();
        assert!(!has_sd(&payload(&u)));
        assert!(u.disclosures().is_empty());
        let sd_jwt = u.sign(&es256()).unwrap();
        assert_eq!(
            sd_jwt.to_compact_string(),
            format!("{}~", sd_jwt.issuer_signed_jwt())
        );
    }
}

#[test]
fn f7_holder_key() {
    let holder = es256().verifying_key();
    let p = payload(&base().holder_key(&holder).build().unwrap());
    let jwk: Value = serde_json::from_str(&holder.to_jwk()).unwrap();
    assert_eq!(p["cnf"], json!({ "jwk": jwk }));
    assert!(payload(&base().build().unwrap()).get("cnf").is_none());
}

fn header(jws: &str) -> Value {
    let part = jws.split('.').next().unwrap();
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(part)
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[test]
fn f8_typ_dc_sd_jwt() {
    let key = es256();
    let sd_jwt = base().build().unwrap().sign(&key).unwrap();
    let h = header(sd_jwt.issuer_signed_jwt());
    assert_eq!(h, json!({"alg": "ES256", "typ": "dc+sd-jwt"}));
    jws::verify(
        sd_jwt.issuer_signed_jwt(),
        &[key.verifying_key()],
        &VerifyOptions::new().require_typ(TYP),
    )
    .unwrap();

    let kid = komainu_jose::Kid::try_new("k1".to_owned()).unwrap();
    let key = es256().with_kid(kid);
    let sd_jwt = base().build().unwrap().sign(&key).unwrap();
    assert_eq!(header(sd_jwt.issuer_signed_jwt())["kid"], "k1");
}

fn chain(leaf: &str, rest: &str) -> CertificateChain {
    CertificateChain::from_pem(&format!("{leaf}{rest}")).unwrap()
}

#[test]
fn f9_x5c() {
    let leaf = include_str!("fixtures/x5c/es256.crt.pem");
    let ca = include_str!("fixtures/x5c/ca.crt.pem");
    let chain = chain(leaf, ca);
    let key = es256();
    let unsigned = base().build().unwrap();
    let expected_payload = unsigned.payload().to_vec();
    let sd_jwt = unsigned.sign_with_x5c(&key, &chain).unwrap();
    let h = header(sd_jwt.issuer_signed_jwt());
    let expected: Vec<String> = chain
        .certificates()
        .iter()
        .map(|c| STANDARD.encode(c))
        .collect();
    assert_eq!(h["x5c"], json!(expected));
    assert_eq!(h["typ"], "dc+sd-jwt");
    let verified = jws::verify(
        sd_jwt.issuer_signed_jwt(),
        &[key.verifying_key()],
        &VerifyOptions::new()
            .require_typ(TYP)
            .max_token_len(16 * 1024),
    )
    .unwrap();
    assert_eq!(verified.payload, expected_payload);

    let other = key_b();
    let err = base()
        .build()
        .unwrap()
        .sign_with_x5c(&other, &chain)
        .unwrap_err();
    assert!(matches!(
        err,
        SdJwtError::Jose(JoseError::CertificateKeyMismatch)
    ));
    let err = base()
        .build()
        .unwrap()
        .sign_with_x5c(&key, &chain_b())
        .unwrap_err();
    assert!(matches!(
        err,
        SdJwtError::Jose(JoseError::CertificateKeyMismatch)
    ));
}

fn key_b() -> SigningKey {
    key(include_str!("fixtures/es256b.pem"))
}

fn chain_b() -> CertificateChain {
    CertificateChain::from_pem(include_str!("fixtures/x5c/es256b.crt.pem")).unwrap()
}

#[test]
fn f10_attach() {
    let key = es256();
    let sign = |typ: Option<&str>, payload: &[u8]| {
        let opts = typ.map_or_else(SignOptions::new, |t| SignOptions::new().typ(t));
        jws::sign(payload, &key, &opts).unwrap()
    };
    let unsigned = base().disclosable("/given_name").build().unwrap();
    let p = unsigned.payload().to_vec();

    let ok = unsigned
        .clone()
        .attach(sign(Some("dc+sd-jwt"), &p))
        .unwrap();
    assert_eq!(ok.disclosures().len(), 1);
    unsigned
        .clone()
        .attach(sign(Some("application/DC+SD-JWT"), &p))
        .unwrap();

    for typ in [None, Some("vc+sd-jwt")] {
        let err = unsigned.clone().attach(sign(typ, &p)).unwrap_err();
        assert!(matches!(err, SdJwtError::TypMismatch), "{typ:?}");
    }
    let err = unsigned
        .clone()
        .attach(sign(Some("dc+sd-jwt"), b"{}"))
        .unwrap_err();
    assert!(matches!(err, SdJwtError::JwsMismatch));
    let err = unsigned.attach("not a jws").unwrap_err();
    assert!(matches!(err, SdJwtError::JwsMismatch));
}

#[test]
fn n1_debug_and_errors_hide_values() {
    let mut status = Map::new();
    status.insert("secret".to_owned(), json!("secret-status"));
    let b = SdJwtVcBuilder::new(VCT, json!({"x": "secret-x"}))
        .subject("secret-sub")
        .status(status)
        .disclosable("/x");
    let d = format!("{b:?}");
    assert!(!d.contains("secret-"), "{d}");
    assert!(d.contains(VCT));
    let u = b.build().unwrap();
    assert!(!format!("{u:?}").contains("secret-"));

    let e = SdJwtVcBuilder::new(VCT, json!({"iss": "secret-iss"}))
        .build()
        .unwrap_err();
    assert!(!e.to_string().contains("secret-"));
    let e = base()
        .subject("")
        .issuer("secret-iss\n")
        .build()
        .unwrap_err();
    assert!(!e.to_string().contains("secret-"));
}
