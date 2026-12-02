use std::time::Duration;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use komainu_jose::jws::{self, SignOptions};
use komainu_jose::{Kid, RsaKeySize, SigningKey};
use komainu_vci::{
    CredentialConfiguration, CredentialIssuerMetadata, NonceIssuer, NonceKey, ProofContext,
    ProofError, ProofVerifier,
};
use serde_json::{Value, json};
use time::OffsetDateTime;

const ISSUER: &str = "https://issuer.example";
const NOW: i64 = 1_800_000_000;

fn at(secs: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(secs).unwrap()
}

fn nonces() -> NonceIssuer {
    NonceIssuer::new(NonceKey::from_bytes(&[9u8; 32]).unwrap())
}

fn verifier() -> ProofVerifier {
    let metadata = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "es",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/es").key_binding(["ES256"]),
        )
        .credential_configuration(
            "rs",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/rs").key_binding(["RS256"]),
        )
        .credential_configuration(
            "plain",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/plain"),
        )
        .build()
        .unwrap();
    ProofVerifier::new(&metadata, nonces())
}

fn nonce(issued: i64) -> String {
    nonces().issue(at(issued)).unwrap()
}

fn claims() -> Value {
    json!({ "aud": ISSUER, "iat": NOW, "nonce": nonce(NOW) })
}

fn sign_with(key: &SigningKey, payload: &[u8]) -> String {
    let options = SignOptions::new().typ("openid4vci-proof+jwt").embed_jwk();
    jws::sign(payload, key, &options).unwrap()
}

fn sign(key: &SigningKey, claims: &Value) -> String {
    sign_with(key, &serde_json::to_vec(claims).unwrap())
}

fn es_proof(claims: &Value) -> String {
    sign(&SigningKey::generate_es256().unwrap(), claims)
}

fn verify(proof: &str) -> Result<(), ProofError> {
    verifier()
        .verify("es", proof, &ProofContext::anonymous(), at(NOW))
        .map(|_| ())
}

fn invalid(reason: &'static str) -> Result<(), ProofError> {
    Err(ProofError::InvalidProof { reason })
}

/// Replaces the header of a token with `header`, keeping the rest.
fn with_header(token: &str, header: &Value) -> String {
    let rest = token.split_once('.').unwrap().1;
    format!("{}.{rest}", B64.encode(serde_json::to_vec(header).unwrap()))
}

fn header_of(token: &str) -> Value {
    let h = B64.decode(token.split('.').next().unwrap()).unwrap();
    serde_json::from_slice(&h).unwrap()
}

#[test]
fn valid_proofs_pass() {
    let v = verifier();
    let es = SigningKey::generate_es256().unwrap();
    let rs = SigningKey::generate_rsa(RsaKeySize::Bits2048).unwrap();
    for (id, key) in [("es", &es), ("rs", &rs)] {
        for iss in [None, Some("wallet")] {
            let mut c = claims();
            let ctx = match iss {
                Some(i) => {
                    c["iss"] = json!(i);
                    ProofContext::client(i)
                }
                None => ProofContext::anonymous(),
            };
            let proof = sign(key, &c);
            let ok = v.verify(id, &proof, &ctx, at(NOW)).unwrap();
            assert_eq!(
                ok.key().jwk_thumbprint(),
                key.verifying_key().jwk_thumbprint()
            );
            assert_eq!(ok.issued_at(), at(NOW));
            assert_eq!(ok.issuer(), iss);
        }
    }
    // A client context allows a proof without `iss`.
    let ok = v
        .verify(
            "es",
            &es_proof(&claims()),
            &ProofContext::client("w"),
            at(NOW),
        )
        .unwrap();
    assert_eq!(ok.issuer(), None);
}

#[test]
fn configuration_errors() {
    let v = verifier();
    let proof = es_proof(&claims());
    let ctx = ProofContext::anonymous();
    let e = v.verify("nope", &proof, &ctx, at(NOW)).unwrap_err();
    assert_eq!(e, ProofError::UnknownCredentialConfiguration);
    assert_eq!(e.error_code(), "unknown_credential_configuration");
    let e = v.verify("plain", &proof, &ctx, at(NOW)).unwrap_err();
    assert_eq!(e, ProofError::KeyBindingNotSupported);
    assert_eq!(e.error_code(), "invalid_credential_request");
}

#[test]
fn malformed_and_oversized() {
    assert_eq!(verify("not a jwt"), invalid("malformed"));
    let big = es_proof(&json!({ "pad": "a".repeat(9000) }));
    assert_eq!(verify(&big), invalid("malformed"));
    let good = es_proof(&claims());
    let crit = with_header(&good, &json!({"alg": "ES256", "crit": ["x"], "x": 1}));
    assert_eq!(verify(&crit), invalid("malformed"));
    let none = with_header(&good, &json!({"alg": "none"}));
    assert_eq!(verify(&none), invalid("alg"));
}

#[test]
fn alg_not_allowed() {
    let rs = sign(
        &SigningKey::generate_rsa(RsaKeySize::Bits2048).unwrap(),
        &claims(),
    );
    assert_eq!(verify(&rs), invalid("alg"));
}

#[test]
fn kid_is_rejected() {
    let key = SigningKey::generate_es256()
        .unwrap()
        .with_kid(Kid::try_new("k".to_owned()).unwrap());
    assert_eq!(verify(&sign(&key, &claims())), invalid("kid"));
}

#[test]
fn typ_is_required() {
    let key = SigningKey::generate_es256().unwrap();
    let payload = serde_json::to_vec(&claims()).unwrap();
    let no_typ = jws::sign(&payload, &key, &SignOptions::new().embed_jwk()).unwrap();
    assert_eq!(verify(&no_typ), invalid("typ"));
    let wrong = jws::sign(&payload, &key, &SignOptions::new().typ("JWT").embed_jwk()).unwrap();
    assert_eq!(verify(&wrong), invalid("typ"));
}

#[test]
fn jwk_problems() {
    let good = es_proof(&claims());
    let header = header_of(&good);
    let mut no_jwk = header.clone();
    no_jwk.as_object_mut().unwrap().remove("jwk");
    assert_eq!(verify(&with_header(&good, &no_jwk)), invalid("jwk"));
    let mut private = header.clone();
    private["jwk"]["d"] = json!("AAAA");
    assert_eq!(verify(&with_header(&good, &private)), invalid("jwk"));
    let mut x5c = header.clone();
    x5c["x5c"] = json!([]);
    assert_eq!(verify(&with_header(&good, &x5c)), invalid("jwk"));
    let mut not_object = header;
    not_object["jwk"] = json!("x");
    assert_eq!(verify(&with_header(&good, &not_object)), invalid("jwk"));
}

#[test]
fn signature_problems() {
    let key = SigningKey::generate_es256().unwrap();
    let a = sign(&key, &claims());
    let b = sign(&key, &json!({ "aud": "https://other.example" }));
    let forged = format!(
        "{}.{}.{}",
        a.split('.').next().unwrap(),
        b.split('.').nth(1).unwrap(),
        a.split('.').nth(2).unwrap()
    );
    assert_eq!(verify(&forged), invalid("signature"));
    // `alg` and the key type disagree.
    let mut header = header_of(&a);
    header["alg"] = json!("RS256");
    let rs_header = with_header(&a, &header);
    let rs_verifier = verifier();
    assert_eq!(
        rs_verifier
            .verify("rs", &rs_header, &ProofContext::anonymous(), at(NOW))
            .unwrap_err(),
        ProofError::InvalidProof {
            reason: "signature"
        }
    );
}

#[test]
fn claims_problems() {
    let key = SigningKey::generate_es256().unwrap();
    for payload in [
        &b"[]"[..],
        b"\"x\"",
        b"not json",
        br#"{"aud":"a","aud":"b"}"#,
        br#"{"iat":1,"iat":1}"#,
        br#"{"iss":"a","iss":"a"}"#,
        br#"{"nonce":"a","nonce":"a"}"#,
    ] {
        assert_eq!(
            verify(&sign_with(&key, payload)),
            invalid("claims"),
            "{payload:?}"
        );
    }
    // Other duplicates are not looked at.
    let n = nonce(NOW);
    let dup = format!(r#"{{"x":1,"x":2,"aud":"{ISSUER}","iat":{NOW},"nonce":"{n}"}}"#);
    assert_eq!(verify(&sign_with(&key, dup.as_bytes())), Ok(()));
}

#[test]
fn aud_problems() {
    let cases = [
        json!(["https://issuer.example"]),
        json!("https://issuer.example/"),
        json!("https://other.example"),
        json!(null),
        json!(1),
    ];
    for aud in cases {
        let mut c = claims();
        c["aud"] = aud;
        assert_eq!(verify(&es_proof(&c)), invalid("aud"));
    }
    let mut c = claims();
    c.as_object_mut().unwrap().remove("aud");
    assert_eq!(verify(&es_proof(&c)), invalid("aud"));
}

#[test]
fn iat_problems() {
    for iat in [
        json!(null),
        json!("1"),
        json!(1.5),
        json!(1e3),
        json!(u64::MAX),
    ] {
        let mut c = claims();
        c["iat"] = iat;
        assert_eq!(verify(&es_proof(&c)), invalid("iat"));
    }
    let mut c = claims();
    c.as_object_mut().unwrap().remove("iat");
    assert_eq!(verify(&es_proof(&c)), invalid("iat"));
    // A value `OffsetDateTime` cannot hold.
    let mut c = claims();
    c["iat"] = json!(i64::MAX);
    assert_eq!(verify(&es_proof(&c)), invalid("iat"));
}

#[test]
fn iss_problems() {
    let key = SigningKey::generate_es256().unwrap();
    let v = verifier();
    for iss in [json!(null), json!(1), json!(["w"])] {
        let mut c = claims();
        c["iss"] = iss;
        let r = v.verify("es", &sign(&key, &c), &ProofContext::client("w"), at(NOW));
        assert_eq!(r.unwrap_err(), ProofError::InvalidProof { reason: "iss" });
    }
    let mut c = claims();
    c["iss"] = json!("w");
    let proof = sign(&key, &c);
    let other = v.verify("es", &proof, &ProofContext::client("x"), at(NOW));
    assert_eq!(
        other.clone().unwrap_err(),
        ProofError::InvalidProof { reason: "iss" }
    );
    let anon = v.verify("es", &proof, &ProofContext::anonymous(), at(NOW));
    assert_eq!(
        anon.unwrap_err(),
        ProofError::InvalidProof { reason: "iss" }
    );
}

#[test]
fn nonce_problems() {
    let mut c = claims();
    c.as_object_mut().unwrap().remove("nonce");
    assert_eq!(verify(&es_proof(&c)), invalid("nonce missing"));

    let invalid_nonce = |reason: &'static str| Err(ProofError::InvalidNonce { reason });
    for n in [json!(null), json!(1), json!("short"), json!({})] {
        let mut c = claims();
        c["nonce"] = n;
        assert_eq!(verify(&es_proof(&c)), invalid_nonce("malformed"));
    }
    // Expired: now is the TTL after the issue time.
    let ttl = NonceIssuer::DEFAULT_TTL.as_secs() as i64;
    let mut c = claims();
    c["iat"] = json!(NOW + ttl);
    let r = verifier().verify(
        "es",
        &es_proof(&c),
        &ProofContext::anonymous(),
        at(NOW + ttl),
    );
    assert_eq!(
        r.clone().unwrap_err(),
        ProofError::InvalidNonce { reason: "expired" }
    );
    assert_eq!(r.unwrap_err().error_code(), "invalid_nonce");
    // Issued with another key.
    let other = NonceIssuer::new(NonceKey::from_bytes(&[1u8; 32]).unwrap());
    let mut c = claims();
    c["nonce"] = json!(other.issue(at(NOW)).unwrap());
    assert_eq!(verify(&es_proof(&c)), invalid_nonce("invalid mac"));
}

#[test]
fn iat_window() {
    let key = SigningKey::generate_es256().unwrap();
    let issued = NOW - 100;
    let n = nonce(issued);
    let run = |iat: i64, v: &ProofVerifier| {
        let c = json!({ "aud": ISSUER, "iat": iat, "nonce": n });
        v.verify("es", &sign(&key, &c), &ProofContext::anonymous(), at(NOW))
            .map(|_| ())
    };
    let v = verifier();
    assert_eq!(run(issued - 60, &v), Ok(()));
    assert_eq!(run(issued - 61, &v), invalid("iat"));
    assert_eq!(run(NOW + 60, &v), Ok(()));
    assert_eq!(run(NOW + 61, &v), invalid("iat"));
    // The leeway is kept within 0 to 300 seconds.
    let wide = verifier().iat_leeway(Duration::from_secs(600));
    assert_eq!(run(NOW + 300, &wide), Ok(()));
    assert_eq!(run(NOW + 301, &wide), invalid("iat"));
    let none = verifier().iat_leeway(Duration::ZERO);
    assert_eq!(run(NOW, &none), Ok(()));
    assert_eq!(run(NOW + 1, &none), invalid("iat"));
}

#[test]
fn error_display() {
    assert_eq!(
        ProofError::InvalidProof { reason: "aud" }.to_string(),
        "invalid proof: aud"
    );
}
