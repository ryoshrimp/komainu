use std::time::Duration;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use komainu_jose::jws::{self, SignOptions};
use komainu_jose::x509::test_util::{DsOptions, TestCa, TestCurve};
use komainu_jose::{CertificateChain, Kid, RsaKeySize, SigningKey};
use komainu_vci::{
    CredentialConfiguration, CredentialIssuerMetadata, KeyAttestationRequirement,
    KeyAttestationsRequired, NonceIssuer, NonceKey, ProofContext, ProofError, ProofVerifier,
    VerifiedProof,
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
    for iat in [json!(null), json!("1"), json!(u64::MAX)] {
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
fn a_fractional_iat_is_rounded_down() {
    let mut c = claims();
    #[expect(clippy::cast_precision_loss, reason = "a Unix time is small")]
    let iat = NOW as f64 + 0.5;
    c["iat"] = json!(iat);
    let ok = verifier()
        .verify("es", &es_proof(&c), &ProofContext::anonymous(), at(NOW))
        .unwrap();
    assert_eq!(ok.issued_at(), at(NOW));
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

// ---- Key Attestation (OID4VCI Appendix D) ----

fn ca() -> TestCa {
    TestCa::iaca(TestCurve::P256, at(NOW))
}

fn ka_verifier(ca: &TestCa) -> ProofVerifier {
    let high = KeyAttestationRequirement::Required(
        KeyAttestationsRequired::new().key_storage(["iso_18045_high"]),
    );
    let es = |id: &str, algs: [&str; 1]| {
        CredentialConfiguration::sd_jwt_vc(format!("https://issuer.example/{id}")).key_binding(algs)
    };
    let metadata = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration("none", es("none", ["ES256"]))
        .credential_configuration(
            "opt",
            es("opt", ["ES256"]).key_attestations(KeyAttestationRequirement::Optional),
        )
        .credential_configuration(
            "req",
            es("req", ["ES256"]).key_attestations(KeyAttestationRequirement::Required(
                KeyAttestationsRequired::new(),
            )),
        )
        .credential_configuration("high", es("high", ["ES256"]).key_attestations(high))
        .credential_configuration(
            "rs",
            es("rs", ["RS256"]).key_attestations(KeyAttestationRequirement::Optional),
        )
        .build()
        .unwrap();
    ProofVerifier::new(&metadata, nonces()).key_attestation_trust(ca.trust_anchors())
}

fn es_key() -> SigningKey {
    SigningKey::generate_es256().unwrap()
}

fn chain_for(ca: &TestCa, key: &SigningKey) -> CertificateChain {
    let options = DsOptions {
        basic: true,
        ..DsOptions::default()
    };
    ca.issue(&key.verifying_key(), &options, at(NOW))
}

fn jwk(key: &SigningKey) -> Value {
    serde_json::from_str(&key.verifying_key().to_jwk()).unwrap()
}

fn att_claims(keys: &[&SigningKey]) -> Value {
    json!({
        "iat": NOW,
        "exp": NOW + 3600,
        "nonce": nonce(NOW),
        "attested_keys": keys.iter().map(|k| jwk(k)).collect::<Vec<_>>(),
    })
}

/// A Key Attestation signed by a fresh key certified by `ca`.
fn attestation(ca: &TestCa, claims: &Value) -> String {
    let signer = es_key();
    let options = SignOptions::new()
        .typ("key-attestation+jwt")
        .x5c(chain_for(ca, &signer));
    jws::sign(&serde_json::to_vec(claims).unwrap(), &signer, &options).unwrap()
}

fn attestation_with(signer: &SigningKey, options: SignOptions, claims: &Value) -> String {
    jws::sign(&serde_json::to_vec(claims).unwrap(), signer, &options).unwrap()
}

/// A jwt proof signed with `key` whose header is `header` (plus `alg` and `typ`).
fn proof_with_header(key: &SigningKey, header: Value, claims: &Value) -> String {
    let mut h = json!({ "alg": "ES256", "typ": "openid4vci-proof+jwt" });
    h.as_object_mut()
        .unwrap()
        .extend(header.as_object().unwrap().clone());
    let input = format!(
        "{}.{}",
        B64.encode(serde_json::to_vec(&h).unwrap()),
        B64.encode(serde_json::to_vec(claims).unwrap())
    );
    let sig = key.sign_message(input.as_bytes()).unwrap();
    format!("{input}.{}", B64.encode(sig))
}

fn ka_proof(signing: &SigningKey, jwk_header: bool, att: &str) -> String {
    let header = if jwk_header {
        json!({ "jwk": jwk(signing), "key_attestation": att })
    } else {
        json!({ "kid": "0", "key_attestation": att })
    };
    proof_with_header(signing, header, &claims())
}

fn run(v: &ProofVerifier, id: &str, proof: &str) -> Result<VerifiedProof, ProofError> {
    v.verify(id, proof, &ProofContext::anonymous(), at(NOW))
}

fn reason(e: ProofError) -> &'static str {
    match e {
        ProofError::InvalidProof { reason } => reason,
        other => panic!("not InvalidProof: {other:?}"),
    }
}

fn thumbprints(keys: &[komainu_jose::VerifyingKey]) -> Vec<String> {
    keys.iter()
        .map(|k| k.jwk_thumbprint().to_string())
        .collect()
}

#[test]
fn p1_attestation_proof_type_binds_all_attested_keys() {
    let ca = ca();
    let v = ka_verifier(&ca);
    let (k1, k2) = (es_key(), es_key());
    let att = attestation(&ca, &att_claims(&[&k1, &k2]));
    let ok = v.verify_attestation("opt", &att, at(NOW)).unwrap();
    assert_eq!(
        thumbprints(ok.keys()),
        thumbprints(&[k1.verifying_key(), k2.verifying_key()])
    );
    assert_eq!(
        ok.key().jwk_thumbprint(),
        k1.verifying_key().jwk_thumbprint()
    );
    assert_eq!(ok.issuer(), None);
    assert_eq!(ok.issued_at(), at(NOW));
    assert_eq!(ok.key_attestation().unwrap().attested_keys().len(), 2);
}

#[test]
fn p2_jwt_proof_with_jwk_header_binds_all_keys() {
    let ca = ca();
    let v = ka_verifier(&ca);
    let (k1, k2) = (es_key(), es_key());
    let att = attestation(&ca, &att_claims(&[&k1, &k2]));
    let ok = run(&v, "opt", &ka_proof(&k2, true, &att)).unwrap();
    assert_eq!(ok.keys().len(), 2);
    assert_eq!(
        ok.key().jwk_thumbprint(),
        k2.verifying_key().jwk_thumbprint()
    );
    assert!(ok.key_attestation().is_some());
    assert_eq!(ok.issued_at(), at(NOW));
}

#[test]
fn p3_jwt_proof_with_kid_header_tries_every_attested_key() {
    let ca = ca();
    let v = ka_verifier(&ca);
    let (k1, k2) = (es_key(), es_key());
    let att = attestation(&ca, &att_claims(&[&k1, &k2]));
    for key in [&k1, &k2] {
        let ok = run(&v, "opt", &ka_proof(key, false, &att)).unwrap();
        assert_eq!(
            ok.key().jwk_thumbprint(),
            key.verifying_key().jwk_thumbprint()
        );
        assert_eq!(ok.keys().len(), 2);
    }
    // A key that is not attested.
    let other = es_key();
    let e = run(&v, "opt", &ka_proof(&other, false, &att)).unwrap_err();
    assert_eq!(reason(e), "signature");
}

#[test]
fn p3_key_and_header_shapes_of_the_proof() {
    let ca = ca();
    let v = ka_verifier(&ca);
    let k = es_key();
    let att = attestation(&ca, &att_claims(&[&k]));
    let ka = json!(att);
    for header in [
        json!({ "key_attestation": ka }),
        json!({ "kid": "0", "jwk": jwk(&k), "key_attestation": ka }),
        json!({ "jwk": jwk(&k), "x5c": ["AAAA"], "key_attestation": ka }),
    ] {
        let proof = proof_with_header(&k, header, &claims());
        assert_eq!(reason(run(&v, "opt", &proof).unwrap_err()), "proof_key");
    }
    let proof = proof_with_header(
        &k,
        json!({ "jwk": jwk(&k), "key_attestation": 1 }),
        &claims(),
    );
    assert_eq!(
        reason(run(&v, "opt", &proof).unwrap_err()),
        "key_attestation_header"
    );
}

#[test]
fn p4_proof_key_must_be_attested() {
    let ca = ca();
    let v = ka_verifier(&ca);
    let (k1, other) = (es_key(), es_key());
    let att = attestation(&ca, &att_claims(&[&k1]));
    let e = run(&v, "opt", &ka_proof(&other, true, &att)).unwrap_err();
    assert_eq!(reason(e), "proof_key_not_attested");
}

#[test]
fn p5_requirement_decides_what_a_missing_attestation_means() {
    let ca = ca();
    let v = ka_verifier(&ca);
    let k = es_key();
    let plain = sign(&k, &claims());
    for id in ["req", "high"] {
        let e = run(&v, id, &plain).unwrap_err();
        assert_eq!(reason(e), "key_attestation_required");
    }
    let ok = run(&v, "opt", &plain).unwrap();
    assert!(ok.key_attestation().is_none());
    assert_eq!(ok.keys().len(), 1);
    // Without Key Attestation in the configuration the header is not even read.
    let proof = proof_with_header(
        &k,
        json!({ "jwk": jwk(&k), "key_attestation": "garbage" }),
        &claims(),
    );
    let ok = run(&v, "none", &proof).unwrap();
    assert!(ok.key_attestation().is_none());
    // `kid` is still rejected without an attestation.
    let proof = proof_with_header(&k, json!({ "kid": "0", "jwk": jwk(&k) }), &claims());
    assert_eq!(reason(run(&v, "opt", &proof).unwrap_err()), "kid");
}

#[test]
fn p6_signer_and_header_of_the_attestation() {
    let ca = ca();
    let v = ka_verifier(&ca);
    let k = es_key();
    let claims = att_claims(&[&k]);
    let check = |att: &str, want: &str| {
        let e = v.verify_attestation("opt", att, at(NOW)).unwrap_err();
        assert_eq!(reason(e), want);
        let e = run(&v, "opt", &ka_proof(&k, true, att)).unwrap_err();
        assert_eq!(reason(e), want);
    };
    // Another CA.
    check(&attestation(&self::ca(), &claims), "key_attestation_chain");
    // No x5c, and a `kid` only.
    let signer = es_key();
    let typ = || SignOptions::new().typ("key-attestation+jwt");
    check(
        &attestation_with(&signer, typ(), &claims),
        "key_attestation_header",
    );
    let with_kid = signer
        .clone()
        .with_kid(Kid::try_new("k".to_owned()).unwrap());
    check(
        &attestation_with(&with_kid, typ(), &claims),
        "key_attestation_header",
    );
    // Another `typ`, and missing `typ`.
    let options = SignOptions::new().typ("JWT").x5c(chain_for(&ca, &signer));
    check(
        &attestation_with(&signer, options, &claims),
        "key_attestation_signature",
    );
    let options = SignOptions::new().x5c(chain_for(&ca, &signer));
    check(
        &attestation_with(&signer, options, &claims),
        "key_attestation_signature",
    );
    // An algorithm the configuration does not allow.
    let e = v
        .verify_attestation("rs", &attestation(&ca, &claims), at(NOW))
        .unwrap_err();
    assert_eq!(reason(e), "key_attestation_alg");
    // No trust anchors.
    let metadata = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "opt",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/opt")
                .key_binding(["ES256"])
                .key_attestations(KeyAttestationRequirement::Optional),
        )
        .build()
        .unwrap();
    let bare = ProofVerifier::new(&metadata, nonces());
    let e = bare
        .verify_attestation("opt", &attestation(&ca, &claims), at(NOW))
        .unwrap_err();
    assert_eq!(reason(e), "key_attestation_untrusted");
}

#[test]
fn p7_exp_is_required_for_jwt_proofs_only() {
    let ca = ca();
    let v = ka_verifier(&ca);
    let k = es_key();
    let mut claims = att_claims(&[&k]);
    claims.as_object_mut().unwrap().remove("exp");
    let att = attestation(&ca, &claims);
    assert!(v.verify_attestation("opt", &att, at(NOW)).is_ok());
    let e = run(&v, "opt", &ka_proof(&k, true, &att)).unwrap_err();
    assert_eq!(reason(e), "key_attestation_exp");

    let mut claims = att_claims(&[&k]);
    claims["exp"] = json!(NOW);
    let att = attestation(&ca, &claims);
    let e = v.verify_attestation("opt", &att, at(NOW)).unwrap_err();
    assert_eq!(reason(e), "key_attestation_exp");
    let e = run(&v, "opt", &ka_proof(&k, true, &att)).unwrap_err();
    assert_eq!(reason(e), "key_attestation_exp");
}

#[test]
fn p7_iat_and_nonce_time() {
    let ca = ca();
    let v = ka_verifier(&ca);
    let k = es_key();
    let mut claims = att_claims(&[&k]);
    claims["iat"] = json!(NOW + 61);
    let e = v
        .verify_attestation("opt", &attestation(&ca, &claims), at(NOW))
        .unwrap_err();
    assert_eq!(reason(e), "key_attestation_iat");
    // Issued long before the nonce.
    let mut claims = att_claims(&[&k]);
    claims["iat"] = json!(NOW - 61);
    let e = v
        .verify_attestation("opt", &attestation(&ca, &claims), at(NOW))
        .unwrap_err();
    assert_eq!(reason(e), "key_attestation_iat");
}

#[test]
fn p7_fractional_times_are_rounded_down() {
    let ca = ca();
    let v = ka_verifier(&ca);
    let k = es_key();
    #[expect(clippy::cast_precision_loss, reason = "a Unix time is small")]
    let half = |secs: i64| secs as f64 + 0.5;
    let mut claims = att_claims(&[&k]);
    claims["iat"] = json!(half(NOW));
    claims["exp"] = json!(half(NOW + 3600));
    let ok = v
        .verify_attestation("opt", &attestation(&ca, &claims), at(NOW))
        .unwrap();
    let ka = ok.key_attestation().unwrap();
    assert_eq!(ka.issued_at(), at(NOW));
    assert_eq!(ka.expires_at(), Some(at(NOW + 3600)));
}

#[test]
fn p8_nonce() {
    let ca = ca();
    let v = ka_verifier(&ca);
    let k = es_key();
    let mut claims = att_claims(&[&k]);
    claims.as_object_mut().unwrap().remove("nonce");
    let e = v
        .verify_attestation("opt", &attestation(&ca, &claims), at(NOW))
        .unwrap_err();
    assert_eq!(reason(e), "key_attestation_nonce");
    for bad in [json!("not-a-nonce"), json!(1)] {
        let mut claims = att_claims(&[&k]);
        claims["nonce"] = bad;
        let e = v
            .verify_attestation("opt", &attestation(&ca, &claims), at(NOW))
            .unwrap_err();
        assert!(matches!(e, ProofError::InvalidNonce { .. }), "{e:?}");
        assert_eq!(e.error_code(), "invalid_nonce");
    }
}

#[test]
fn p9_attested_keys_and_length_limits() {
    let ca = ca();
    let v = ka_verifier(&ca);
    let k = es_key();
    let check = |keys: Value| {
        let mut claims = att_claims(&[&k]);
        claims["attested_keys"] = keys;
        let e = v
            .verify_attestation("opt", &attestation(&ca, &claims), at(NOW))
            .unwrap_err();
        assert_eq!(reason(e), "key_attestation_keys");
    };
    check(json!([]));
    check(json!("x"));
    check(json!([1]));
    // A private key.
    let mut private = jwk(&k);
    private["d"] = json!("AAAA");
    check(json!([private]));
    // A duplicate.
    check(json!([jwk(&k), jwk(&k)]));
    // An algorithm the configuration does not allow (RS256 for an ES256 configuration).
    let rs = SigningKey::generate_rsa(RsaKeySize::Bits2048).unwrap();
    check(json!([jwk(&rs)]));
    // 65 keys.
    let many: Vec<Value> = (0..65).map(|_| jwk(&es_key())).collect();
    check(json!(many));
    // 64 keys are fine.
    let mut claims = att_claims(&[&k]);
    claims["attested_keys"] = json!(many[..64]);
    let ok = v
        .verify_attestation("opt", &attestation(&ca, &claims), at(NOW))
        .unwrap();
    assert_eq!(ok.keys().len(), 64);

    // Length: 24 KiB at most, also inside a jwt proof.
    let pad = |n: usize| {
        let mut claims = att_claims(&[&k]);
        claims["pad"] = json!("a".repeat(n));
        attestation(&ca, &claims)
    };
    let big = pad(20_000);
    assert!(big.len() > 24 * 1024);
    let e = v.verify_attestation("opt", &big, at(NOW)).unwrap_err();
    assert_eq!(reason(e), "key_attestation_header");
    let near = pad(16_000);
    assert!((22_000..=24 * 1024).contains(&near.len()), "{}", near.len());
    let proof = ka_proof(&k, true, &near);
    assert!(proof.len() > 8192);
    let ok = run(&v, "opt", &proof).unwrap();
    assert_eq!(ok.keys().len(), 1);
    // A big header without a `key_attestation` is still limited to 8 KiB.
    let proof = proof_with_header(
        &k,
        json!({ "jwk": jwk(&k), "big": "a".repeat(9000) }),
        &crate::claims(),
    );
    assert_eq!(reason(run(&v, "opt", &proof).unwrap_err()), "malformed");
}

#[test]
fn p10_required_key_storage() {
    let ca = ca();
    let v = ka_verifier(&ca);
    let k = es_key();
    let with = |storage: Option<Value>| {
        let mut claims = att_claims(&[&k]);
        if let Some(s) = storage {
            claims["key_storage"] = s;
        }
        attestation(&ca, &claims)
    };
    let ok = v
        .verify_attestation("high", &with(Some(json!(["iso_18045_high", "x"]))), at(NOW))
        .unwrap();
    assert_eq!(
        ok.key_attestation().unwrap().key_storage(),
        ["iso_18045_high", "x"]
    );
    for att in [with(Some(json!(["iso_18045_moderate"]))), with(None)] {
        let e = v.verify_attestation("high", &att, at(NOW)).unwrap_err();
        assert_eq!(reason(e), "key_attestation_key_storage");
    }
    // Other configurations do not look at it.
    assert!(
        v.verify_attestation("req", &with(Some(json!(["x"]))), at(NOW))
            .is_ok()
    );
    // A malformed claim is rejected anywhere.
    for bad in [json!([]), json!("x"), json!([1])] {
        let e = v
            .verify_attestation("opt", &with(Some(bad)), at(NOW))
            .unwrap_err();
        assert_eq!(reason(e), "key_attestation_claims");
    }
}

#[test]
fn p10_required_user_authentication() {
    let ca = ca();
    let metadata = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "ua",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/ua")
                .key_binding(["ES256"])
                .key_attestations(KeyAttestationRequirement::Required(
                    KeyAttestationsRequired::new().user_authentication(["iso_18045_high"]),
                )),
        )
        .build()
        .unwrap();
    let v = ProofVerifier::new(&metadata, nonces()).key_attestation_trust(ca.trust_anchors());
    let k = es_key();
    let mut claims = att_claims(&[&k]);
    let e = v
        .verify_attestation("ua", &attestation(&ca, &claims), at(NOW))
        .unwrap_err();
    assert_eq!(reason(e), "key_attestation_user_authentication");
    claims["user_authentication"] = json!(["iso_18045_high"]);
    assert!(
        v.verify_attestation("ua", &attestation(&ca, &claims), at(NOW))
            .is_ok()
    );
}

#[test]
fn p11_status() {
    let ca = ca();
    let v = ka_verifier(&ca);
    let k = es_key();
    let mut claims = att_claims(&[&k]);
    claims["status"] = json!({ "status_list": { "idx": 7, "uri": "https://status.example/s/1" } });
    claims["certification"] = json!("https://cert.example");
    let ok = v
        .verify_attestation("opt", &attestation(&ca, &claims), at(NOW))
        .unwrap();
    let ka = ok.key_attestation().unwrap();
    let status = ka.status().unwrap();
    assert_eq!(status.idx(), 7);
    assert_eq!(status.uri(), "https://status.example/s/1");
    assert_eq!(ka.certification(), Some("https://cert.example"));
    assert_eq!(ka.expires_at(), Some(at(NOW + 3600)));
    assert_eq!(ka.claims()["nonce"], claims["nonce"]);
    assert!(!ka.certificate_chain().certificates().is_empty());

    for bad in [
        json!({ "status_list": { "idx": 7, "uri": "http://status.example/s" } }),
        json!({ "status_list": { "idx": "7", "uri": "https://status.example/s" } }),
        json!({ "status_list": { "idx": 4294967296u64, "uri": "https://status.example/s" } }),
        json!({ "status_list": { "idx": 1 } }),
        json!({}),
        json!(1),
    ] {
        let mut claims = att_claims(&[&k]);
        claims["status"] = bad;
        let e = v
            .verify_attestation("opt", &attestation(&ca, &claims), at(NOW))
            .unwrap_err();
        assert_eq!(reason(e), "key_attestation_status");
    }
}

#[test]
fn p12_debug_hides_the_jwt_and_certificates() {
    let ca = ca();
    let v = ka_verifier(&ca);
    let k = es_key();
    let mut claims = att_claims(&[&k]);
    claims["key_storage"] = json!(["iso_18045_high"]);
    let att = attestation(&ca, &claims);
    let proof = run(&v, "opt", &ka_proof(&k, true, &att)).unwrap();
    let shown = format!("{proof:?}");
    assert!(!shown.contains(&att));
    assert!(!shown.contains("x5c"));
    let x5c = header_of(&att)["x5c"][0].as_str().unwrap().to_owned();
    assert!(!shown.contains(&x5c));
    assert!(shown.contains("iso_18045_high"));
    let shown = format!("{:?}", proof.key_attestation().unwrap());
    assert!(!shown.contains(&x5c));
}

#[test]
fn p13_attestation_proof_type_needs_key_attestations() {
    let ca = ca();
    let v = ka_verifier(&ca);
    let k = es_key();
    let att = attestation(&ca, &att_claims(&[&k]));
    let e = v.verify_attestation("none", &att, at(NOW)).unwrap_err();
    assert_eq!(reason(e), "attestation_not_supported");
    assert_eq!(
        v.verify_attestation("nope", &att, at(NOW)).unwrap_err(),
        ProofError::UnknownCredentialConfiguration
    );
    let plain = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "plain",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/plain"),
        )
        .build()
        .unwrap();
    assert_eq!(
        ProofVerifier::new(&plain, nonces())
            .verify_attestation("plain", &att, at(NOW))
            .unwrap_err(),
        ProofError::KeyBindingNotSupported
    );
}
