//! Tests that use `KeySource::Static` (no HTTP).

#[path = "common/jwt.rs"]
mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use common::*;
use komainu_jose::SigningKey;
use komainu_jose::jwe::{
    self, ContentEncryptionAlgorithm, DecryptionKey, EncryptOptions, EncryptionKey,
    KeyManagementAlgorithm,
};
use komainu_resource_server::jwt::{
    Algorithm, BuildError, JwkSet, JwtVerifier, JwtVerifierBuilder, KeySource,
};
use komainu_resource_server::{
    Confirmation, DEFAULT_MAX_ACCESS_TOKEN_LEN, TokenVerifier, VerifiedToken,
};
use serde_json::{Value, json};

fn set(keys: &[&SigningKey]) -> JwkSet {
    JwkSet::new(keys.iter().map(|k| k.verifying_key()).collect()).unwrap()
}

fn builder(keys: &[&SigningKey], algs: &[Algorithm]) -> JwtVerifierBuilder {
    JwtVerifier::builder(ISSUER, RESOURCE, KeySource::Static(set(keys)))
        .algorithms(algs.iter().copied())
        .clock(TestClock::new(NOW))
}

fn verifier(keys: &[&SigningKey], algs: &[Algorithm]) -> JwtVerifier {
    builder(keys, algs).build().unwrap()
}

async fn accepted(v: &JwtVerifier, token: &str) -> bool {
    v.verify(&bearer(token)).await.unwrap().is_some()
}

fn edit(f: impl FnOnce(&mut serde_json::Map<String, Value>)) -> Value {
    let mut c = claims();
    f(c.as_object_mut().unwrap());
    c
}

// ---- F-1 ----

#[tokio::test]
async fn accepts_valid_tokens() {
    let es = es_key("es");
    let rs = rsa_key("rs");
    let v = verifier(&[&es, &rs], &[Algorithm::Es256, Algorithm::Rs256]);
    assert!(accepted(&v, &sign(&claims(), &es)).await);
    assert!(accepted(&v, &sign(&claims(), &rs)).await);
    for typ in ["AT+JWT", "application/at+jwt"] {
        assert!(
            accepted(&v, &sign_typ(&claims(), &es, Some(typ))).await,
            "{typ}"
        );
    }
}

// ---- F-2 ----

#[tokio::test]
async fn rejects_invalid_tokens() {
    let es = es_key("es");
    let rs = rsa_key("rs");
    let v = verifier(&[&es], &[Algorithm::Es256]);
    let ok = sign(&claims(), &es);
    assert!(accepted(&v, &ok).await);

    // A key with the same kid but different material.
    let impostor = es_key("es");
    let mut bad = vec![
        ("bad signature", sign(&claims(), &impostor)),
        ("no typ", sign_typ(&claims(), &es, None)),
        ("wrong typ", sign_typ(&claims(), &es, Some("JWT"))),
        ("alg not allowed", sign(&claims(), &rs)),
        (
            "iss",
            sign(
                &edit(|c| drop(c.insert("iss".into(), json!("https://other.example")))),
                &es,
            ),
        ),
        (
            "aud",
            sign(
                &edit(|c| drop(c.insert("aud".into(), json!(["https://other.example"])))),
                &es,
            ),
        ),
        (
            "expired",
            sign(
                &edit(|c| drop(c.insert("exp".into(), json!(NOW - 60)))),
                &es,
            ),
        ),
        (
            "nbf",
            sign(
                &edit(|c| drop(c.insert("nbf".into(), json!(NOW + 61)))),
                &es,
            ),
        ),
        (
            "iat",
            sign(
                &edit(|c| drop(c.insert("iat".into(), json!(NOW + 61)))),
                &es,
            ),
        ),
        (
            "client_id type",
            sign(&edit(|c| drop(c.insert("client_id".into(), json!(1)))), &es),
        ),
        (
            "exp type",
            sign(&edit(|c| drop(c.insert("exp".into(), json!("soon")))), &es),
        ),
        (
            "empty client_id",
            sign(
                &edit(|c| drop(c.insert("client_id".into(), json!("")))),
                &es,
            ),
        ),
        (
            "empty sub",
            sign(&edit(|c| drop(c.insert("sub".into(), json!("")))), &es),
        ),
        ("malformed", "abc.def".to_owned()),
        ("not base64", "a.b.c".to_owned()),
        (
            "none",
            forged(&json!({"alg": "none", "typ": "at+jwt"}), &claims()),
        ),
        (
            "HS256",
            forged(&json!({"alg": "HS256", "typ": "at+jwt"}), &claims()),
        ),
        (
            "crit",
            forged(
                &json!({"alg": "ES256", "typ": "at+jwt", "crit": ["x"], "x": 1}),
                &claims(),
            ),
        ),
        (
            "cty",
            forged(
                &json!({"alg": "ES256", "typ": "at+jwt", "cty": "JWT"}),
                &claims(),
            ),
        ),
    ];
    for name in ["client_id", "sub", "exp", "iss", "aud"] {
        bad.push((name, sign(&edit(|c| drop(c.remove(name))), &es)));
    }
    for (name, token) in bad {
        assert!(!accepted(&v, &token).await, "{name} must be rejected");
    }

    let short = builder(&[&es], &[Algorithm::Es256])
        .max_token_len(ok.len() - 1)
        .build()
        .unwrap();
    assert!(!accepted(&short, &ok).await, "too long");
    let exact = builder(&[&es], &[Algorithm::Es256])
        .max_token_len(ok.len())
        .build()
        .unwrap();
    assert!(accepted(&exact, &ok).await);
}

#[tokio::test]
async fn time_boundaries_use_leeway() {
    let es = es_key("es");
    let v = verifier(&[&es], &[Algorithm::Es256]);
    let at =
        |name: &str, value: i64| sign(&edit(|c| drop(c.insert(name.into(), json!(value)))), &es);
    // now >= exp + leeway is expired.
    assert!(!accepted(&v, &at("exp", NOW - 60)).await);
    assert!(accepted(&v, &at("exp", NOW - 59)).await);
    assert!(accepted(&v, &at("nbf", NOW + 60)).await);
    assert!(!accepted(&v, &at("nbf", NOW + 61)).await);
    assert!(accepted(&v, &at("iat", NOW + 60)).await);
    assert!(!accepted(&v, &at("iat", NOW + 61)).await);

    let strict = builder(&[&es], &[Algorithm::Es256])
        .leeway(Duration::ZERO)
        .build()
        .unwrap();
    assert!(!accepted(&strict, &at("exp", NOW)).await);
    assert!(accepted(&strict, &at("exp", NOW + 1)).await);
}

#[tokio::test]
async fn unknown_kid_is_rejected_without_error() {
    // F-6
    let es = es_key("es");
    let v = verifier(&[&es], &[Algorithm::Es256]);
    let other = es_key("other");
    assert!(!accepted(&v, &sign(&claims(), &other)).await);
}

// ---- F-3 ----

#[tokio::test]
async fn maps_claims() {
    let es = es_key("es");
    let v = verifier(&[&es], &[Algorithm::Es256]);
    let verify = |c: Value| {
        let token = bearer(sign(&c, &es));
        let v = v.clone();
        async move { v.verify(&token).await.unwrap() }
    };

    let t = verify(claims()).await.unwrap();
    assert_eq!(t.client_id, "client-1");
    assert_eq!(t.subject.as_deref(), Some("user-1"));
    assert_eq!(
        t.scopes,
        BTreeSet::from(["read".to_owned(), "write".to_owned()])
    );
    assert_eq!(t.audiences, vec![RESOURCE.to_owned()]);
    assert_eq!(t.expires_at.unix_timestamp(), NOW + 600);

    let t = verify(edit(|c| drop(c.insert("sub".into(), json!("client-1")))))
        .await
        .unwrap();
    assert_eq!(t.subject, None);

    let t = verify(edit(|c| drop(c.remove("scope")))).await.unwrap();
    assert!(t.scopes.is_empty());

    let t = verify(edit(|c| {
        drop(c.insert("aud".into(), json!(["https://z.example", RESOURCE])))
    }))
    .await
    .unwrap();
    assert_eq!(
        t.audiences,
        vec!["https://z.example".to_owned(), RESOURCE.to_owned()]
    );

    for scope in ["a  b", " a", "a ", "", "a\"b", "a\\b", "a\tb"] {
        let c = edit(|c| drop(c.insert("scope".into(), json!(scope))));
        assert!(verify(c).await.is_none(), "scope {scope:?}");
    }
}

// ---- F-10, F-11, F-12 ----

fn build_with(source: KeySource, issuer: &str) -> Result<JwtVerifier, BuildError> {
    JwtVerifier::builder(issuer, RESOURCE, source)
        .algorithms([Algorithm::Es256])
        .build()
}

fn uri(u: &str) -> KeySource {
    KeySource::JwksUri(u.to_owned())
}

#[test]
fn build_checks_required_settings() {
    let es = es_key("es");
    let rs = rsa_key("rs");
    let keys = || KeySource::Static(set(&[&es]));
    let err = |b: JwtVerifierBuilder| b.build().unwrap_err();
    assert_eq!(
        JwtVerifier::builder(ISSUER, RESOURCE, keys())
            .build()
            .unwrap_err(),
        BuildError::NoAlgorithms
    );
    assert_eq!(
        JwtVerifier::builder(ISSUER, RESOURCE, keys())
            .algorithms([])
            .build()
            .unwrap_err(),
        BuildError::NoAlgorithms
    );
    assert_eq!(build_with(keys(), "").unwrap_err(), BuildError::EmptyIssuer);
    assert_eq!(
        JwtVerifier::builder(ISSUER, "", keys())
            .algorithms([Algorithm::Es256])
            .build()
            .unwrap_err(),
        BuildError::EmptyResource
    );
    assert_eq!(
        err(JwtVerifier::builder(ISSUER, RESOURCE, keys()).algorithms([Algorithm::Rs256])),
        BuildError::NoUsableStaticKey
    );
    assert_eq!(
        err(JwtVerifier::builder(
            ISSUER,
            RESOURCE,
            KeySource::Static(JwkSet::new(vec![]).unwrap())
        )
        .algorithms([Algorithm::Es256])),
        BuildError::NoUsableStaticKey
    );
    // Duplicates are fine; a key of any allowed algorithm is enough.
    JwtVerifier::builder(ISSUER, RESOURCE, KeySource::Static(set(&[&rs])))
        .algorithms([Algorithm::Es256, Algorithm::Rs256, Algorithm::Rs256])
        .build()
        .unwrap();
}

#[test]
fn build_checks_ranges() {
    let es = es_key("es");
    let base = || builder(&[&es], &[Algorithm::Es256]);
    let name = |b: JwtVerifierBuilder| match b.build().unwrap_err() {
        BuildError::InvalidSetting { name } => name,
        e => panic!("unexpected {e:?}"),
    };
    let s = Duration::from_secs;
    base().leeway(s(3600)).build().unwrap();
    assert_eq!(name(base().leeway(s(3601))), "leeway");
    assert_eq!(name(base().max_token_len(0)), "max_token_len");
    base().max_token_len(1).build().unwrap();
    assert_eq!(
        name(base().cache_ttl(Duration::from_millis(999))),
        "cache_ttl"
    );
    base()
        .cache_ttl(s(1))
        .min_refetch_interval(s(1))
        .build()
        .unwrap();
    assert_eq!(
        name(base().min_refetch_interval(Duration::from_millis(999))),
        "min_refetch_interval"
    );
    assert_eq!(
        name(base().min_refetch_interval(s(3601))),
        "min_refetch_interval"
    );
    base().min_refetch_interval(s(3600)).build().unwrap();
    assert_eq!(name(base().http_timeout(Duration::ZERO)), "http_timeout");
    assert_eq!(name(base().max_body_bytes(0)), "max_body_bytes");
}

#[tokio::test]
async fn build_checks_urls() {
    for ok in [
        "http://localhost:1/jwks",
        "http://LOCALHOST/jwks",
        "http://127.0.0.2/jwks",
        "http://[::1]:1/jwks",
        "https://a.example/jwks?x=1",
    ] {
        build_with(uri(ok), "not a url").unwrap_or_else(|e| panic!("{ok}: {e}"));
    }
    let cases = [
        (
            "http://example.com/jwks",
            "must be https (http only for loopback)",
        ),
        (
            "ftp://a.example/jwks",
            "must be https (http only for loopback)",
        ),
        ("https://u:p@a.example/jwks", "must not have userinfo"),
        ("https://u@a.example/jwks", "must not have userinfo"),
        ("https://a.example/jwks#x", "must not have a fragment"),
        ("not a url", "not a URL"),
    ];
    for (bad, reason) in cases {
        assert_eq!(
            build_with(uri(bad), ISSUER).unwrap_err(),
            BuildError::InvalidUrl {
                field: "jwks_uri",
                reason
            },
            "{bad}"
        );
    }
    let issuer_cases = [
        ("https://a.example?x=1", "must not have a query"),
        (
            "http://example.com",
            "must be https (http only for loopback)",
        ),
        ("https://a.example#f", "must not have a fragment"),
    ];
    for (bad, reason) in issuer_cases {
        assert_eq!(
            build_with(KeySource::Discover, bad).unwrap_err(),
            BuildError::InvalidUrl {
                field: "issuer",
                reason
            },
            "{bad}"
        );
    }
    build_with(KeySource::Discover, "https://a.example/tenant/").unwrap();
    // The HTTP client is built for the fetching sources.
    let v = build_with(KeySource::Discover, "http://127.0.0.1:8080").unwrap();
    assert!(format!("{v:?}").contains("Discover"));
}

// ---- N-2 ----

#[tokio::test]
async fn errors_do_not_contain_tokens() {
    let es = es_key("es");
    let v = verifier(&[&es], &[Algorithm::Es256]);
    let token = sign(&claims(), &es_key("es"));
    assert!(!accepted(&v, &token).await);
    let rendered = format!("{v:?}");
    assert!(!rendered.contains(&token));

    // A failure of the key source, carrying a token in the request, must not leak it either.
    let closed = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let remote = build_with(uri(&format!("http://{closed}/jwks")), ISSUER).unwrap();
    let t = bearer(token.clone());
    let err = remote.verify(&t).await.unwrap_err();
    assert!(!err.to_string().contains(&token));
    assert!(!format!("{err:?}").contains(&token));
}

// ---- cnf ----

/// RFC 7638 section 3.1.
const RFC7638_JWK: &str = r#"{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}"#;
const RFC7638_THUMBPRINT: &str = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";
/// A value of 43 characters of base64url that is also a valid thumbprint.
const THUMBPRINT: &str = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFA";
const EC_JWK: &str = r#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#;

async fn with_cnf(cnf: Option<Value>) -> Option<VerifiedToken> {
    let es = es_key("es");
    let v = verifier(&[&es], &[Algorithm::Es256]);
    let claims = edit(|c| {
        if let Some(cnf) = cnf {
            c.insert("cnf".into(), cnf);
        }
    });
    v.verify(&bearer(sign(&claims, &es))).await.unwrap()
}

async fn confirmation(cnf: Value) -> Option<Option<Confirmation>> {
    with_cnf(Some(cnf)).await.map(|t| t.confirmation)
}

#[tokio::test]
async fn cnf_is_read() {
    assert_eq!(with_cnf(None).await.unwrap().confirmation, None);
    assert_eq!(
        confirmation(json!({"jkt": THUMBPRINT})).await,
        Some(Some(Confirmation::Jkt(THUMBPRINT.into())))
    );
    let jwk: Value = serde_json::from_str(RFC7638_JWK).unwrap();
    assert_eq!(
        confirmation(json!({"jwk": jwk})).await,
        Some(Some(Confirmation::Jkt(RFC7638_THUMBPRINT.into())))
    );
    assert_eq!(
        confirmation(json!({"x5t#S256": THUMBPRINT, "kid": "x"})).await,
        Some(Some(Confirmation::X5tS256(THUMBPRINT.into())))
    );
    for cnf in [json!({"jku": "https://k.example/jwks"}), json!({})] {
        assert_eq!(
            confirmation(cnf).await,
            Some(Some(Confirmation::Unsupported))
        );
    }
}

#[tokio::test]
async fn bad_cnf_makes_the_token_invalid() {
    let mut private: Value = serde_json::from_str(EC_JWK).unwrap();
    private["d"] = json!("AQAB");
    let mut okp: Value = serde_json::from_str(EC_JWK).unwrap();
    okp["kty"] = json!("OKP");
    let cases = [
        ("short jkt", json!({"jkt": "short"})),
        ("string", json!("x")),
        ("null", Value::Null),
        (
            "jkt and x5t",
            json!({"jkt": THUMBPRINT, "x5t#S256": THUMBPRINT}),
        ),
        (
            "jwk and jku",
            json!({"jwk": serde_json::from_str::<Value>(EC_JWK).unwrap(), "jku": "https://k.example"}),
        ),
        ("private key", json!({"jwk": private})),
        ("OKP", json!({"jwk": okp})),
        ("jwk is not an object", json!({"jwk": "x"})),
    ];
    for (name, cnf) in cases {
        assert_eq!(confirmation(cnf).await, None, "{name}");
    }
}

// ---- authorization_details ----

async fn with_authorization_details(value: Option<Value>) -> Option<VerifiedToken> {
    let es = es_key("es");
    let v = verifier(&[&es], &[Algorithm::Es256]);
    let claims = edit(|c| {
        if let Some(value) = value {
            c.insert("authorization_details".into(), value);
        }
    });
    v.verify(&bearer(sign(&claims, &es))).await.unwrap()
}

#[tokio::test]
async fn authorization_details_are_read_in_order() {
    let token = with_authorization_details(Some(json!([{"type": "b"}, {"type": "a", "x": 1}])))
        .await
        .unwrap();
    let types: Vec<_> = token
        .authorization_details
        .iter()
        .map(|d| &d["type"])
        .collect();
    assert_eq!(types, [&json!("b"), &json!("a")]);
    let empty = with_authorization_details(Some(json!([]))).await.unwrap();
    assert!(empty.authorization_details.is_empty());
}

#[tokio::test]
async fn absent_authorization_details_are_empty() {
    let token = with_authorization_details(None).await.unwrap();
    assert!(token.authorization_details.is_empty());
}

#[tokio::test]
async fn authorization_details_that_are_not_an_array_make_the_token_invalid() {
    for value in [Value::Null, json!("x"), json!({"type": "a"}), json!(1)] {
        assert!(
            with_authorization_details(Some(value.clone()))
                .await
                .is_none(),
            "{value}"
        );
    }
}

#[tokio::test]
async fn a_non_object_authorization_detail_makes_the_token_invalid() {
    for value in [json!([{"type": "a"}, "x"]), json!([null]), json!([[]])] {
        assert!(
            with_authorization_details(Some(value.clone()))
                .await
                .is_none(),
            "{value}"
        );
    }
}

// ---- encrypted access tokens ----

fn recipient() -> (DecryptionKey, EncryptionKey) {
    let key = DecryptionKey::generate_p256(KeyManagementAlgorithm::EcdhEs).unwrap();
    let public = EncryptionKey::from_jwk(&key.public_jwk().to_string(), None).unwrap();
    (key, public)
}

fn encrypt(plain: &str, key: &EncryptionKey, cty: Option<&str>) -> String {
    jwe::encrypt(
        plain.as_bytes(),
        key,
        ContentEncryptionAlgorithm::A128Gcm,
        &EncryptOptions {
            typ: None,
            cty: cty.map(str::to_owned),
            zip: None,
        },
    )
    .unwrap()
}

#[tokio::test]
async fn encrypted_access_tokens() {
    let es = es_key("es");
    let (private, public) = recipient();
    let plain = sign(&claims(), &es);
    let jwe_token = encrypt(&plain, &public, Some("JWT"));
    assert_eq!(jwe_token.matches('.').count(), 4);

    let without = verifier(&[&es], &[Algorithm::Es256]);
    assert!(!accepted(&without, &jwe_token).await, "no keys");

    let with = builder(&[&es], &[Algorithm::Es256])
        .decryption_keys(vec![private])
        .build()
        .unwrap();
    let expected = with.verify(&bearer(plain.clone())).await.unwrap();
    assert!(expected.is_some());
    let got = with.verify(&bearer(jwe_token.clone())).await.unwrap();
    assert_eq!(got, expected);
    assert!(
        accepted(&with, &plain).await,
        "a plain JWS is still accepted"
    );
    assert!(accepted(&with, &encrypt(&plain, &public, Some("jwt"))).await);

    assert!(
        !accepted(&with, &encrypt(&plain, &public, None)).await,
        "no cty"
    );
    assert!(
        !accepted(&with, &encrypt(&plain, &public, Some("JSON"))).await,
        "other cty"
    );
    let (_, other) = recipient();
    assert!(
        !accepted(&with, &encrypt(&plain, &other, Some("JWT"))).await,
        "other key"
    );
    let mut tampered = jwe_token.clone().into_bytes();
    let last = tampered.len() - 2;
    tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
    assert!(!accepted(&with, &String::from_utf8(tampered).unwrap()).await);
    let not_jwt = encrypt("not a jwt", &public, Some("JWT"));
    assert!(!accepted(&with, &not_jwt).await);

    let a256_only = builder(&[&es], &[Algorithm::Es256])
        .decryption_keys(vec![recipient().0])
        .decryption_enc([ContentEncryptionAlgorithm::A256Gcm])
        .build()
        .unwrap();
    assert!(!accepted(&a256_only, &jwe_token).await, "enc not allowed");
}

#[tokio::test]
async fn token_length_defaults_to_16384() {
    assert_eq!(DEFAULT_MAX_ACCESS_TOKEN_LEN, 16384);
    let es = es_key("es");
    let v = verifier(&[&es], &[Algorithm::Es256]);
    let sized = |len: usize| {
        let mut c = claims();
        c["pad"] = json!("a".repeat(len));
        sign(&c, &es)
    };
    // About 12 KB of padding: base64url makes the token ~16 KB, under the limit.
    let under = sized(12000);
    assert!(under.len() < DEFAULT_MAX_ACCESS_TOKEN_LEN);
    assert!(accepted(&v, &under).await);
    let big = sized(16384);
    assert!(big.len() > DEFAULT_MAX_ACCESS_TOKEN_LEN);
    assert!(!accepted(&v, &big).await);
}

/// A signed token of exactly `target` bytes. The `pad` claim and the `kid` length set the size
/// (base64url skips some sizes for a given `kid`).
fn jws_of_len(target: usize) -> (SigningKey, String) {
    for kid_len in 1..=8 {
        let key = es_key(&"k".repeat(kid_len));
        let sized = |pad: usize| {
            let mut c = claims();
            c["pad"] = json!("a".repeat(pad));
            sign(&c, &key)
        };
        let (mut lo, mut hi) = (0, target);
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            if sized(mid).len() <= target {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        let token = sized(lo);
        if token.len() == target {
            return (key, token);
        }
    }
    panic!("no token of {target} bytes");
}

#[tokio::test]
async fn the_default_limit_is_exactly_16384_bytes() {
    let (key, at_limit) = jws_of_len(16384);
    let v = verifier(&[&key], &[Algorithm::Es256]);
    assert!(accepted(&v, &at_limit).await);

    let (key, over) = jws_of_len(16385);
    let v = verifier(&[&key], &[Algorithm::Es256]);
    assert!(!accepted(&v, &over).await, "16385 bytes");
    // The length is the only reason: with a larger limit the same token is accepted.
    let relaxed = builder(&[&key], &[Algorithm::Es256])
        .max_token_len(16385)
        .build()
        .unwrap();
    assert!(accepted(&relaxed, &over).await);
}

#[tokio::test]
async fn the_limit_applies_to_the_length_of_the_jwe() {
    let es = es_key("es");
    let (private, public) = recipient();
    let jwe_token = encrypt(&sign(&claims(), &es), &public, Some("JWT"));
    let with_limit = |len: usize| {
        builder(&[&es], &[Algorithm::Es256])
            .decryption_keys(vec![private.clone()])
            .max_token_len(len)
            .build()
            .unwrap()
    };
    assert!(accepted(&with_limit(jwe_token.len()), &jwe_token).await);
    assert!(!accepted(&with_limit(jwe_token.len() - 1), &jwe_token).await);
}
