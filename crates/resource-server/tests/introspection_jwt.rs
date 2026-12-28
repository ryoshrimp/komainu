//! Tests of the signed (JWT) introspection response (RFC 9701): the request, every check of
//! the answer, the refetch of keys, the build errors and `warm_up`.

#[path = "common/introspection.rs"]
mod common;

use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use komainu_jose::jws::{self, SignOptions};
use komainu_jose::{Kid, Secret, SigningKey};
use komainu_resource_server::introspection::{
    Algorithm, BuildError, ClientCredentials, IntrospectionEndpoint, IntrospectionError,
    IntrospectionVerifier, IntrospectionVerifierBuilder, JwkSet, KeyFetchError, KeySource,
    SignedResponse,
};
use komainu_resource_server::{TokenVerifier, VerifiedToken};
use serde_json::{Value, json};

const ISSUER: &str = "https://as.example";
const CLIENT: &str = "rs";
const TYP: &str = "token-introspection+jwt";
const THUMBPRINT: &str = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";
const NOT_A_JWT: &str = "not a signed JWT";
const NO_KEY: &str = "no key for the signature";
const RSA_PEM: &str = include_str!("../../jose/tests/fixtures/rsa2048.pem");

fn es_key(kid: &str) -> SigningKey {
    SigningKey::generate_es256()
        .unwrap()
        .with_kid(Kid::try_new(kid.to_owned()).unwrap())
}

fn rsa_key(kid: &str) -> SigningKey {
    SigningKey::from_pkcs8_pem(&Secret::new(RSA_PEM.to_owned()))
        .unwrap()
        .with_kid(Kid::try_new(kid.to_owned()).unwrap())
}

fn key_set(keys: &[&SigningKey]) -> JwkSet {
    JwkSet::new(keys.iter().map(|k| k.verifying_key()).collect()).unwrap()
}

fn jwks_json(keys: &[&SigningKey]) -> String {
    key_set(keys).to_json()
}

/// The claims of an answer at [`NOW`] around `token_introspection`.
fn claims(ti: Value) -> Value {
    json!({ "iss": ISSUER, "aud": CLIENT, "iat": NOW, "token_introspection": ti })
}

fn sign_with(claims: &Value, key: &SigningKey, typ: Option<&str>) -> String {
    let mut options = SignOptions::new();
    if let Some(typ) = typ {
        options = options.typ(typ);
    }
    jws::sign(claims.to_string().as_bytes(), key, &options).unwrap()
}

fn sign(claims: &Value, key: &SigningKey) -> String {
    sign_with(claims, key, Some(TYP))
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// A token with a hand-written header and a dummy signature.
fn forged(header: &Value) -> String {
    format!(
        "{}.{}.{}",
        b64(header.to_string().as_bytes()),
        b64(claims(active()).to_string().as_bytes()),
        b64(b"signature")
    )
}

fn raw(body: impl Into<Vec<u8>>) -> Reply {
    Reply::Raw(body.into())
}

fn builder_for(
    a: &FakeAs,
    clock: &Arc<TestClock>,
    signed: SignedResponse,
) -> IntrospectionVerifierBuilder {
    IntrospectionVerifier::builder(
        IntrospectionEndpoint::Url(a.url()),
        ClientCredentials::new(CLIENT, "s3cret-value"),
    )
    .clock(clock.clone())
    .signed_response(signed)
}

fn jwks_source(a: &FakeAs) -> SignedResponse {
    SignedResponse::new(ISSUER, KeySource::JwksUri(a.jwks_url()), [Algorithm::Es256])
}

struct Env {
    a: FakeAs,
    key: SigningKey,
    clock: Arc<TestClock>,
    v: IntrospectionVerifier,
}

/// A fake AS whose JWKS holds `key` (kid `k1`), and a verifier that uses it.
async fn env() -> Env {
    env_with(|b| b).await
}

async fn env_with(
    f: impl FnOnce(IntrospectionVerifierBuilder) -> IntrospectionVerifierBuilder,
) -> Env {
    let key = es_key("k1");
    let a = FakeAs::start(Reply::Status(500)).await;
    a.set_jwks(jwks_json(&[&key]));
    let clock = TestClock::new(NOW);
    let v = f(builder_for(&a, &clock, jwks_source(&a))).build().unwrap();
    Env { a, key, clock, v }
}

impl Env {
    fn answer(&self, claims: &Value) {
        self.a.set(raw(sign(claims, &self.key)));
    }

    async fn verify(&self) -> Result<Option<VerifiedToken>, IntrospectionError> {
        verify(&self.v).await
    }

    /// The `reason` of the `InvalidResponse` that the current answer causes.
    async fn reason(&self) -> &'static str {
        match self.verify().await {
            Err(IntrospectionError::InvalidResponse { reason, .. }) => reason,
            other => panic!("expected InvalidResponse, got {other:?}"),
        }
    }
}

async fn verify(v: &IntrospectionVerifier) -> Result<Option<VerifiedToken>, IntrospectionError> {
    match v.verify(&bearer("tok")).await {
        Ok(t) => Ok(t),
        Err(e) => Err(e
            .source()
            .and_then(|s| s.downcast_ref::<IntrospectionError>())
            .expect("source is an IntrospectionError")
            .clone()),
    }
}

// ---- F-1, F-2: the request ----

#[tokio::test]
async fn f1_without_signed_response_the_request_asks_for_json() {
    let a = FakeAs::start(Reply::json(&active())).await;
    let v = IntrospectionVerifier::builder(
        IntrospectionEndpoint::Url(a.url()),
        ClientCredentials::new(CLIENT, "s3cret-value"),
    )
    .clock(TestClock::new(NOW))
    .build()
    .unwrap();
    assert!(verify(&v).await.unwrap().is_some());
    assert_eq!(a.last().accept.as_deref(), Some("application/json"));
}

#[tokio::test]
async fn f2_signed_response_asks_only_for_the_jwt_and_changes_nothing_else() {
    let e = env().await;
    e.answer(&claims(active()));
    assert!(e.verify().await.unwrap().is_some());
    let jwt_request = e.a.last();
    assert_eq!(
        jwt_request.accept.as_deref(),
        Some("application/token-introspection+jwt")
    );

    let json_as = FakeAs::start(Reply::json(&active())).await;
    let v = IntrospectionVerifier::builder(
        IntrospectionEndpoint::Url(json_as.url()),
        ClientCredentials::new(CLIENT, "s3cret-value"),
    )
    .clock(TestClock::new(NOW))
    .build()
    .unwrap();
    verify(&v).await.unwrap();
    let json_request = json_as.last();
    assert_eq!(jwt_request.method, "POST");
    assert_eq!(jwt_request.method, json_request.method);
    assert_eq!(jwt_request.body, json_request.body);
    assert_eq!(jwt_request.content_type, json_request.content_type);
    assert_eq!(jwt_request.authorization, json_request.authorization);
}

#[tokio::test]
async fn f2_client_secret_post_sends_the_same_body_in_jwt_mode() {
    use komainu_resource_server::introspection::ClientAuthMethod;
    let key = es_key("k1");
    let a = FakeAs::start(raw(sign(&claims(active()), &key))).await;
    a.set_jwks(jwks_json(&[&key]));
    let clock = TestClock::new(NOW);
    let v = IntrospectionVerifier::builder(
        IntrospectionEndpoint::Url(a.url()),
        ClientCredentials::new(CLIENT, "s3cret-value").method(ClientAuthMethod::ClientSecretPost),
    )
    .clock(clock)
    .signed_response(jwks_source(&a))
    .build()
    .unwrap();
    assert!(verify(&v).await.unwrap().is_some());
    let last = a.last();
    assert!(last.authorization.is_none());
    assert!(last.body.contains("client_id=rs"));
    assert!(last.body.contains("token=tok"));
}

// ---- F-3: the same result as JSON ----

fn with(f: impl FnOnce(&mut Value)) -> Value {
    let mut v = active();
    f(&mut v);
    v
}

#[tokio::test]
async fn f3_json_and_jwt_give_the_same_result() {
    let cases = [
        active(),
        json!({"active": false}),
        with(|v| v["exp"] = json!(NOW - 61)),
        with(|v| v["exp"] = json!(NOW - 59)),
        with(|v| v["token_type"] = json!("DPoP")),
        with(|v| {
            v["token_type"] = json!("DPoP");
            v["cnf"] = json!({"jkt": THUMBPRINT});
        }),
        with(|v| v["cnf"] = json!({"x5t#S256": THUMBPRINT})),
        with(|v| v["cnf"] = json!({"jwk": {"kty": "EC"}})),
        with(|v| v["cnf"] = json!({"jkt": THUMBPRINT, "x5t#S256": THUMBPRINT})),
        with(|v| v["token_type"] = json!("mac")),
        with(|v| {
            v.as_object_mut().unwrap().remove("client_id");
        }),
        with(|v| v["aud"] = json!([RESOURCE, "https://other.example"])),
        with(|v| v["scope"] = json!(5)),
        with(|v| v["sub"] = json!("app")),
        with(|v| v["authorization_details"] = json!("x")),
    ];
    let key = es_key("k1");
    for (i, ti) in cases.into_iter().enumerate() {
        let json_as = FakeAs::start(Reply::json(&ti)).await;
        let json_v = IntrospectionVerifier::builder(
            IntrospectionEndpoint::Url(json_as.url()),
            ClientCredentials::new(CLIENT, "s3cret-value"),
        )
        .clock(TestClock::new(NOW))
        .build()
        .unwrap();

        let jwt_as = FakeAs::start(raw(sign(&claims(ti.clone()), &key))).await;
        jwt_as.set_jwks(jwks_json(&[&key]));
        let jwt_v = builder_for(&jwt_as, &TestClock::new(NOW), jwks_source(&jwt_as))
            .build()
            .unwrap();

        let expected = verify(&json_v).await.unwrap();
        let actual = verify(&jwt_v).await.unwrap();
        assert_eq!(actual, expected, "case {i}: {ti}");
    }
}

#[tokio::test]
async fn f3_an_active_answer_is_mapped() {
    let e = env().await;
    e.answer(&claims(active()));
    let t = e.verify().await.unwrap().unwrap();
    assert_eq!(t.client_id, "app");
    assert_eq!(t.subject.as_deref(), Some("user-1"));
    assert_eq!(t.expires_at.unix_timestamp(), NOW + 60);
}

#[tokio::test]
async fn an_inactive_answer_is_none() {
    let e = env().await;
    e.answer(&claims(json!({"active": false})));
    assert_eq!(e.verify().await.unwrap(), None);
}

// ---- F-4: §5.2, one test per row ----

#[tokio::test]
async fn row1_what_is_not_a_signed_jwt() {
    let e = env().await;
    let valid = sign(&claims(active()), &e.key);
    let parts: Vec<&str> = valid.split('.').collect();
    let bodies: Vec<(&str, Vec<u8>)> = vec![
        ("json", active().to_string().into_bytes()),
        ("empty", Vec::new()),
        ("not utf-8", vec![0xff, 0xfe, b'.', b'.']),
        ("jwe", format!("{}.a.b.c.d", parts[0]).into_bytes()),
        (
            "two parts",
            format!("{}.{}", parts[0], parts[1]).into_bytes(),
        ),
        (
            "alg none",
            forged(&json!({"alg": "none", "typ": TYP})).into_bytes(),
        ),
        (
            "unknown alg",
            forged(&json!({"alg": "XYZ", "typ": TYP})).into_bytes(),
        ),
        (
            "crit",
            forged(&json!({"alg": "ES256", "typ": TYP, "crit": ["x"], "x": 1})).into_bytes(),
        ),
        (
            "header is not an object",
            format!("{}.{}.{}", b64(b"[]"), parts[1], parts[2]).into_bytes(),
        ),
    ];
    for (name, body) in bodies {
        e.a.set(raw(body));
        assert_eq!(e.reason().await, NOT_A_JWT, "{name}");
    }
    assert_eq!(e.a.jwks_hits(), 0, "keys are not fetched for these");
}

#[tokio::test]
async fn row2_typ() {
    let e = env().await;
    let c = claims(active());
    for typ in [
        None,
        Some("JWT"),
        Some("at+jwt"),
        Some("token-introspection+jw"),
    ] {
        e.a.set(raw(sign_with(&c, &e.key, typ)));
        assert_eq!(e.reason().await, "unexpected typ", "{typ:?}");
    }
    for typ in [
        "token-introspection+jwt",
        "Token-Introspection+JWT",
        "application/token-introspection+jwt",
        "APPLICATION/TOKEN-INTROSPECTION+JWT",
    ] {
        e.a.set(raw(sign_with(&c, &e.key, Some(typ))));
        assert!(e.verify().await.unwrap().is_some(), "{typ}");
    }
}

#[tokio::test]
async fn row3_cty() {
    let e = env().await;
    e.a.set(raw(forged(
        &json!({"alg": "ES256", "kid": "k1", "typ": TYP, "cty": "JWT"}),
    )));
    assert_eq!(e.reason().await, "unexpected cty");
}

#[tokio::test]
async fn row4_alg_must_be_allowed() {
    let e = env().await;
    e.a.set(raw(sign(&claims(active()), &rsa_key("k1"))));
    assert_eq!(e.reason().await, "alg is not allowed");
    assert_eq!(e.a.jwks_hits(), 0);
}

#[tokio::test]
async fn row5_a_key_must_exist() {
    let e = env().await;
    let other = es_key("unknown");
    e.a.set(raw(sign(&claims(active()), &other)));
    assert_eq!(e.reason().await, NO_KEY);
}

#[tokio::test]
async fn row5_without_kid_a_key_of_the_alg_is_used() {
    let no_kid = SigningKey::generate_es256().unwrap();
    let e = env().await;
    let jwt = sign(&claims(active()), &no_kid);
    // The JWKS has only `k1` (a different key of the same alg): the signature fails.
    e.a.set(raw(jwt.clone()));
    assert_eq!(e.reason().await, "invalid signature");
    // With the key itself in the JWKS (without a kid), it passes after the cache expires.
    e.a.set_jwks(jwks_json(&[&no_kid]));
    e.clock.advance(3601);
    e.a.set(raw(sign(
        &json!({"iss": ISSUER, "aud": CLIENT, "iat": NOW + 3601, "token_introspection": with(|v| v["exp"] = json!(NOW + 4000))}),
        &no_kid,
    )));
    assert!(e.verify().await.unwrap().is_some());
}

#[tokio::test]
async fn row6_the_signature_must_be_valid() {
    let e = env().await;
    // Same kid, other key.
    let impostor = es_key("k1");
    e.a.set(raw(sign(&claims(active()), &impostor)));
    assert_eq!(e.reason().await, "invalid signature");
    // A changed payload.
    let valid = sign(&claims(active()), &e.key);
    let parts: Vec<&str> = valid.split('.').collect();
    let other = b64(claims(json!({"active": false})).to_string().as_bytes());
    e.a.set(raw(format!("{}.{other}.{}", parts[0], parts[2])));
    assert_eq!(e.reason().await, "invalid signature");
}

#[tokio::test]
async fn row6_the_kid_key_must_have_the_alg_of_the_header() {
    // The JWKS has an RSA key with kid `k1`; the token says ES256 and `k1`.
    let rsa = rsa_key("k1");
    let e = env_with(|b| {
        b.signed_response(SignedResponse::new(
            ISSUER,
            KeySource::Static(key_set(&[&rsa])),
            [Algorithm::Es256, Algorithm::Rs256],
        ))
    })
    .await;
    e.a.set(raw(sign(&claims(active()), &e.key)));
    assert_eq!(e.reason().await, "invalid signature");
}

#[tokio::test]
async fn row7_claims_must_be_valid() {
    let e = env().await;
    // A duplicate key at the top level and in `token_introspection`.
    for payload in [
        format!(
            r#"{{"iss":"{ISSUER}","iss":"{ISSUER}","aud":"{CLIENT}","iat":{NOW},"token_introspection":{{"active":false}}}}"#
        ),
        format!(
            r#"{{"iss":"{ISSUER}","aud":"{CLIENT}","iat":{NOW},"token_introspection":{{"active":false,"active":true}}}}"#
        ),
        "[]".to_owned(),
    ] {
        let jwt = jws::sign(payload.as_bytes(), &e.key, &SignOptions::new().typ(TYP)).unwrap();
        e.a.set(raw(jwt));
        assert_eq!(e.reason().await, "invalid claims", "{payload}");
    }
    // A registered claim of the wrong type.
    for c in [
        json!({"iss": 1, "aud": CLIENT, "iat": NOW, "token_introspection": {"active": false}}),
        json!({"iss": ISSUER, "aud": 1, "iat": NOW, "token_introspection": {"active": false}}),
        json!({"iss": ISSUER, "aud": CLIENT, "iat": "now", "token_introspection": {"active": false}}),
        json!({"iss": ISSUER, "aud": CLIENT, "iat": NOW, "exp": "x", "token_introspection": {"active": false}}),
    ] {
        e.answer(&c);
        assert_eq!(e.reason().await, "invalid claims", "{c}");
    }
}

#[tokio::test]
async fn row8_iss() {
    let e = env().await;
    for iss in [
        Some(json!("https://as.example/")),
        Some(json!("HTTPS://as.example")),
        Some(json!("")),
        None,
    ] {
        let mut c = claims(active());
        match iss {
            Some(v) => c["iss"] = v,
            None => {
                c.as_object_mut().unwrap().remove("iss");
            }
        }
        e.answer(&c);
        assert_eq!(e.reason().await, "iss does not match", "{c}");
    }
}

#[tokio::test]
async fn row9_aud() {
    let e = env().await;
    for aud in [
        Some(json!("other")),
        Some(json!(["other", "rs2"])),
        Some(json!([])),
        None,
    ] {
        let mut c = claims(active());
        match aud {
            Some(v) => c["aud"] = v,
            None => {
                c.as_object_mut().unwrap().remove("aud");
            }
        }
        e.answer(&c);
        assert_eq!(e.reason().await, "aud does not match", "{c}");
    }
    let mut c = claims(active());
    c["aud"] = json!(["other", CLIENT]);
    e.answer(&c);
    assert!(e.verify().await.unwrap().is_some());
}

#[tokio::test]
async fn row10_iat_range_includes_both_ends() {
    let e = env().await; // leeway 60 s, the clock stands at NOW
    let at = |iat: Option<i64>| {
        let mut c = claims(active());
        match iat {
            Some(i) => c["iat"] = json!(i),
            None => {
                c.as_object_mut().unwrap().remove("iat");
            }
        }
        c
    };
    for (iat, ok) in [
        (NOW - 61, false),
        (NOW - 60, true),
        (NOW, true),
        (NOW + 60, true),
        (NOW + 61, false),
    ] {
        e.answer(&at(Some(iat)));
        if ok {
            assert!(e.verify().await.unwrap().is_some(), "iat {iat}");
        } else {
            assert_eq!(
                e.reason().await,
                "iat is missing or out of range",
                "iat {iat}"
            );
        }
    }
    e.answer(&at(None));
    assert_eq!(e.reason().await, "iat is missing or out of range");
}

#[tokio::test]
async fn row10_leeway_is_the_setting() {
    let e = env_with(|b| b.leeway(Duration::from_secs(5))).await;
    for (iat, ok) in [
        (NOW - 6, false),
        (NOW - 5, true),
        (NOW + 5, true),
        (NOW + 6, false),
    ] {
        let mut c = claims(active());
        c["iat"] = json!(iat);
        e.answer(&c);
        assert_eq!(e.verify().await.is_ok(), ok, "iat {iat}");
    }
}

#[tokio::test]
async fn row11_exp_and_nbf_when_present() {
    let e = env().await;
    let with_time = |name: &str, t: i64| {
        let mut c = claims(active());
        c[name] = json!(t);
        c
    };
    for (name, t, ok) in [
        ("exp", NOW - 61, false),
        ("exp", NOW - 60, false),
        ("exp", NOW - 59, true),
        ("nbf", NOW + 60, true),
        ("nbf", NOW + 61, false),
    ] {
        e.answer(&with_time(name, t));
        if ok {
            assert!(e.verify().await.unwrap().is_some(), "{name} {t}");
        } else {
            assert_eq!(e.reason().await, "expired or not yet valid", "{name} {t}");
        }
    }
}

#[tokio::test]
async fn row12_token_introspection_must_be_an_object() {
    let e = env().await;
    for value in [Some(json!([])), Some(json!("x")), Some(json!(null)), None] {
        let mut c = claims(active());
        match value {
            Some(v) => c["token_introspection"] = v,
            None => {
                c.as_object_mut().unwrap().remove("token_introspection");
            }
        }
        e.answer(&c);
        assert_eq!(
            e.reason().await,
            "token_introspection is not a JSON object",
            "{c}"
        );
    }
}

#[tokio::test]
async fn row13_active_must_be_a_boolean() {
    let e = env().await;
    for ti in [json!({}), json!({"active": "true"}), json!({"active": 1})] {
        e.answer(&claims(ti));
        assert_eq!(e.reason().await, "active is not a boolean");
    }
}

#[tokio::test]
async fn the_checks_run_in_the_order_of_the_table() {
    let e = env().await;
    // Row 2 before 3: a wrong typ and a cty.
    e.a.set(raw(forged(
        &json!({"alg": "ES256", "kid": "k1", "typ": "JWT", "cty": "JWT"}),
    )));
    assert_eq!(e.reason().await, "unexpected typ");
    // Row 6 before 8: a bad signature and a wrong issuer.
    let mut c = claims(active());
    c["iss"] = json!("https://evil.example");
    e.a.set(raw(sign(&c, &es_key("k1"))));
    assert_eq!(e.reason().await, "invalid signature");
    // Row 8 before 9 before 10.
    c["aud"] = json!("other");
    c["iat"] = json!(0);
    e.answer(&c);
    assert_eq!(e.reason().await, "iss does not match");
    c["iss"] = json!(ISSUER);
    e.answer(&c);
    assert_eq!(e.reason().await, "aud does not match");
    c["aud"] = json!(CLIENT);
    c["exp"] = json!(0);
    e.answer(&c);
    assert_eq!(e.reason().await, "iat is missing or out of range");
    c["iat"] = json!(NOW);
    e.answer(&c);
    assert_eq!(e.reason().await, "expired or not yet valid");
}

#[tokio::test]
async fn errors_of_the_exchange_are_the_same_as_for_json() {
    let e = env().await;
    e.a.set(Reply::Status(401));
    assert!(matches!(
        e.verify().await,
        Err(IntrospectionError::Status { status: 401, .. })
    ));
    e.a.set(Reply::Redirect);
    assert!(matches!(
        e.verify().await,
        Err(IntrospectionError::Status { status: 302, .. })
    ));
    // Longer than `max_body_bytes`.
    let small = env_with(|b| b.max_body_bytes(100)).await;
    small.answer(&claims(active()));
    assert!(matches!(
        small.verify().await,
        Err(IntrospectionError::TooLarge { limit: 100, .. })
    ));
}

// ---- F-5: keys ----

#[tokio::test]
async fn f5_an_unknown_kid_fetches_the_jwks_once_and_then_verifies() {
    let e = env().await;
    e.answer(&claims(active()));
    assert!(e.verify().await.unwrap().is_some());
    assert_eq!(e.a.jwks_hits(), 1);

    // The key rotates without notice.
    let k2 = es_key("k2");
    e.a.set_jwks(jwks_json(&[&k2]));
    e.clock.advance(61);
    let mut c = claims(active());
    c["iat"] = json!(NOW + 61);
    e.a.set(raw(sign(&c, &k2)));
    assert!(e.verify().await.unwrap().is_some());
    assert_eq!(e.a.jwks_hits(), 2);
    // The new key is cached now.
    assert!(e.verify().await.unwrap().is_some());
    assert_eq!(e.a.jwks_hits(), 2);
}

#[tokio::test]
async fn f5_within_min_refetch_interval_the_jwks_is_not_fetched_again() {
    let e = env().await;
    e.answer(&claims(active()));
    assert!(e.verify().await.unwrap().is_some());
    let k2 = es_key("k2");
    e.a.set_jwks(jwks_json(&[&k2]));
    e.clock.advance(1);
    let mut c = claims(active());
    c["iat"] = json!(NOW + 1);
    e.a.set(raw(sign(&c, &k2)));
    assert_eq!(e.reason().await, NO_KEY);
    assert_eq!(e.a.jwks_hits(), 1);
}

#[tokio::test]
async fn f5_a_refetch_that_still_lacks_the_key_is_an_error() {
    let e = env().await;
    e.answer(&claims(active()));
    assert!(e.verify().await.unwrap().is_some());
    e.clock.advance(61);
    let k3 = es_key("k3");
    let mut c = claims(active());
    c["iat"] = json!(NOW + 61);
    e.a.set(raw(sign(&c, &k3)));
    assert_eq!(e.reason().await, NO_KEY);
    assert_eq!(e.a.jwks_hits(), 2);
}

#[tokio::test]
async fn f5_a_failed_fetch_is_a_key_fetch_error() {
    let e = env().await;
    e.a.set_jwks("not json");
    e.answer(&claims(active()));
    assert!(matches!(
        e.verify().await,
        Err(IntrospectionError::KeyFetch(
            KeyFetchError::InvalidJwks { .. }
        ))
    ));
    // Too soon to try again, and no valid keys.
    assert!(matches!(
        e.verify().await,
        Err(IntrospectionError::KeyFetch(KeyFetchError::Unavailable))
    ));
}

#[tokio::test]
async fn f5_static_keys_are_never_fetched() {
    let key = es_key("k1");
    let a = FakeAs::start(Reply::Status(500)).await;
    let clock = TestClock::new(NOW);
    let v = builder_for(
        &a,
        &clock,
        SignedResponse::new(
            ISSUER,
            KeySource::Static(key_set(&[&key])),
            [Algorithm::Es256],
        ),
    )
    .build()
    .unwrap();
    a.set(raw(sign(&claims(active()), &key)));
    assert!(verify(&v).await.unwrap().is_some());
    a.set(raw(sign(&claims(active()), &es_key("other"))));
    match verify(&v).await {
        Err(IntrospectionError::InvalidResponse { reason, .. }) => assert_eq!(reason, NO_KEY),
        other => panic!("{other:?}"),
    }
    assert_eq!(a.jwks_hits(), 0);
}

#[tokio::test]
async fn f5_keys_that_another_request_fetched_meanwhile_are_used() {
    let old = es_key("old");
    let new = es_key("new");
    let e = env().await;
    e.a.set_jwks(jwks_json(&[&old]));
    e.a.set(raw(sign(&claims(active()), &new)));
    // (1) Request A starts fetching the keys; the answer (the old keys) is held.
    let hold = e.a.hold_next_jwks();
    let v = e.v.clone();
    let task = tokio::spawn(async move { verify(&v).await });
    tokio::time::timeout(Duration::from_secs(5), hold.arrived.notified())
        .await
        .expect("A fetches the JWKS");
    // (2) One second later, request B fetches the new keys and finishes.
    e.a.set_jwks(jwks_json(&[&new]));
    e.clock.advance(1);
    assert!(e.verify().await.unwrap().is_some());
    // (3) A gets the old keys, finds no key, cannot fetch (too soon), and reads the cache.
    hold.release.notify_one();
    let result = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("A finishes")
        .unwrap();
    assert!(result.unwrap().is_some());
    assert_eq!(e.a.jwks_hits(), 2);
}

#[tokio::test]
async fn f5_key_source_discover_finds_the_jwks_uri() {
    let key = es_key("k1");
    let a = FakeAs::start(Reply::Status(500)).await;
    a.set_jwks(jwks_json(&[&key]));
    let issuer = a.base.clone();
    a.set_meta(Reply::json(&json!({
        "issuer": issuer,
        "introspection_endpoint": a.url(),
        "jwks_uri": a.jwks_url(),
    })));
    let jwt = sign(
        &json!({"iss": issuer, "aud": CLIENT, "iat": NOW, "token_introspection": active()}),
        &key,
    );
    a.set(raw(jwt));
    let v = IntrospectionVerifier::builder(
        IntrospectionEndpoint::Discover {
            issuer: issuer.clone(),
        },
        ClientCredentials::new(CLIENT, "s3cret-value"),
    )
    .clock(TestClock::new(NOW))
    .signed_response(SignedResponse::new(
        issuer,
        KeySource::Discover,
        [Algorithm::Es256],
    ))
    .build()
    .unwrap();
    v.warm_up().await.unwrap();
    // Each Discover fetches the metadata once; the metadata is not shared.
    assert_eq!((a.meta_hits(), a.jwks_hits()), (2, 1));
    assert!(verify(&v).await.unwrap().is_some());
    assert_eq!((a.meta_hits(), a.jwks_hits()), (2, 1));
}

// ---- §5.1: BuildError and warm_up ----

fn build_error(
    endpoint: IntrospectionEndpoint,
    signed: SignedResponse,
) -> Result<IntrospectionVerifier, BuildError> {
    IntrospectionVerifier::builder(endpoint, ClientCredentials::new(CLIENT, "s"))
        .signed_response(signed)
        .build()
}

fn url_endpoint() -> IntrospectionEndpoint {
    IntrospectionEndpoint::Url("https://as.example/introspect".to_owned())
}

#[test]
fn build_errors_in_the_documented_order() {
    let bad_jwks = || KeySource::JwksUri("http://api.example/jwks".to_owned());
    let discover = |issuer: &str| IntrospectionEndpoint::Discover {
        issuer: issuer.to_owned(),
    };
    let es = [Algorithm::Es256];

    // 1: an empty issuer comes before the rest of the signed response.
    assert_eq!(
        build_error(url_endpoint(), SignedResponse::new("", bad_jwks(), [])).err(),
        Some(BuildError::EmptyIssuer)
    );
    // 2: no algorithm comes before the issuer mismatch.
    assert_eq!(
        build_error(
            discover(ISSUER),
            SignedResponse::new("other", bad_jwks(), [])
        )
        .err(),
        Some(BuildError::NoAlgorithms)
    );
    // 3: the issuer mismatch comes before the URL of the JWKS.
    assert_eq!(
        build_error(
            discover(ISSUER),
            SignedResponse::new("https://other.example", bad_jwks(), es)
        )
        .err(),
        Some(BuildError::IssuerMismatch)
    );
    // 4: the URL of the JWKS, and the issuer of `KeySource::Discover`.
    assert_eq!(
        build_error(url_endpoint(), SignedResponse::new(ISSUER, bad_jwks(), es)).err(),
        Some(BuildError::InvalidUrl {
            field: "jwks_uri",
            reason: "must be https (http only for loopback)"
        })
    );
    assert_eq!(
        build_error(
            url_endpoint(),
            SignedResponse::new("http://as.example", KeySource::Discover, es)
        )
        .err(),
        Some(BuildError::InvalidUrl {
            field: "issuer",
            reason: "must be https (http only for loopback)"
        })
    );
    // 5: a static key set without a key of an allowed algorithm.
    let rsa_only = KeySource::Static(key_set(&[&rsa_key("r")]));
    assert_eq!(
        build_error(url_endpoint(), SignedResponse::new(ISSUER, rsa_only, es)).err(),
        Some(BuildError::NoUsableStaticKey)
    );
    // The issuer of a static or JWKS source is only a string, not a URL.
    assert!(
        build_error(
            url_endpoint(),
            SignedResponse::new(
                "not a url",
                KeySource::JwksUri("https://as.example/jwks".to_owned()),
                es
            )
        )
        .is_ok()
    );
    // Duplicates in the algorithms are ignored.
    assert!(
        build_error(
            url_endpoint(),
            SignedResponse::new(
                ISSUER,
                KeySource::JwksUri("https://as.example/jwks".to_owned()),
                [Algorithm::Es256, Algorithm::Es256]
            )
        )
        .is_ok()
    );
}

#[test]
fn the_existing_checks_come_before_the_signed_response() {
    let err = IntrospectionVerifier::builder(
        IntrospectionEndpoint::Url("http://as.example/introspect".to_owned()),
        ClientCredentials::new(CLIENT, "s"),
    )
    .signed_response(SignedResponse::new("", KeySource::Discover, []))
    .build()
    .err();
    assert!(matches!(
        err,
        Some(BuildError::InvalidUrl {
            field: "introspection_endpoint",
            ..
        })
    ));
    let err = IntrospectionVerifier::builder(
        IntrospectionEndpoint::Url("https://as.example/introspect".to_owned()),
        ClientCredentials::new(CLIENT, "s"),
    )
    .leeway(Duration::from_secs(7200))
    .signed_response(SignedResponse::new("", KeySource::Discover, []))
    .build()
    .err();
    assert_eq!(err, Some(BuildError::InvalidSetting { name: "leeway" }));
}

#[tokio::test]
async fn warm_up_fetches_the_keys() {
    let e = env().await;
    e.v.warm_up().await.unwrap();
    assert_eq!(e.a.jwks_hits(), 1);
    e.v.warm_up().await.unwrap();
    assert_eq!(e.a.jwks_hits(), 1, "cached");
}

#[tokio::test]
async fn warm_up_reports_a_failed_fetch_and_ignores_static_keys() {
    let e = env().await;
    e.a.set_jwks("[]");
    assert!(matches!(
        e.v.warm_up().await,
        Err(IntrospectionError::KeyFetch(
            KeyFetchError::InvalidJwks { .. }
        ))
    ));
    let a = FakeAs::start(Reply::Status(500)).await;
    let v = builder_for(
        &a,
        &TestClock::new(NOW),
        SignedResponse::new(
            ISSUER,
            KeySource::Static(key_set(&[&e.key])),
            [Algorithm::Es256],
        ),
    )
    .build()
    .unwrap();
    v.warm_up().await.unwrap();
    assert_eq!((a.jwks_hits(), a.hits()), (0, 0));
}

// ---- N-1, N-2 ----

#[tokio::test]
async fn n1_nothing_secret_is_in_errors_or_debug() {
    let e = env().await;
    let jwt = sign(&claims(json!({"active": 1})), &e.key);
    e.a.set(raw(jwt.clone()));
    let token = bearer("tok-never-leak-this");
    let err = e.v.verify(&token).await.unwrap_err();
    let mut text = format!("{err} {err:?}");
    let mut source = err.source();
    while let Some(s) = source {
        text.push_str(&format!(" {s} {s:?}"));
        source = s.source();
    }
    // A failure to fetch the keys too.
    e.a.set_jwks("x");
    e.clock.advance(3601);
    let mut c = claims(active());
    c["iat"] = json!(NOW + 3601);
    let other = es_key("zz");
    let jwt2 = sign(&c, &other);
    e.a.set(raw(jwt2.clone()));
    let err2 = e.v.verify(&token).await.unwrap_err();
    text.push_str(&format!(" {err2} {err2:?}"));
    let builder_debug = format!(
        "{:?}",
        builder_for(
            &e.a,
            &e.clock,
            SignedResponse::new(
                ISSUER,
                KeySource::JwksUri(e.a.jwks_url()),
                [Algorithm::Es256]
            )
        )
    );
    text.push_str(&format!(" {:?} {builder_debug}", e.v));
    assert!(builder_debug.contains("signed_response"));
    for secret in ["tok-never-leak-this", "s3cret-value", &jwt, &jwt2] {
        assert!(!text.contains(secret), "{secret} is in {text}");
    }
}

#[tokio::test]
async fn n2_other_algorithms_are_refused_before_a_key_is_used() {
    let e = env().await;
    for header in [
        json!({"alg": "none", "kid": "k1", "typ": TYP}),
        json!({"alg": "HS256", "kid": "k1", "typ": TYP}),
        json!({"alg": "HS512", "typ": TYP}),
        json!({"alg": "RS256", "kid": "k1", "typ": TYP}),
        json!({"alg": "ES384", "kid": "k1", "typ": TYP}),
    ] {
        e.a.set(raw(forged(&header)));
        let reason = e.reason().await;
        assert!(
            reason == NOT_A_JWT || reason == "alg is not allowed",
            "{header}: {reason}"
        );
    }
    assert_eq!(e.a.jwks_hits(), 0, "no key was fetched");
}

/// Returns `NOW` the first time and `NOW + 100` after that: the request starts at `NOW` and
/// the answer is received at `NOW + 100`.
struct TwoStep(std::sync::atomic::AtomicUsize);

impl komainu_resource_server::Clock for TwoStep {
    fn now(&self) -> time::OffsetDateTime {
        let n = self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        time::OffsetDateTime::from_unix_timestamp(if n == 0 { NOW } else { NOW + 100 }).unwrap()
    }
}

#[tokio::test]
async fn row10_iat_range_runs_from_the_start_of_the_request_to_its_reception() {
    for (iat, ok) in [
        (NOW - 61, false),
        (NOW - 60, true),
        (NOW + 160, true),
        (NOW + 161, false),
    ] {
        let key = es_key("k1");
        let mut c = claims(with(|v| v["exp"] = json!(NOW + 100_000)));
        c["iat"] = json!(iat);
        let a = FakeAs::start(raw(sign(&c, &key))).await;
        let v = IntrospectionVerifier::builder(
            IntrospectionEndpoint::Url(a.url()),
            ClientCredentials::new(CLIENT, "s"),
        )
        .clock(Arc::new(TwoStep(Default::default())))
        .signed_response(SignedResponse::new(
            ISSUER,
            KeySource::Static(key_set(&[&key])),
            [Algorithm::Es256],
        ))
        .build()
        .unwrap();
        assert_eq!(verify(&v).await.is_ok(), ok, "iat {iat}");
    }
}

#[tokio::test]
async fn a_jwt_answer_over_8192_bytes_is_accepted() {
    let e = env().await;
    let c = claims(with(|v| v["x"] = json!("a".repeat(10_000))));
    let jwt = sign(&c, &e.key);
    assert!(jwt.len() > 8192 && jwt.len() <= 65536);
    e.a.set(raw(jwt));
    assert!(e.verify().await.unwrap().is_some());
}

#[tokio::test]
async fn a_key_of_a_disallowed_algorithm_is_not_used_for_its_kid() {
    let e = env().await;
    e.a.set_jwks(jwks_json(&[&rsa_key("k9"), &e.key]));
    e.a.set(raw(sign(&claims(active()), &es_key("k9"))));
    assert_eq!(e.reason().await, NO_KEY);
}
