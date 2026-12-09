//! Tests of the introspection request and of the mapping of answers.

#[path = "common/introspection.rs"]
mod common;

use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use komainu_resource_server::introspection::{
    ClientAuthMethod, ClientCredentials, IntrospectionEndpoint, IntrospectionError,
    IntrospectionVerifier, IntrospectionVerifierBuilder,
};
use komainu_resource_server::{Confirmation, TokenVerifier, VerifiedToken};
use serde_json::{Value, json};

const THUMBPRINT: &str = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";

fn builder(a: &FakeAs, clock: &Arc<TestClock>) -> IntrospectionVerifierBuilder {
    IntrospectionVerifier::builder(
        IntrospectionEndpoint::Url(a.url()),
        ClientCredentials::new("rs", "secret"),
    )
    .clock(clock.clone())
}

async fn setup(reply: Value) -> (FakeAs, IntrospectionVerifier, Arc<TestClock>) {
    let a = FakeAs::start(Reply::json(&reply)).await;
    let clock = TestClock::new(NOW);
    let v = builder(&a, &clock).build().unwrap();
    (a, v, clock)
}

async fn verify(v: &IntrospectionVerifier) -> Option<VerifiedToken> {
    v.verify(&bearer("tok")).await.unwrap()
}

/// The `IntrospectionError` behind a failed verification.
async fn error(v: &IntrospectionVerifier) -> IntrospectionError {
    let err = v.verify(&bearer("tok")).await.unwrap_err();
    err.source()
        .and_then(|s| s.downcast_ref::<IntrospectionError>())
        .expect("source is an IntrospectionError")
        .clone()
}

fn with(f: impl FnOnce(&mut Value)) -> Value {
    let mut v = active();
    f(&mut v);
    v
}

// ---- F-1, F-3 ----

#[tokio::test]
async fn the_request_sends_the_user_agent_of_this_crate() {
    let (a, v, _) = setup(active()).await;
    verify(&v).await;
    assert_eq!(
        a.last().user_agent.as_deref(),
        Some(concat!(
            "komainu-resource-server/",
            env!("CARGO_PKG_VERSION")
        ))
    );
}

#[tokio::test]
async fn active_token_is_mapped() {
    let (_a, v, _) = setup(active()).await;
    let t = verify(&v).await.unwrap();
    assert_eq!(t.client_id, "app");
    assert_eq!(t.subject.as_deref(), Some("user-1"));
    assert_eq!(
        t.scopes.iter().map(String::as_str).collect::<Vec<_>>(),
        ["read", "write"]
    );
    assert_eq!(t.audiences, [RESOURCE]);
    assert_eq!(t.expires_at.unix_timestamp(), NOW + 60);
}

#[tokio::test]
async fn subject_is_none_without_sub_or_when_it_is_the_client() {
    let (_a, v, _) = setup(with(|v| {
        v.as_object_mut().unwrap().remove("sub");
    }))
    .await;
    assert_eq!(verify(&v).await.unwrap().subject, None);
    let (_a, v, _) = setup(with(|v| v["sub"] = json!("app"))).await;
    assert_eq!(verify(&v).await.unwrap().subject, None);
}

#[tokio::test]
async fn optional_members() {
    let (_a, v, _) = setup(with(|v| {
        v.as_object_mut().unwrap().remove("scope");
    }))
    .await;
    assert!(verify(&v).await.unwrap().scopes.is_empty());

    let (_a, v, _) = setup(with(|v| v["aud"] = json!(["https://b.example", RESOURCE]))).await;
    assert_eq!(
        verify(&v).await.unwrap().audiences,
        ["https://b.example", RESOURCE]
    );

    let (_a, v, _) = setup(with(|v| v["token_type"] = json!("bearer"))).await;
    assert!(verify(&v).await.is_some());
    let (_a, v, _) = setup(with(|v| {
        v.as_object_mut().unwrap().remove("token_type");
    }))
    .await;
    assert!(verify(&v).await.is_some());
}

#[tokio::test]
async fn dpop_token_type_needs_a_jkt() {
    for token_type in ["DPoP", "dpop"] {
        let (_a, v, _) = setup(with(|v| {
            v["token_type"] = json!(token_type);
            v["cnf"] = json!({"jkt": THUMBPRINT});
        }))
        .await;
        let token = verify(&v).await.unwrap();
        assert_eq!(
            token.confirmation,
            Some(Confirmation::Jkt(THUMBPRINT.to_owned()))
        );
    }
}

// ---- F-2 ----

#[tokio::test]
async fn unusable_answers_are_none() {
    let mut cases = vec![
        json!({"active": false}),
        json!({"active": false, "client_id": 1}),
    ];
    for name in ["client_id", "aud", "exp"] {
        cases.push(with(|v| {
            v.as_object_mut().unwrap().remove(name);
        }));
    }
    cases.extend([
        with(|v| v["client_id"] = json!("")),
        with(|v| v["client_id"] = json!(1)),
        with(|v| v["exp"] = json!("1")),
        with(|v| v["exp"] = json!(1.5)),
        with(|v| v["exp"] = json!(null)),
        with(|v| v["exp"] = json!(i64::MAX)),
        with(|v| v["aud"] = json!([])),
        with(|v| v["aud"] = json!([1])),
        with(|v| v["aud"] = json!([""])),
        with(|v| v["aud"] = json!("")),
        with(|v| v["aud"] = json!(null)),
        with(|v| v["scope"] = json!("a  b")),
        with(|v| v["scope"] = json!(null)),
        with(|v| v["scope"] = json!(1)),
        with(|v| v["sub"] = json!("")),
        with(|v| v["sub"] = json!(null)),
        // A DPoP answer needs a `cnf.jkt`.
        with(|v| v["token_type"] = json!("DPoP")),
        with(|v| {
            v["token_type"] = json!("DPoP");
            v["cnf"] = json!({"x5t#S256": THUMBPRINT});
        }),
        with(|v| {
            v["token_type"] = json!("DPoP");
            v["cnf"] = json!({"jkt": "short"});
        }),
        with(|v| v["token_type"] = json!("MAC")),
        with(|v| v["token_type"] = json!(1)),
        with(|v| v["token_type"] = json!(null)),
    ]);
    for case in cases {
        let (_a, v, _) = setup(case.clone()).await;
        assert!(verify(&v).await.is_none(), "{case}");
    }
}

#[tokio::test]
async fn expiry_boundary_includes_leeway() {
    // leeway is 60 s by default: `exp = now - 60` is expired, `exp = now - 59` is not.
    let (_a, v, _) = setup(with(|v| v["exp"] = json!(NOW - 60))).await;
    assert!(verify(&v).await.is_none());
    let (_a, v, _) = setup(with(|v| v["exp"] = json!(NOW - 59))).await;
    assert!(verify(&v).await.is_some());
}

#[tokio::test]
async fn expiry_follows_the_clock_and_leeway_setting() {
    let a = FakeAs::start(Reply::json(&active())).await;
    let clock = TestClock::new(NOW);
    let v = builder(&a, &clock)
        .leeway(Duration::from_secs(0))
        .build()
        .unwrap();
    assert!(verify(&v).await.is_some());
    clock.advance(59);
    assert!(verify(&v).await.is_some());
    clock.advance(1);
    assert!(verify(&v).await.is_none());
}

#[tokio::test]
async fn long_token_is_not_sent() {
    let a = FakeAs::start(Reply::json(&active())).await;
    let v = builder(&a, &TestClock::new(NOW))
        .max_token_len(10)
        .build()
        .unwrap();
    assert!(v.verify(&bearer("a".repeat(11))).await.unwrap().is_none());
    assert_eq!(a.hits(), 0);
    assert!(v.verify(&bearer("a".repeat(10))).await.unwrap().is_some());
    assert_eq!(a.hits(), 1);
}

#[tokio::test]
async fn default_token_limit_is_16384() {
    let a = FakeAs::start(Reply::json(&active())).await;
    let v = builder(&a, &TestClock::new(NOW)).build().unwrap();
    assert!(
        v.verify(&bearer("a".repeat(16385)))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(a.hits(), 0);
    assert!(
        v.verify(&bearer("a".repeat(16384)))
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(a.hits(), 1);
}

// ---- F-4, F-5, F-6 ----

#[tokio::test]
async fn request_shape_with_basic_auth() {
    let a = FakeAs::start(Reply::json(&active())).await;
    let v = IntrospectionVerifier::builder(
        IntrospectionEndpoint::Url(a.url()),
        ClientCredentials::new("a:b", "p%q r"),
    )
    .clock(TestClock::new(NOW))
    .build()
    .unwrap();
    assert!(v.verify(&bearer("t.k~+/=")).await.unwrap().is_some());
    let r = a.last();
    assert_eq!(r.method, "POST");
    assert_eq!(r.path, "/introspect");
    assert_eq!(
        r.content_type.as_deref(),
        Some("application/x-www-form-urlencoded")
    );
    assert_eq!(r.accept.as_deref(), Some("application/json"));
    assert_eq!(r.body, "token=t.k%7E%2B%2F%3D&token_type_hint=access_token");
    // base64("a%3Ab:p%25q+r")
    assert_eq!(
        r.authorization.as_deref(),
        Some("Basic YSUzQWI6cCUyNXErcg==")
    );
}

#[tokio::test]
async fn client_secret_post() {
    let a = FakeAs::start(Reply::json(&active())).await;
    let v = IntrospectionVerifier::builder(
        IntrospectionEndpoint::Url(a.url()),
        ClientCredentials::new("rs", "se cret").method(ClientAuthMethod::ClientSecretPost),
    )
    .clock(TestClock::new(NOW))
    .build()
    .unwrap();
    assert!(v.verify(&bearer("tok")).await.unwrap().is_some());
    let r = a.last();
    assert_eq!(r.authorization, None);
    assert_eq!(
        r.body,
        "token=tok&token_type_hint=access_token&client_id=rs&client_secret=se+cret"
    );
}

// ---- F-7 ----

#[tokio::test]
async fn failures_are_errors() {
    for status in [401, 500] {
        let a = FakeAs::start(Reply::Status(status)).await;
        let v = builder(&a, &TestClock::new(NOW)).build().unwrap();
        assert_eq!(
            error(&v).await,
            IntrospectionError::Status {
                url: a.url(),
                status
            }
        );
    }

    // Redirects are not followed.
    let a = FakeAs::start(Reply::Redirect).await;
    let v = builder(&a, &TestClock::new(NOW)).build().unwrap();
    assert_eq!(
        error(&v).await,
        IntrospectionError::Status {
            url: a.url(),
            status: 302
        }
    );
    assert_eq!(a.hits(), 1);

    let invalid = |a: &FakeAs, reason| IntrospectionError::InvalidResponse {
        url: a.url(),
        reason,
    };
    for (body, reason) in [
        ("not json", "not a JSON object"),
        ("[]", "not a JSON object"),
        ("{}", "active is not a boolean"),
        (r#"{"active":"true"}"#, "active is not a boolean"),
        (r#"{"active":null}"#, "active is not a boolean"),
    ] {
        let a = FakeAs::start(Reply::Json(body.to_owned())).await;
        let v = builder(&a, &TestClock::new(NOW)).build().unwrap();
        assert_eq!(error(&v).await, invalid(&a, reason), "{body}");
    }
    let a = FakeAs::start(Reply::Raw(vec![0xff, 0xfe])).await;
    let v = builder(&a, &TestClock::new(NOW)).build().unwrap();
    assert_eq!(error(&v).await, invalid(&a, "not a JSON object"));
}

#[tokio::test]
async fn body_over_the_limit() {
    let a = FakeAs::start(Reply::Raw(vec![b' '; 101])).await;
    let v = builder(&a, &TestClock::new(NOW))
        .max_body_bytes(100)
        .build()
        .unwrap();
    assert_eq!(
        error(&v).await,
        IntrospectionError::TooLarge {
            url: a.url(),
            limit: 100
        }
    );
}

#[tokio::test]
async fn streamed_body_over_the_limit() {
    // Chunked, so there is no Content-Length: the limit is enforced on the chunks.
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/introspect", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0; 4096];
        let _ = stream.read(&mut buf);
        let mut out = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for _ in 0..101 {
            out.extend_from_slice(b"1\r\n \r\n");
        }
        out.extend_from_slice(b"0\r\n\r\n");
        let _ = stream.write_all(&out);
    });
    let v = IntrospectionVerifier::builder(
        IntrospectionEndpoint::Url(url.clone()),
        ClientCredentials::new("rs", "secret"),
    )
    .max_body_bytes(100)
    .build()
    .unwrap();
    assert_eq!(
        error(&v).await,
        IntrospectionError::TooLarge { url, limit: 100 }
    );
}

#[tokio::test]
async fn timeout_and_connection_failure() {
    let a = FakeAs::start(Reply::Hang).await;
    let v = builder(&a, &TestClock::new(NOW))
        .http_timeout(Duration::from_millis(100))
        .build()
        .unwrap();
    assert_eq!(
        error(&v).await,
        IntrospectionError::Timeout { url: a.url() }
    );

    // A port nobody listens on.
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let dead = format!("http://127.0.0.1:{port}/introspect");
    let v = IntrospectionVerifier::builder(
        IntrospectionEndpoint::Url(dead.clone()),
        ClientCredentials::new("rs", "s3cr3t-value"),
    )
    .build()
    .unwrap();
    let IntrospectionError::Transport { url, .. } = error(&v).await else {
        panic!("expected Transport");
    };
    assert_eq!(url, dead);
}

// ---- F-8, F-13 (Url) ----

#[tokio::test]
async fn url_does_not_fetch_metadata() {
    let (a, v, _) = setup(active()).await;
    v.warm_up().await.unwrap();
    assert!(verify(&v).await.is_some());
    assert_eq!(a.meta_hits(), 0);
    assert_eq!(a.hits(), 1);
}

// ---- N-2 ----

#[tokio::test]
async fn errors_do_not_leak_secrets() {
    let secret = "s3cr3t-value";
    let token = "tok-value";
    let a = FakeAs::start(Reply::Status(401)).await;
    let v = IntrospectionVerifier::builder(
        IntrospectionEndpoint::Url(a.url()),
        ClientCredentials::new("rs", secret).method(ClientAuthMethod::ClientSecretPost),
    )
    .build()
    .unwrap();
    let e = v.verify(&bearer(token)).await.unwrap_err();
    let text = format!("{e} {e:?}");
    assert!(!text.contains(secret) && !text.contains(token), "{text}");

    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let v = IntrospectionVerifier::builder(
        IntrospectionEndpoint::Url(format!("http://127.0.0.1:{port}/introspect")),
        ClientCredentials::new("rs", secret),
    )
    .build()
    .unwrap();
    let e = v.verify(&bearer(token)).await.unwrap_err();
    let text = format!("{e} {e:?}");
    assert!(!text.contains(secret) && !text.contains(token), "{text}");
}

// ---- N-3 ----

#[tokio::test]
async fn answers_are_not_cached() {
    let (a, v, _) = setup(active()).await;
    assert!(verify(&v).await.is_some());
    assert!(verify(&v).await.is_some());
    assert_eq!(a.hits(), 2);
    // A revocation shows at once.
    a.set(Reply::json(&json!({"active": false})));
    assert!(verify(&v).await.is_none());
    assert_eq!(a.hits(), 3);
}

// ---- cnf ----

#[tokio::test]
async fn cnf_is_read() {
    let (_a, v, _) = setup(active()).await;
    assert_eq!(verify(&v).await.unwrap().confirmation, None);
    let cases = [
        (
            json!({"jkt": THUMBPRINT}),
            Confirmation::Jkt(THUMBPRINT.into()),
        ),
        (
            json!({"x5t#S256": THUMBPRINT}),
            Confirmation::X5tS256(THUMBPRINT.into()),
        ),
        (
            json!({"jwk": {"kty": "EC", "crv": "P-256", "x": "a", "y": "b"}}),
            Confirmation::Unsupported,
        ),
        (json!({"jwk": "x"}), Confirmation::Unsupported),
    ];
    for (cnf, want) in cases {
        let (_a, v, _) = setup(with(|v| v["cnf"] = cnf.clone())).await;
        assert_eq!(verify(&v).await.unwrap().confirmation, Some(want), "{cnf}");
    }
}

#[tokio::test]
async fn bad_cnf_makes_the_token_invalid() {
    for cnf in [
        json!({"x5t#S256": "bad"}),
        json!(null),
        json!("x"),
        json!({"jkt": THUMBPRINT, "x5t#S256": THUMBPRINT}),
    ] {
        let (_a, v, _) = setup(with(|v| v["cnf"] = cnf.clone())).await;
        assert!(verify(&v).await.is_none(), "{cnf}");
    }
}

// ---- authorization_details ----

#[tokio::test]
async fn authorization_details_are_read_in_order() {
    let (_a, v, _) = setup(with(|v| {
        v["authorization_details"] = json!([{"type": "b"}, {"type": "a", "x": 1}]);
    }))
    .await;
    let token = verify(&v).await.unwrap();
    let types: Vec<_> = token
        .authorization_details
        .iter()
        .map(|d| &d["type"])
        .collect();
    assert_eq!(types, [&json!("b"), &json!("a")]);
    let (_a, v, _) = setup(with(|v| v["authorization_details"] = json!([]))).await;
    assert!(verify(&v).await.unwrap().authorization_details.is_empty());
}

#[tokio::test]
async fn absent_authorization_details_are_empty() {
    let (_a, v, _) = setup(active()).await;
    assert!(verify(&v).await.unwrap().authorization_details.is_empty());
}

#[tokio::test]
async fn authorization_details_that_are_not_an_array_make_the_token_invalid() {
    for value in [json!(null), json!("x"), json!({"type": "a"}), json!(1)] {
        let (_a, v, _) = setup(with(|v| v["authorization_details"] = value.clone())).await;
        assert!(verify(&v).await.is_none(), "{value}");
    }
}

#[tokio::test]
async fn a_non_object_authorization_detail_makes_the_token_invalid() {
    for value in [json!([{"type": "a"}, "x"]), json!([null]), json!([[]])] {
        let (_a, v, _) = setup(with(|v| v["authorization_details"] = value.clone())).await;
        assert!(verify(&v).await.is_none(), "{value}");
    }
}
