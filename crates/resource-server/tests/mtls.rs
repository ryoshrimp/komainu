//! Tests of certificate-bound access tokens in `BearerLayer` (RFC 8705 §3, RFC 9440).

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http_body_util::BodyExt;
use komainu_resource_server::{
    BearerConfig, BearerLayer, BearerToken, BoxFuture, Confirmation, MtlsConfig, MtlsConfigError,
    MtlsMode, ProtectedResourceMetadata, TokenVerifier, VerifiedToken, VerifyError,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tower::ServiceExt;

const RESOURCE: &str = "https://api.example";
const TRUSTED: &str = "10.1.2.3:4000";
const UNTRUSTED: &str = "198.51.100.7:4000";
const CERT: &[u8] = b"leaf certificate der";
const OTHER_CERT: &[u8] = b"another certificate der";
const JKT: &str = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";

fn x5t(der: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(der))
}

fn line(der: &[u8]) -> String {
    format!(":{}:", STANDARD.encode(der))
}

/// `bound`: bound to [`CERT`]. `plain`: no `cnf`. `jkt`: bound to a key. `unsupported`:
/// `Confirmation::Unsupported`.
struct Fake;

impl TokenVerifier for Fake {
    fn verify<'a>(
        &'a self,
        token: &'a BearerToken,
    ) -> BoxFuture<'a, Result<Option<VerifiedToken>, VerifyError>> {
        Box::pin(async move {
            let verified = VerifiedToken::new(
                "client",
                BTreeSet::from(["read".to_owned()]),
                vec![RESOURCE.to_owned()],
                OffsetDateTime::now_utc(),
            );
            Ok(match token.as_str() {
                "bound" => Some(verified.with_confirmation(Confirmation::X5tS256(x5t(CERT)))),
                "plain" => Some(verified),
                "jkt" => Some(verified.with_confirmation(Confirmation::Jkt(JKT.to_owned()))),
                "unsupported" => Some(verified.with_confirmation(Confirmation::Unsupported)),
                _ => None,
            })
        })
    }
}

fn mtls(mode: MtlsMode) -> MtlsConfig {
    MtlsConfig::new(mode, ["10.0.0.0/8"]).unwrap()
}

fn config(mode: MtlsMode) -> BearerConfig {
    BearerConfig::new(RESOURCE).unwrap().with_mtls(mtls(mode))
}

/// The handler tells which certificate headers reached it.
async fn items(headers: HeaderMap) -> String {
    format!(
        "{}|{}",
        headers.contains_key("client-cert"),
        headers.contains_key("client-cert-chain")
    )
}

fn router(config: BearerConfig) -> Router {
    Router::new()
        .route("/items", get(items))
        .route("/form", post(items))
        .route_layer(BearerLayer::new(config, Arc::new(Fake)))
}

struct Call {
    token: &'static str,
    peer: Option<&'static str>,
    certs: Vec<String>,
    chain: Option<String>,
}

fn call(token: &'static str) -> Call {
    Call {
        token,
        peer: Some(TRUSTED),
        certs: Vec::new(),
        chain: None,
    }
}

impl Call {
    fn peer(mut self, peer: &'static str) -> Self {
        self.peer = Some(peer);
        self
    }

    fn no_peer(mut self) -> Self {
        self.peer = None;
        self
    }

    fn cert(mut self, value: impl Into<String>) -> Self {
        self.certs.push(value.into());
        self
    }

    fn chain(mut self, value: &str) -> Self {
        self.chain = Some(value.to_owned());
        self
    }

    fn request(&self) -> axum::http::request::Builder {
        let mut builder =
            Request::get("/items").header(header::AUTHORIZATION, format!("Bearer {}", self.token));
        for cert in &self.certs {
            builder = builder.header("client-cert", cert);
        }
        if let Some(chain) = &self.chain {
            builder = builder.header("client-cert-chain", chain);
        }
        builder
    }

    fn build(&self) -> Request<Body> {
        let mut request = self.request().body(Body::empty()).unwrap();
        if let Some(peer) = self.peer {
            request
                .extensions_mut()
                .insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
        }
        request
    }
}

async fn send(router: &Router, request: Request<Body>) -> (StatusCode, Option<String>, String) {
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let challenge = response
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .map(|v| v.to_str().unwrap().to_owned());
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        challenge,
        String::from_utf8_lossy(&body).into_owned(),
    )
}

async fn status(router: &Router, call: Call) -> StatusCode {
    send(router, call.build()).await.0
}

fn invalid_token(challenge: Option<String>) -> bool {
    challenge.is_some_and(|c| c.starts_with("Bearer ") && c.contains("error=\"invalid_token\""))
}

// ---- the table of the design ----

#[tokio::test]
async fn the_table_for_allowed_and_required() {
    let ok = StatusCode::OK;
    let no = StatusCode::UNAUTHORIZED;
    let matching = || call("bound").cert(line(CERT));
    let wrong = || call("bound").cert(line(OTHER_CERT));
    for (mode, none, bound, mismatch, jkt, unsupported) in [
        (MtlsMode::Allowed, ok, ok, no, no, no),
        (MtlsMode::Required, no, ok, no, no, no),
    ] {
        let app = router(config(mode));
        assert_eq!(status(&app, call("plain")).await, none, "{mode:?} none");
        assert_eq!(status(&app, matching()).await, bound, "{mode:?} bound");
        assert_eq!(status(&app, wrong()).await, mismatch, "{mode:?} mismatch");
        assert_eq!(status(&app, call("jkt")).await, jkt, "{mode:?} jkt");
        assert_eq!(
            status(&app, call("unsupported")).await,
            unsupported,
            "{mode:?} unsupported"
        );
    }
}

#[tokio::test]
async fn without_with_mtls_a_certificate_bound_token_is_refused_as_before() {
    let app = router(BearerConfig::new(RESOURCE).unwrap());
    let (code, challenge, _) = send(&app, call("bound").cert(line(CERT)).build()).await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    assert!(invalid_token(challenge));
    assert_eq!(status(&app, call("plain")).await, StatusCode::OK);
    // Nothing is removed without `with_mtls`: the inner service gets the headers as before.
    let (code, _, body) = send(&app, call("plain").cert(line(CERT)).no_peer().build()).await;
    assert_eq!((code, body.as_str()), (StatusCode::OK, "true|false"));
}

// ---- F-11: the four failures and the odd forms ----

#[tokio::test]
async fn a_certificate_other_than_the_bound_one_is_invalid_token() {
    let app = router(config(MtlsMode::Allowed));
    let (code, challenge, _) = send(&app, call("bound").cert(line(OTHER_CERT)).build()).await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    assert!(invalid_token(challenge));
}

#[tokio::test]
async fn no_certificate_is_invalid_token() {
    let app = router(config(MtlsMode::Allowed));
    let (code, challenge, _) = send(&app, call("bound").build()).await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    assert!(invalid_token(challenge));
}

#[tokio::test]
async fn a_malformed_certificate_is_invalid_token() {
    let app = router(config(MtlsMode::Allowed));
    for bad in [":!!:", "::", "AQID", "?1", "1", ":AQID:, :AQID:", ""] {
        let (code, challenge, _) = send(&app, call("bound").cert(bad).build()).await;
        assert_eq!(code, StatusCode::UNAUTHORIZED, "{bad:?}");
        assert!(invalid_token(challenge), "{bad:?}");
    }
}

#[tokio::test]
async fn an_untrusted_peer_is_invalid_token_even_with_the_right_certificate() {
    let app = router(config(MtlsMode::Allowed));
    let c = call("bound").cert(line(CERT)).peer(UNTRUSTED);
    let (code, challenge, _) = send(&app, c.build()).await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    assert!(invalid_token(challenge));
}

#[tokio::test]
async fn a_request_without_connect_info_is_invalid_token() {
    let app = router(config(MtlsMode::Allowed));
    let c = call("bound").cert(line(CERT)).no_peer();
    let (code, challenge, _) = send(&app, c.build()).await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    assert!(invalid_token(challenge));
}

#[tokio::test]
async fn two_client_cert_lines_are_invalid_token() {
    let app = router(config(MtlsMode::Allowed));
    let c = call("bound").cert(line(CERT)).cert(line(CERT));
    assert_eq!(status(&app, c).await, StatusCode::UNAUTHORIZED);
    let c = call("bound").cert(line(CERT)).cert(line(OTHER_CERT));
    assert_eq!(status(&app, c).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_parameter_on_the_certificate_is_invalid_token() {
    let app = router(config(MtlsMode::Allowed));
    let c = call("bound").cert(format!("{};a=1", line(CERT)));
    assert_eq!(status(&app, c).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_unpadded_or_spaced_byte_sequence_of_the_right_certificate_passes() {
    let app = router(config(MtlsMode::Allowed));
    let padded = line(CERT);
    assert!(padded.ends_with("=:") || padded.ends_with("==:"));
    let unpadded = format!(":{}:", STANDARD.encode(CERT).trim_end_matches('='));
    assert_ne!(unpadded, padded);
    for value in [unpadded, format!(" {padded} "), format!("  {padded}")] {
        let c = call("bound").cert(value.clone());
        assert_eq!(status(&app, c).await, StatusCode::OK, "{value:?}");
    }
}

#[tokio::test]
async fn the_certificate_chain_is_not_used() {
    let app = router(config(MtlsMode::Allowed));
    // The right certificate only in the chain does not count.
    let c = call("bound").cert(line(OTHER_CERT)).chain(&line(CERT));
    assert_eq!(status(&app, c).await, StatusCode::UNAUTHORIZED);
    // A broken chain does not matter either.
    let c = call("bound").cert(line(CERT)).chain("not a list ;;");
    assert_eq!(status(&app, c).await, StatusCode::OK);
}

#[tokio::test]
async fn a_mapped_ipv4_peer_is_checked_as_its_ipv4_address() {
    let app = router(config(MtlsMode::Allowed));
    let c = call("bound")
        .cert(line(CERT))
        .peer("[::ffff:10.1.2.3]:4000");
    assert_eq!(status(&app, c).await, StatusCode::OK);
    let c = call("bound")
        .cert(line(CERT))
        .peer("[::ffff:198.51.100.7]:4000");
    assert_eq!(status(&app, c).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_token_in_a_form_body_is_checked_the_same_way() {
    let app = router(config(MtlsMode::Allowed).allow_form_body(true));
    let form = |cert: &[u8]| {
        let mut request = Request::post("/form")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("client-cert", line(cert))
            .body(Body::from("access_token=bound"))
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(TRUSTED.parse::<SocketAddr>().unwrap()));
        request
    };
    assert_eq!(send(&app, form(CERT)).await.0, StatusCode::OK);
    assert_eq!(
        send(&app, form(OTHER_CERT)).await.0,
        StatusCode::UNAUTHORIZED
    );
}

// ---- N-3: forged headers ----

#[tokio::test]
async fn certificate_headers_of_an_untrusted_peer_do_not_reach_the_service() {
    let app = router(config(MtlsMode::Allowed));
    let app = &app;
    let seen = |c: Call| async move { send(app, c.build()).await };
    let base = || call("plain").cert(line(CERT)).chain(&line(CERT));

    let (code, _, body) = seen(base().peer(UNTRUSTED)).await;
    assert_eq!((code, body.as_str()), (StatusCode::OK, "false|false"));
    let (code, _, body) = seen(base().no_peer()).await;
    assert_eq!((code, body.as_str()), (StatusCode::OK, "false|false"));
    // A trusted proxy's headers are passed on.
    let (code, _, body) = seen(base()).await;
    assert_eq!((code, body.as_str()), (StatusCode::OK, "true|true"));
}

// ---- the metadata ----

fn metadata() -> ProtectedResourceMetadata {
    ProtectedResourceMetadata::new(RESOURCE).unwrap()
}

#[test]
fn metadata_has_the_member_in_either_call_order() {
    let a = BearerConfig::new(RESOURCE)
        .unwrap()
        .with_mtls(mtls(MtlsMode::Allowed))
        .with_metadata(metadata())
        .unwrap();
    let b = BearerConfig::new(RESOURCE)
        .unwrap()
        .with_metadata(metadata())
        .unwrap()
        .with_mtls(mtls(MtlsMode::Required));
    for c in [a, b] {
        let m = c.metadata().unwrap();
        assert!(m.tls_client_certificate_bound_access_tokens());
        let json: Value = serde_json::to_value(m).unwrap();
        assert_eq!(
            json["tls_client_certificate_bound_access_tokens"],
            json!(true)
        );
    }
    let c = BearerConfig::new(RESOURCE)
        .unwrap()
        .with_metadata(metadata())
        .unwrap();
    let m = c.metadata().unwrap();
    assert!(!m.tls_client_certificate_bound_access_tokens());
    let json: Value = serde_json::to_value(m).unwrap();
    assert!(
        json.get("tls_client_certificate_bound_access_tokens")
            .is_none()
    );
    assert!(c.mtls().is_none());
}

#[test]
fn the_config_keeps_its_mode() {
    let c = config(MtlsMode::Required);
    assert_eq!(c.mtls().unwrap().mode(), MtlsMode::Required);
}

#[test]
fn config_errors_through_the_public_api() {
    let e = |entries: &[&str]| MtlsConfig::new(MtlsMode::Allowed, entries).unwrap_err();
    assert_eq!(e(&[]), MtlsConfigError::NoTrustedProxy);
    assert_eq!(e(&["x"]), MtlsConfigError::InvalidProxy("x".into()));
    assert_eq!(
        e(&["10.0.0.1/8"]),
        MtlsConfigError::HostBitsSet("10.0.0.1/8".into())
    );
    for all in ["0.0.0.0/0", "::/0", "::ffff:0:0/96"] {
        assert_eq!(e(&[all]), MtlsConfigError::TrustsEveryAddress(all.into()));
    }
}

// ---- DPoP next to mTLS ----

#[cfg(feature = "dpop")]
mod with_dpop {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use komainu_jose::SigningKey;
    use komainu_resource_server::{DpopConfig, DpopMode, InMemoryDpopReplayCache};
    use p256::ecdsa::signature::Signer;
    use url::Url;

    use super::*;

    /// Answers `dpop` with a token bound to the key and the rest like [`Fake`].
    struct DpopFake {
        jkt: String,
    }

    impl TokenVerifier for DpopFake {
        fn verify<'a>(
            &'a self,
            token: &'a BearerToken,
        ) -> BoxFuture<'a, Result<Option<VerifiedToken>, VerifyError>> {
            if token.as_str() != "dpop" {
                return Fake.verify(token);
            }
            Box::pin(async move {
                Ok(Some(
                    VerifiedToken::new(
                        "client",
                        BTreeSet::from(["read".to_owned()]),
                        vec![RESOURCE.to_owned()],
                        OffsetDateTime::now_utc(),
                    )
                    .with_confirmation(Confirmation::Jkt(self.jkt.clone())),
                ))
            })
        }
    }

    fn proof(key: &p256::ecdsa::SigningKey, jwk: &Value, token: &str) -> String {
        let header = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk});
        let claims = json!({
            "jti": "j1",
            "htm": "GET",
            "htu": format!("{RESOURCE}/items"),
            "iat": OffsetDateTime::now_utc().unix_timestamp(),
            "ath": komainu_jose::dpop::access_token_hash(token),
        });
        let input = format!(
            "{}.{}",
            B64.encode(header.to_string()),
            B64.encode(claims.to_string())
        );
        let sig: p256::ecdsa::Signature = key.sign(input.as_bytes());
        format!("{input}.{}", B64.encode(sig.to_bytes()))
    }

    /// A router with DPoP allowed and mTLS required, and the key of the proofs.
    fn dpop_app() -> (Router, p256::ecdsa::SigningKey, Value) {
        use p256::pkcs8::DecodePrivateKey;
        let jose_key = SigningKey::generate_es256().unwrap();
        let pem = jose_key.to_pkcs8_pem().unwrap();
        let key = p256::ecdsa::SigningKey::from_pkcs8_pem(pem.expose_secret_ref()).unwrap();
        let jwk: Value = serde_json::from_str(&jose_key.verifying_key().to_jwk()).unwrap();
        let jkt = jose_key.verifying_key().jwk_thumbprint().to_string();
        let dpop = DpopConfig::new(
            DpopMode::Allowed,
            Url::parse(RESOURCE).unwrap(),
            Arc::new(InMemoryDpopReplayCache::new()),
        )
        .unwrap();
        let config = BearerConfig::new(RESOURCE)
            .unwrap()
            .with_dpop(dpop)
            .with_mtls(mtls(MtlsMode::Required));
        let app = Router::new()
            .route("/items", get(items))
            .route_layer(BearerLayer::new(config, Arc::new(DpopFake { jkt })));
        (app, key, jwk)
    }

    fn dpop_request(token: &str, proof: String, peer: &str, certs: bool) -> Request<Body> {
        let mut builder = Request::get("/items")
            .header(header::AUTHORIZATION, format!("DPoP {token}"))
            .header("dpop", proof);
        if certs {
            builder = builder
                .header("client-cert", line(CERT))
                .header("client-cert-chain", line(CERT));
        }
        let mut request = builder.body(Body::empty()).unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
        request
    }

    #[tokio::test]
    async fn a_certificate_bound_token_is_refused_in_the_dpop_scheme_and_forged_headers_are_removed()
     {
        let (app, key, jwk) = dpop_app();
        // The right certificate does not help a `X5tS256` token that arrives as DPoP.
        let request = dpop_request("bound", proof(&key, &jwk, "bound"), TRUSTED, true);
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let values: Vec<&str> = response
            .headers()
            .get_all(header::WWW_AUTHENTICATE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(values[0], "Bearer");
        assert!(
            values[1].starts_with("DPoP error=\"invalid_token\""),
            "{values:?}"
        );

        // A valid DPoP request from an untrusted peer: the inner service gets no certificate.
        let request = dpop_request("dpop", proof(&key, &jwk, "dpop"), UNTRUSTED, true);
        let (code, _, body) = send(&app, request).await;
        assert_eq!((code, body.as_str()), (StatusCode::OK, "false|false"));
    }

    #[tokio::test]
    async fn dpop_allowed_and_mtls_required_accept_both_kinds_of_tokens_and_refuse_plain_bearer() {
        let (app, key, jwk) = dpop_app();
        let request = dpop_request("dpop", proof(&key, &jwk, "dpop"), TRUSTED, false);
        assert_eq!(send(&app, request).await.0, StatusCode::OK);

        assert_eq!(
            status(&app, call("bound").cert(line(CERT))).await,
            StatusCode::OK
        );
        assert_eq!(status(&app, call("plain")).await, StatusCode::UNAUTHORIZED);
    }
}
