use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use komainu_vci::{
    AuthorizationCodeGrant, CredentialConfiguration, CredentialIssuerMetadata, CredentialOffer,
    CredentialOfferEndpoint, CredentialOfferError, InMemoryCredentialOfferStore,
    PreAuthorizedCodeGrant, PublishError, QrError, TxCode, TxCodeInputMode, Url, qr_svg,
};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;

const ISSUER: &str = "https://issuer.example";

fn metadata(servers: &[&str]) -> CredentialIssuerMetadata {
    let mut builder = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "identity",
            CredentialConfiguration::sd_jwt_vc("https://c.example/id"),
        )
        .credential_configuration(
            "other",
            CredentialConfiguration::sd_jwt_vc("https://c.example/o"),
        );
    for s in servers {
        builder = builder.authorization_server(*s);
    }
    builder.build().unwrap()
}

fn builder() -> komainu_vci::CredentialOfferBuilder {
    CredentialOffer::builder(ISSUER).credential_configuration_id("identity")
}

fn offer() -> CredentialOffer {
    builder()
        .pre_authorized_code(PreAuthorizedCodeGrant::new("SECRET-CODE").tx_code(TxCode::numeric(6)))
        .build()
        .unwrap()
}

fn json(offer: &CredentialOffer) -> serde_json::Value {
    serde_json::from_str(&offer.to_json()).unwrap()
}

// F-20

#[test]
fn builds_the_json_of_section_4_1_1() {
    let offer = CredentialOffer::builder(ISSUER)
        .credential_configuration_id("b")
        .credential_configuration_id("a")
        .pre_authorized_code(
            PreAuthorizedCodeGrant::new("abc")
                .tx_code(TxCode::text(4).description("Sent by SMS"))
                .authorization_server("https://auth.example"),
        )
        .authorization_code(AuthorizationCodeGrant::new().issuer_state("st"))
        .build()
        .unwrap();
    assert_eq!(
        offer.to_json(),
        r#"{"credential_issuer":"https://issuer.example","credential_configuration_ids":["b","a"],"grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"pre-authorized_code":"abc","tx_code":{"input_mode":"text","length":4,"description":"Sent by SMS"},"authorization_server":"https://auth.example"},"authorization_code":{"issuer_state":"st"}}}"#
    );
    assert_eq!(offer.credential_configuration_ids(), ["b", "a"]);
    assert_eq!(offer.pre_authorized_code().unwrap().code(), "abc");
    assert!(offer.authorization_code().is_some());
    assert_eq!(offer.credential_issuer(), ISSUER);
}

#[test]
fn numeric_input_mode_and_missing_length() {
    let o = builder()
        .pre_authorized_code(PreAuthorizedCodeGrant::new("c").tx_code(TxCode::numeric(8)))
        .build()
        .unwrap();
    let v = json(&o);
    let tx = &v["grants"]["urn:ietf:params:oauth:grant-type:pre-authorized_code"]["tx_code"];
    assert_eq!(
        tx,
        &serde_json::json!({"input_mode": "numeric", "length": 8})
    );
    let o = builder()
        .pre_authorized_code(
            PreAuthorizedCodeGrant::new("c").tx_code(TxCode::unspecified(TxCodeInputMode::Numeric)),
        )
        .build()
        .unwrap();
    let v = json(&o);
    let tx = &v["grants"]["urn:ietf:params:oauth:grant-type:pre-authorized_code"]["tx_code"];
    assert_eq!(tx, &serde_json::json!({"input_mode": "numeric"}));
}

#[test]
fn authorization_code_grant_alone_is_an_empty_object() {
    let o = builder()
        .authorization_code(AuthorizationCodeGrant::new())
        .build()
        .unwrap();
    assert_eq!(
        json(&o)["grants"],
        serde_json::json!({"authorization_code": {}})
    );
}

#[test]
fn build_rules() {
    use CredentialOfferError as E;
    let pre = || PreAuthorizedCodeGrant::new("c");
    let ok = |b: komainu_vci::CredentialOfferBuilder| b.pre_authorized_code(pre());
    assert!(matches!(
        CredentialOffer::builder("http://issuer.example")
            .credential_configuration_id("a")
            .pre_authorized_code(pre())
            .build(),
        Err(E::InvalidCredentialIssuer)
    ));
    assert!(matches!(
        CredentialOffer::builder("https://issuer.example/?x=1")
            .credential_configuration_id("a")
            .pre_authorized_code(pre())
            .build(),
        Err(E::InvalidCredentialIssuer)
    ));
    assert!(matches!(
        ok(CredentialOffer::builder(ISSUER)).build(),
        Err(E::NoConfiguration)
    ));
    for bad in ["", "a\nb", &"x".repeat(256)] {
        assert!(matches!(
            ok(CredentialOffer::builder(ISSUER).credential_configuration_id(bad)).build(),
            Err(E::InvalidConfigurationId)
        ));
    }
    assert!(
        ok(CredentialOffer::builder(ISSUER).credential_configuration_id("x".repeat(255)))
            .build()
            .is_ok()
    );
    assert!(matches!(
        ok(builder().credential_configuration_id("identity")).build(),
        Err(E::DuplicateConfigurationId(id)) if id == "identity"
    ));
    assert!(matches!(builder().build(), Err(E::NoGrant)));
    for code in ["", "a\tb"] {
        assert!(matches!(
            builder()
                .pre_authorized_code(PreAuthorizedCodeGrant::new(code))
                .build(),
            Err(E::InvalidPreAuthorizedCode)
        ));
    }
    for tx in [
        TxCode::numeric(0),
        TxCode::numeric(9),
        TxCode::text(100),
        TxCode::numeric(6).description("x".repeat(301)),
    ] {
        assert!(matches!(
            builder().pre_authorized_code(pre().tx_code(tx)).build(),
            Err(E::InvalidTxCode)
        ));
    }
    for tx in [
        TxCode::numeric(1),
        TxCode::numeric(8),
        TxCode::numeric(6).description("あ".repeat(300)),
    ] {
        assert!(
            builder()
                .pre_authorized_code(pre().tx_code(tx))
                .build()
                .is_ok()
        );
    }
    for state in ["", "a\u{7}", &"s".repeat(513)] {
        assert!(matches!(
            builder()
                .authorization_code(AuthorizationCodeGrant::new().issuer_state(state))
                .build(),
            Err(E::InvalidIssuerState)
        ));
    }
    assert!(
        builder()
            .authorization_code(AuthorizationCodeGrant::new().issuer_state("s".repeat(512)))
            .build()
            .is_ok()
    );
    assert!(matches!(
        builder()
            .pre_authorized_code(pre().authorization_server("http://auth.example"))
            .build(),
        Err(E::InvalidAuthorizationServer)
    ));
    assert!(matches!(
        builder()
            .authorization_code(AuthorizationCodeGrant::new().authorization_server("nope"))
            .build(),
        Err(E::InvalidAuthorizationServer)
    ));
}

#[test]
fn json_round_trip_and_checks() {
    let o = offer();
    assert_eq!(CredentialOffer::from_json(&o.to_json()).unwrap(), o);
    // `grants` may be missing when reading.
    let o = CredentialOffer::from_json(
        r#"{"credential_issuer":"https://issuer.example","credential_configuration_ids":["a"]}"#,
    )
    .unwrap();
    assert!(o.pre_authorized_code().is_none() && o.authorization_code().is_none());
    assert_eq!(
        o.to_json(),
        r#"{"credential_issuer":"https://issuer.example","credential_configuration_ids":["a"]}"#
    );
    // Invalid values are rejected as in `build`.
    assert!(matches!(
        CredentialOffer::from_json(
            r#"{"credential_issuer":"http://x","credential_configuration_ids":["a"]}"#
        ),
        Err(CredentialOfferError::InvalidCredentialIssuer)
    ));
    assert!(matches!(
        CredentialOffer::from_json(
            r#"{"credential_issuer":"https://issuer.example","credential_configuration_ids":["a"],"grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"pre-authorized_code":"c","tx_code":{"length":"x"}}}}"#
        ),
        Err(CredentialOfferError::Malformed)
    ));
    // `input_mode` is optional and means numeric.
    let o = CredentialOffer::from_json(
        r#"{"credential_issuer":"https://issuer.example","credential_configuration_ids":["a"],"grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"pre-authorized_code":"c","tx_code":{"length":6}}}}"#,
    )
    .unwrap();
    let tx = &json(&o)["grants"]["urn:ietf:params:oauth:grant-type:pre-authorized_code"]["tx_code"];
    assert_eq!(
        tx,
        &serde_json::json!({"input_mode": "numeric", "length": 6})
    );
    let o = CredentialOffer::from_json(
        r#"{"credential_issuer":"https://issuer.example","credential_configuration_ids":["a"],"grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"pre-authorized_code":"c","tx_code":{}}}}"#,
    )
    .unwrap();
    assert_eq!(
        json(&o)["grants"]["urn:ietf:params:oauth:grant-type:pre-authorized_code"]["tx_code"],
        serde_json::json!({"input_mode": "numeric"})
    );
    assert!(matches!(
        CredentialOffer::from_json("[]"),
        Err(CredentialOfferError::Malformed)
    ));
    assert!(matches!(
        CredentialOffer::from_json(
            r#"{"credential_issuer":"https://issuer.example","credential_configuration_ids":["a"],"grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"pre-authorized_code":"c","tx_code":{"input_mode":"numeric","length":9}}}}"#
        ),
        Err(CredentialOfferError::InvalidTxCode)
    ));
}

#[test]
fn debug_hides_the_code() {
    let o = offer();
    let dump = format!("{o:?} {:?}", o.pre_authorized_code().unwrap());
    assert!(!dump.contains("SECRET-CODE"), "{dump}");
    assert!(dump.contains("<redacted>"));
    assert!(dump.contains("length: Some(6)"));
}

// F-21

#[test]
fn check_against_metadata() {
    use CredentialOfferError as E;
    let meta = metadata(&["https://auth.example"]);
    let grant = || PreAuthorizedCodeGrant::new("c");
    assert!(offer().check_against(&meta).is_ok());
    let o = CredentialOffer::builder("https://other.example")
        .credential_configuration_id("identity")
        .pre_authorized_code(grant())
        .build()
        .unwrap();
    assert!(matches!(o.check_against(&meta), Err(E::IssuerMismatch)));
    let o = builder()
        .credential_configuration_id("nope")
        .credential_configuration_id("nope2")
        .pre_authorized_code(grant())
        .build()
        .unwrap();
    assert!(matches!(o.check_against(&meta), Err(E::UnknownConfigurationId(id)) if id == "nope"));
    let o = builder()
        .pre_authorized_code(grant().authorization_server("https://evil.example"))
        .build()
        .unwrap();
    assert!(matches!(
        o.check_against(&meta),
        Err(E::UnknownAuthorizationServer)
    ));
    let o = builder()
        .pre_authorized_code(grant().authorization_server("https://auth.example"))
        .build()
        .unwrap();
    assert!(o.check_against(&meta).is_ok());
    let o = builder()
        .authorization_code(
            AuthorizationCodeGrant::new().authorization_server("https://evil.example"),
        )
        .build()
        .unwrap();
    assert!(matches!(
        o.check_against(&meta),
        Err(E::UnknownAuthorizationServer)
    ));

    // No server in the metadata: only the issuer itself.
    let none = metadata(&[]);
    let o = builder()
        .pre_authorized_code(grant().authorization_server(ISSUER))
        .build()
        .unwrap();
    assert!(o.check_against(&none).is_ok());
    let o = builder()
        .pre_authorized_code(grant().authorization_server("https://auth.example"))
        .build()
        .unwrap();
    assert!(matches!(
        o.check_against(&none),
        Err(E::UnknownAuthorizationServer)
    ));
    assert!(offer().check_against(&none).is_ok());

    // Two or more servers: the grant has to name one.
    let two = metadata(&["https://a.example", "https://b.example"]);
    assert!(matches!(
        offer().check_against(&two),
        Err(E::UnknownAuthorizationServer)
    ));
    let o = builder()
        .pre_authorized_code(grant().authorization_server("https://b.example"))
        .build()
        .unwrap();
    assert!(o.check_against(&two).is_ok());
}

// F-22

#[test]
fn by_value_uri() {
    let o = offer();
    let uri = o.by_value_uri();
    let s = uri.as_str();
    let encoded = s
        .strip_prefix("openid-credential-offer://?credential_offer=")
        .unwrap();
    assert!(!encoded.contains(['{', '"', ' ', ':']));
    let decoded: String =
        url::form_urlencoded::parse(format!("credential_offer={encoded}").as_bytes())
            .next()
            .unwrap()
            .1
            .into_owned();
    assert_eq!(decoded, o.to_json());
    assert_eq!(uri.to_string(), s);
}

#[test]
fn by_reference_uri_and_base() {
    let url = Url::parse("https://issuer.example/credential-offer/abc?x=1&y=2").unwrap();
    let uri = CredentialOffer::by_reference_uri(&url);
    assert_eq!(
        uri.as_str(),
        "openid-credential-offer://?credential_offer_uri=https%3A%2F%2Fissuer.example%2Fcredential-offer%2Fabc%3Fx%3D1%26y%3D2"
    );
    let linked = uri
        .clone()
        .with_base("https://wallet.example/offer")
        .unwrap();
    assert_eq!(
        linked.as_str(),
        "https://wallet.example/offer?credential_offer_uri=https%3A%2F%2Fissuer.example%2Fcredential-offer%2Fabc%3Fx%3D1%26y%3D2"
    );
    let custom = offer().by_value_uri().with_base("haip-vci://").unwrap();
    assert!(
        custom
            .as_str()
            .starts_with("haip-vci://?credential_offer=%7B")
    );
    // A base can be changed again.
    let again = linked.with_base("openid-credential-offer://").unwrap();
    assert_eq!(again, uri);
    for bad in [
        "",
        "wallet.example/offer",
        "1x://a",
        "https://w.example/o?x=1",
        "https://w.example/o#f",
        "https://w.example/\u{7}",
        "https:",
        "a b://x",
        "://x",
    ] {
        assert!(
            matches!(
                uri.clone().with_base(bad),
                Err(CredentialOfferError::Malformed)
            ),
            "{bad:?}"
        );
    }
}

// F-23

fn app() -> (Router, CredentialOfferEndpoint) {
    let endpoint = CredentialOfferEndpoint::new(
        &metadata(&[]),
        Arc::new(InMemoryCredentialOfferStore::new()),
    );
    (endpoint.router(), endpoint)
}

async fn get(
    app: &Router,
    method: Method,
    path: &str,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (parts, body) = response.into_parts();
    (
        parts.status,
        parts.headers,
        body.collect().await.unwrap().to_bytes().to_vec(),
    )
}

fn offer_path(uri: &komainu_vci::OfferUri) -> (String, String) {
    let encoded = uri
        .as_str()
        .strip_prefix("openid-credential-offer://?credential_offer_uri=")
        .unwrap();
    let url: String = url::form_urlencoded::parse(format!("u={encoded}").as_bytes())
        .next()
        .unwrap()
        .1
        .into_owned();
    let url = Url::parse(&url).unwrap();
    (url.path().to_owned(), url.as_str().to_owned())
}

#[tokio::test]
async fn publish_and_fetch() {
    let (app, endpoint) = app();
    let o = offer();
    let uri = endpoint
        .publish(&o, OffsetDateTime::now_utc() + Duration::minutes(5))
        .await
        .unwrap();
    let (path, full) = offer_path(&uri);
    assert!(
        full.starts_with("https://issuer.example/credential-offer/"),
        "{full}"
    );
    let id = path.strip_prefix("/credential-offer/").unwrap();
    assert_eq!(id.len(), 22);
    let (status, headers, body) = get(&app, Method::GET, &path).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "application/json");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
    assert_eq!(String::from_utf8(body).unwrap(), o.to_json());
    // Two publishes make two ids.
    let other = endpoint
        .publish(&o, OffsetDateTime::now_utc() + Duration::minutes(5))
        .await
        .unwrap();
    assert_ne!(offer_path(&other).0, path);
}

#[tokio::test]
async fn unknown_malformed_and_wrong_method() {
    let (app, endpoint) = app();
    let uri = endpoint
        .publish(&offer(), OffsetDateTime::now_utc() + Duration::minutes(5))
        .await
        .unwrap();
    let (path, _) = offer_path(&uri);
    for bad in [
        "/credential-offer/AAAAAAAAAAAAAAAAAAAAAA",
        "/credential-offer/short",
        "/credential-offer/AAAAAAAAAAAAAAAAAAAAAAA",
        "/credential-offer/AAAAAAAAAAAAAAAAAAAA!!",
    ] {
        let (status, _, body) = get(&app, Method::GET, bad).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{bad}");
        assert!(body.is_empty());
    }
    assert_eq!(
        get(&app, Method::POST, &path).await.0,
        StatusCode::METHOD_NOT_ALLOWED
    );
}

#[tokio::test]
async fn expired_offer_is_404() {
    let (app, endpoint) = app();
    let uri = endpoint
        .publish(&offer(), OffsetDateTime::now_utc() + Duration::seconds(2))
        .await
        .unwrap();
    let (path, _) = offer_path(&uri);
    assert_eq!(get(&app, Method::GET, &path).await.0, StatusCode::OK);
    tokio::time::sleep(std::time::Duration::from_millis(2200)).await;
    assert_eq!(get(&app, Method::GET, &path).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn publish_errors() {
    let (_, endpoint) = app();
    let past = OffsetDateTime::now_utc() - Duration::seconds(1);
    assert!(matches!(
        endpoint.publish(&offer(), past).await,
        Err(PublishError::AlreadyExpired)
    ));
    let foreign = CredentialOffer::builder("https://other.example")
        .credential_configuration_id("identity")
        .authorization_code(AuthorizationCodeGrant::new())
        .build()
        .unwrap();
    assert!(matches!(
        endpoint
            .publish(&foreign, OffsetDateTime::now_utc() + Duration::minutes(1))
            .await,
        Err(PublishError::Offer(CredentialOfferError::IssuerMismatch))
    ));
}

#[tokio::test]
async fn issuer_with_a_path() {
    let meta = CredentialIssuerMetadata::builder("https://issuer.example/tenant/a")
        .credential_configuration(
            "identity",
            CredentialConfiguration::sd_jwt_vc("https://c.example/id"),
        )
        .build()
        .unwrap();
    let endpoint =
        CredentialOfferEndpoint::new(&meta, Arc::new(InMemoryCredentialOfferStore::new()));
    let o = CredentialOffer::builder("https://issuer.example/tenant/a")
        .credential_configuration_id("identity")
        .authorization_code(AuthorizationCodeGrant::new())
        .build()
        .unwrap();
    let uri = endpoint
        .publish(&o, OffsetDateTime::now_utc() + Duration::minutes(1))
        .await
        .unwrap();
    let (path, _) = offer_path(&uri);
    assert!(path.starts_with("/tenant/a/credential-offer/"));
    let app: Router = endpoint.router();
    assert_eq!(get(&app, Method::GET, &path).await.0, StatusCode::OK);
}

// F-24

#[test]
fn qr_svg_shape() {
    let svg = qr_svg(&offer().by_value_uri()).unwrap();
    assert!(svg.starts_with("<svg"), "{}", &svg[..40]);
    assert!(svg.contains("viewBox="));
    assert!(svg.contains("width=") && svg.contains("height="));
    assert!(svg.contains("#000000") && svg.contains("#ffffff"));
    assert!(!svg.contains("<?xml"));
}

#[test]
fn qr_svg_too_long() {
    let o = builder()
        .pre_authorized_code(PreAuthorizedCodeGrant::new("c".repeat(3000)))
        .build()
        .unwrap();
    assert!(matches!(qr_svg(&o.by_value_uri()), Err(QrError::TooLong)));
}
