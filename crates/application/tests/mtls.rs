//! Client authentication with a TLS client certificate (RFC 8705 §2; mtls design §5.4).

mod common;

use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use base64::Engine;
use common::*;
use komainu_application::port::BoxFuture;
use komainu_application::{
    ClientAuthentication, ClientCertificate, Clock, IntrospectionRequest, JwksFetchError,
    JwksFetcher, PushedAuthorizationService, RegisterClient, RequestContext, RevocationRequest,
    TokenError, TokenService,
};
use komainu_domain::{
    ClientId, ClientKeys, JwksDocument, JwksUri, ResourceUri, SecurityProfile, SigningAlgorithm,
    TlsClientAuthSubject, TokenEndpointAuthMethod,
};
use komainu_jose::SigningKey;
use komainu_jose::x509::test_util::{ClientCertOptions, TestCa, TestCurve, self_signed_client};
use komainu_testkit::{StaticJwksFetcher, TestEnv};
use time::{Duration, OffsetDateTime};

/// Something to run once, when the keys are fetched.
type Hook = Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>>;

const CLIENT_DN: &str = "CN=client-1,O=Example";

/// A fetcher that runs `hook` (once) when it is asked for the keys.
#[derive(Clone)]
struct HookedFetcher {
    inner: StaticJwksFetcher,
    hook: Hook,
}

impl JwksFetcher for HookedFetcher {
    fn fetch<'a>(&'a self, uri: &'a JwksUri) -> BoxFuture<'a, Result<String, JwksFetchError>> {
        if let Some(hook) = self.hook.lock().unwrap().take() {
            hook();
        }
        self.inner.fetch(uri)
    }
}

struct Mtls {
    fx: Fixture,
    fetcher: StaticJwksFetcher,
    hook: Hook,
    ca: TestCa,
}

impl Mtls {
    fn new() -> Self {
        Self::with_profile(|config| config)
    }

    fn with_profile(
        adjust: impl FnOnce(
            komainu_application::ApplicationConfig,
        ) -> komainu_application::ApplicationConfig,
    ) -> Self {
        // The CA must be valid at the fixture's clock.
        let start = TestEnv::new(config()).clock.now();
        let ca = TestCa::iaca(TestCurve::P256, start);
        let config = adjust(
            config()
                .with_client_certificates(true)
                .with_tls_client_auth_trust_anchors(Some(ca.trust_anchors())),
        );
        let fetcher = StaticJwksFetcher::new();
        let hook = Arc::new(Mutex::new(None));
        let hooked = HookedFetcher {
            inner: fetcher.clone(),
            hook: Arc::clone(&hook),
        };
        let env = TestEnv::new(config).with_jwks_fetcher(Arc::new(hooked));
        Self {
            fx: Fixture::with_env(env),
            fetcher,
            hook,
            ca,
        }
    }

    fn now(&self) -> OffsetDateTime {
        self.fx.env.clock.now()
    }

    /// The context of a request that carries `cert` (`None`: no certificate).
    fn ctx(cert: Option<&ClientCertificate>) -> RequestContext {
        RequestContext {
            request_id: "req-1".to_owned(),
            client_ip: None,
            client_certificate: cert.map(|c| Arc::new(c.clone())),
        }
    }

    /// A `tls_client_auth` client identified by `subject`.
    fn register_tls(&self, subject: TlsClientAuthSubject) -> ClientId {
        self.register(RegisterClient {
            auth_method: TokenEndpointAuthMethod::TlsClientAuth,
            tls_client_auth_subject: Some(subject),
            ..confidential(&ALL_GRANTS)
        })
    }

    fn register(&self, input: RegisterClient) -> ClientId {
        block_on(self.fx.admin.register_client(&ctx(), input))
            .unwrap()
            .client
            .id
    }

    /// A `self_signed_tls_client_auth` client with `keys`.
    fn register_self_signed(&self, keys: ClientKeys) -> ClientId {
        self.register(RegisterClient {
            auth_method: TokenEndpointAuthMethod::SelfSignedTlsClientAuth,
            keys: Some(keys),
            ..confidential(&ALL_GRANTS)
        })
    }

    /// A certificate from the trusted CA for `key`.
    fn leaf(&self, options: &ClientCertOptions) -> ClientCertificate {
        let key = SigningKey::generate_es256().unwrap();
        let chain = self
            .ca
            .issue_client(&key.verifying_key(), options, self.now());
        certificate(chain.certificates())
    }

    fn token(
        &self,
        id: &ClientId,
        cert: Option<&ClientCertificate>,
    ) -> Result<komainu_application::TokenResponse, TokenError> {
        block_on(self.fx.token.exchange(
            &Self::ctx(cert),
            public_id(id),
            grant_request("client_credentials", Some("read")),
        ))
    }

    /// The `reason` of the audited authentication failures.
    fn reasons(&self) -> Vec<String> {
        failure_reasons(&self.fx)
    }

    fn assert_rejected(
        &self,
        result: Result<komainu_application::TokenResponse, TokenError>,
        reason: &str,
    ) {
        assert!(
            matches!(
                result,
                Err(TokenError::InvalidClient {
                    basic_attempted: false
                })
            ),
            "{result:?}"
        );
        assert_eq!(self.reasons(), [reason]);
    }
}

fn certificate(ders: &[Vec<u8>]) -> ClientCertificate {
    ClientCertificate::from_der(ders[0].clone(), ders[1..].to_vec()).unwrap()
}

fn public_id(id: &ClientId) -> ClientAuthentication {
    ClientAuthentication::PublicId {
        client_id: id.as_inner().to_string(),
    }
}

fn dns_options(name: &str) -> ClientCertOptions {
    ClientCertOptions {
        dns_names: vec![name.to_owned()],
        ..ClientCertOptions::new(CLIENT_DN)
    }
}

/// A JWK Set of `key` with the self-signed `cert` as `x5c`.
fn jwks_with_cert(key: &SigningKey, cert: &[u8]) -> String {
    let mut set: serde_json::Value = serde_json::from_str(&jwks_json(&[key])).unwrap();
    set["keys"][0]["x5c"] =
        serde_json::json!([base64::engine::general_purpose::STANDARD.encode(cert)]);
    set.to_string()
}

fn keys_of(json: &str) -> ClientKeys {
    ClientKeys::Jwks(JwksDocument::try_new(json.to_owned()).unwrap())
}

/// A self-signed certificate of `key` and the `jwks` that holds it.
fn self_signed(
    m: &Mtls,
    key: &SigningKey,
    options: &ClientCertOptions,
) -> (ClientCertificate, String) {
    let der = self_signed_client(key, options, m.now());
    (
        certificate(std::slice::from_ref(&der)),
        jwks_with_cert(key, &der),
    )
}

// ---- F-1, F-2, F-3 ----

#[test]
fn tls_client_auth_accepts_each_kind_of_attribute() {
    let m = Mtls::new();
    let ip: IpAddr = "192.0.2.7".parse().unwrap();
    let cases = [
        (
            TlsClientAuthSubject::SubjectDn("cn=Client-1,o=example".to_owned()),
            ClientCertOptions::new(CLIENT_DN),
        ),
        (
            TlsClientAuthSubject::SanDns("client.example.com".to_owned()),
            dns_options("client.example.com"),
        ),
        (
            TlsClientAuthSubject::SanUri("https://client.example.com/id".to_owned()),
            ClientCertOptions {
                uris: vec!["https://client.example.com/id".to_owned()],
                ..ClientCertOptions::new(CLIENT_DN)
            },
        ),
        (
            TlsClientAuthSubject::SanIp(ip),
            ClientCertOptions {
                ips: vec![ip],
                ..ClientCertOptions::new(CLIENT_DN)
            },
        ),
        (
            TlsClientAuthSubject::SanEmail("ops@example.com".to_owned()),
            ClientCertOptions {
                emails: vec!["ops@example.com".to_owned()],
                ..ClientCertOptions::new(CLIENT_DN)
            },
        ),
    ];
    for (subject, options) in cases {
        let id = m.register_tls(subject);
        let cert = m.leaf(&options);
        assert!(m.token(&id, Some(&cert)).is_ok());
    }
    assert!(m.reasons().is_empty());
}

#[test]
fn tls_client_auth_accepts_a_chain_through_an_intermediate() {
    let m = Mtls::new();
    let id = m.register_tls(TlsClientAuthSubject::SanDns(
        "client.example.com".to_owned(),
    ));
    let intermediate = m.ca.intermediate(m.now());
    let key = SigningKey::generate_es256().unwrap();
    let chain = intermediate.issue_client(
        &key.verifying_key(),
        &dns_options("client.example.com"),
        m.now(),
    );
    assert!(chain.certificates().len() >= 2);
    assert!(
        m.token(&id, Some(&certificate(chain.certificates())))
            .is_ok()
    );
}

#[test]
fn self_signed_tls_client_auth_accepts_jwks() {
    let m = Mtls::new();
    let key = key_with_kid("k1");
    let (cert, jwks) = self_signed(&m, &key, &ClientCertOptions::new(CLIENT_DN));
    let id = m.register_self_signed(keys_of(&jwks));
    assert!(m.token(&id, Some(&cert)).is_ok());
}

#[test]
fn self_signed_tls_client_auth_accepts_jwks_uri() {
    let m = Mtls::new();
    let key = key_with_kid("k1");
    let (cert, jwks) = self_signed(&m, &key, &ClientCertOptions::new(CLIENT_DN));
    m.fetcher.set(&jwks_uri(), Ok(jwks));
    let id = m.register_self_signed(ClientKeys::JwksUri(jwks_uri()));
    assert!(m.token(&id, Some(&cert)).is_ok());
}

// ---- the rows of the table ----

#[test]
fn row_1_no_certificate() {
    let m = Mtls::new();
    let id = m.register_tls(TlsClientAuthSubject::SanDns(
        "client.example.com".to_owned(),
    ));
    m.assert_rejected(m.token(&id, None), "no_client_certificate");
}

#[test]
fn an_unknown_client_id_is_not_a_mutual_tls_client() {
    // The dispatch reads `none` for an unknown id, so `none` rejects it.
    let m = Mtls::new();
    let cert = m.leaf(&dns_options("client.example.com"));
    let unknown = ClientId::try_new("nobody".to_owned()).unwrap();
    let result = m.token(&unknown, Some(&cert));
    assert!(matches!(result, Err(TokenError::InvalidClient { .. })));
    assert_eq!(m.reasons(), [""]);
}

#[test]
fn row_2a_client_disabled() {
    let m = Mtls::new();
    let id = m.register_tls(TlsClientAuthSubject::SanDns(
        "client.example.com".to_owned(),
    ));
    block_on(m.fx.admin.disable_client(&ctx(), &id)).unwrap();
    let cert = m.leaf(&dns_options("client.example.com"));
    m.assert_rejected(m.token(&id, Some(&cert)), "client_disabled");
}

#[test]
fn row_3_no_trust_anchors() {
    let m = Mtls::new();
    let id = m.register_tls(TlsClientAuthSubject::SanDns(
        "client.example.com".to_owned(),
    ));
    let cert = m.leaf(&dns_options("client.example.com"));
    // The same store with a configuration that has no anchors.
    let config = config().with_client_certificates(true);
    let token = TokenService::new(reconfigured(&m.fx, config));
    let result = block_on(token.exchange(
        &Mtls::ctx(Some(&cert)),
        public_id(&id),
        grant_request("client_credentials", Some("read")),
    ));
    m.assert_rejected(result, "no_trust_anchors");
}

#[test]
fn row_4_untrusted_certificates() {
    let m = Mtls::new();
    let id = m.register_tls(TlsClientAuthSubject::SanDns(
        "client.example.com".to_owned(),
    ));
    let now = m.now();
    let key = SigningKey::generate_es256().unwrap();
    let options = dns_options("client.example.com");

    // A certificate of another CA.
    let other = TestCa::iaca(TestCurve::P256, now);
    let chain = other.issue_client(&key.verifying_key(), &options, now);
    m.assert_rejected(
        m.token(&id, Some(&certificate(chain.certificates()))),
        "untrusted_certificate",
    );

    // An expired one.
    let expired = ClientCertOptions {
        validity: Some((now - Duration::days(10), now - Duration::days(5))),
        ..options.clone()
    };
    let chain = m.ca.issue_client(&key.verifying_key(), &expired, now);
    let result = m.token(&id, Some(&certificate(chain.certificates())));
    assert!(result.is_err());

    // One for servers only.
    let server_only = ClientCertOptions {
        extended_key_usage: Some(vec!["1.3.6.1.5.5.7.3.1".to_owned()]),
        ..options
    };
    let chain = m.ca.issue_client(&key.verifying_key(), &server_only, now);
    let result = m.token(&id, Some(&certificate(chain.certificates())));
    assert!(result.is_err());

    assert_eq!(m.reasons(), ["untrusted_certificate"; 3]);
}

#[test]
fn row_5_subject_mismatch() {
    let m = Mtls::new();
    let id = m.register_tls(TlsClientAuthSubject::SanDns(
        "client.example.com".to_owned(),
    ));
    let cert = m.leaf(&dns_options("other.example.com"));
    m.assert_rejected(m.token(&id, Some(&cert)), "subject_mismatch");
}

#[test]
fn row_6_certificate_expired() {
    let m = Mtls::new();
    let key = key_with_kid("k1");
    let now = m.now();
    let options = ClientCertOptions {
        validity: Some((now - Duration::days(10), now - Duration::days(5))),
        ..ClientCertOptions::new(CLIENT_DN)
    };
    let (cert, jwks) = self_signed(&m, &key, &options);
    let id = m.register_self_signed(keys_of(&jwks));
    m.assert_rejected(m.token(&id, Some(&cert)), "certificate_expired");
}

#[test]
fn row_7_unreadable_or_missing_keys() {
    let m = Mtls::new();
    let key = key_with_kid("k1");
    let (cert, jwks) = self_signed(&m, &key, &ClientCertOptions::new(CLIENT_DN));
    let id = m.register_self_signed(keys_of(&jwks));
    // Rows that registration never produces: broken keys, then no keys.
    m.fx.env.store.modify_state(|state| {
        state.clients.get_mut(&id).unwrap().keys = Some(ClientKeys::Jwks(
            JwksDocument::try_new("not json".to_owned()).unwrap(),
        ));
    });
    assert!(m.token(&id, Some(&cert)).is_err());
    m.fx.env.store.modify_state(|state| {
        state.clients.get_mut(&id).unwrap().keys = None;
    });
    assert!(m.token(&id, Some(&cert)).is_err());
    assert_eq!(m.reasons(), ["invalid_jwks", "invalid_jwks"]);
}

#[test]
fn row_8_jwks_uri_failures() {
    let m = Mtls::new();
    let key = key_with_kid("k1");
    let (cert, _) = self_signed(&m, &key, &ClientCertOptions::new(CLIENT_DN));
    let id = m.register_self_signed(ClientKeys::JwksUri(jwks_uri()));
    // The fetcher answers 404 by default.
    assert!(m.token(&id, Some(&cert)).is_err());
    m.fetcher.set(&jwks_uri(), Ok("not json".to_owned()));
    m.fx.env.clock.advance(Duration::seconds(61));
    assert!(m.token(&id, Some(&cert)).is_err());
    assert_eq!(m.reasons(), ["key_fetch_failed", "invalid_jwks"]);
}

#[test]
fn row_9_certificate_mismatch() {
    let m = Mtls::new();
    let key = key_with_kid("k1");
    let (_, jwks) = self_signed(&m, &key, &ClientCertOptions::new(CLIENT_DN));
    let id = m.register_self_signed(keys_of(&jwks));
    // Same key, another certificate.
    let (other, _) = self_signed(&m, &key, &ClientCertOptions::new("CN=other"));
    m.assert_rejected(m.token(&id, Some(&other)), "certificate_mismatch");
}

#[test]
fn row_10_client_changed_while_the_keys_were_fetched() {
    let m = Mtls::new();
    let key = key_with_kid("k1");
    let (cert, jwks) = self_signed(&m, &key, &ClientCertOptions::new(CLIENT_DN));
    m.fetcher.set(&jwks_uri(), Ok(jwks));
    let id = m.register_self_signed(ClientKeys::JwksUri(jwks_uri()));
    let admin = m.fx.admin.clone();
    let disabled = id.clone();
    *m.hook.lock().unwrap() = Some(Box::new(move || {
        block_on(admin.disable_client(&ctx(), &disabled)).unwrap();
    }));
    m.assert_rejected(m.token(&id, Some(&cert)), "client_changed");
}

// ---- jwks_uri refetch ----

#[test]
fn a_rotated_certificate_is_fetched_once_and_accepted() {
    let m = Mtls::new();
    let key = key_with_kid("k1");
    let (old, old_jwks) = self_signed(&m, &key, &ClientCertOptions::new(CLIENT_DN));
    m.fetcher.set(&jwks_uri(), Ok(old_jwks));
    let id = m.register_self_signed(ClientKeys::JwksUri(jwks_uri()));
    assert!(m.token(&id, Some(&old)).is_ok());
    assert_eq!(m.fetcher.calls(&jwks_uri()), 1);

    let (rotated, rotated_jwks) = self_signed(&m, &key, &ClientCertOptions::new("CN=rotated"));
    m.fetcher.set(&jwks_uri(), Ok(rotated_jwks));
    // Too soon to fetch again.
    assert!(m.token(&id, Some(&rotated)).is_err());
    assert_eq!(m.reasons(), ["certificate_mismatch"]);
    assert_eq!(m.fetcher.calls(&jwks_uri()), 1);

    m.fx.env.clock.advance(Duration::seconds(61));
    assert!(m.token(&id, Some(&rotated)).is_ok());
    assert_eq!(m.fetcher.calls(&jwks_uri()), 2);
}

// ---- dispatch ----

#[test]
fn a_disabled_method_fails_with_method_disabled() {
    let m = Mtls::new();
    let id = m.register_tls(TlsClientAuthSubject::SanDns(
        "client.example.com".to_owned(),
    ));
    let cert = m.leaf(&dns_options("client.example.com"));
    let config = config()
        .with_client_certificates(true)
        .with_tls_client_auth_trust_anchors(Some(m.ca.trust_anchors()))
        .with_disabled_auth_methods([TokenEndpointAuthMethod::TlsClientAuth].into());
    let token = TokenService::new(reconfigured(&m.fx, config));
    let result = block_on(token.exchange(
        &Mtls::ctx(Some(&cert)),
        public_id(&id),
        grant_request("client_credentials", Some("read")),
    ));
    m.assert_rejected(result, "method_disabled");
}

#[test]
fn other_methods_ignore_the_certificate() {
    let m = Mtls::with_profile(|config| config.with_allow_public_clients(true));
    let cert = m.leaf(&dns_options("client.example.com"));
    let ctx = Mtls::ctx(Some(&cert));

    // A public client is still `none`.
    let id = m.register(public(&[komainu_domain::GrantType::AuthorizationCode]));
    let revoke = RevocationRequest {
        token: Some("whatever".to_owned()),
        ..RevocationRequest::default()
    };
    let result = block_on(m.fx.token.revoke(&ctx, public_id(&id), revoke));
    assert!(result.is_ok(), "{result:?}");

    let basic = register(&m.fx, confidential(&ALL_GRANTS));
    let result = block_on(m.fx.token.exchange(
        &ctx,
        basic.basic(),
        grant_request("client_credentials", Some("read")),
    ));
    assert!(result.is_ok(), "{result:?}");
    assert!(m.reasons().is_empty());
}

// ---- the other endpoints ----

#[test]
fn par_revoke_and_introspect_accept_tls_client_auth() {
    let m = Mtls::new();
    let subject = TlsClientAuthSubject::SanDns("client.example.com".to_owned());
    let cert = m.leaf(&dns_options("client.example.com"));
    let c = Mtls::ctx(Some(&cert));

    let id = m.register_tls(subject.clone());
    let service = PushedAuthorizationService::new(m.fx.authz.clone(), m.fx.token.clone());
    let mut body = params(&id, &[("scope", "read")]);
    body.client_id = None;
    assert!(block_on(service.push(&c, public_id(&id), body, None)).is_ok());

    let revoke = RevocationRequest {
        token: Some("whatever".to_owned()),
        ..RevocationRequest::default()
    };
    assert!(block_on(m.fx.token.revoke(&c, public_id(&id), revoke)).is_ok());

    let introspector = m.register({
        let mut v = confidential(&ALL_GRANTS);
        v.introspection.allowed = true;
        v.introspection.resources =
            vec![ResourceUri::try_new("https://api.example".to_owned()).unwrap()];
        v.auth_method = TokenEndpointAuthMethod::TlsClientAuth;
        v.tls_client_auth_subject = Some(subject);
        v
    });
    let request = IntrospectionRequest {
        token: Some("whatever".to_owned()),
        ..IntrospectionRequest::default()
    };
    let result = block_on(m.fx.token.introspect(&c, public_id(&introspector), request));
    assert!(result.is_ok(), "{result:?}");
    assert!(m.reasons().is_empty());
}

#[test]
fn a_fapi2_tls_client_auth_client_gets_a_dpop_bound_token() {
    let m = Mtls::new();
    let id = m.register({
        let mut v = confidential(&ALL_GRANTS);
        v.access_token.dpop_bound = true;
        v.access_token.signing_alg = SigningAlgorithm::Es256;
        v.introspection.signed_response_alg = SigningAlgorithm::Es256;
        v.authorization.require_pushed_requests = true;
        v.auth_method = TokenEndpointAuthMethod::TlsClientAuth;
        v.tls_client_auth_subject = Some(TlsClientAuthSubject::SanDns(
            "client.example.com".to_owned(),
        ));
        v.security_profile = Some(SecurityProfile::Fapi2);
        v
    });
    let cert = m.leaf(&dns_options("client.example.com"));
    let key = DpopKey::new();
    let request = with_dpop(
        grant_request("client_credentials", Some("read")),
        key.proof("j1", m.now().unix_timestamp(), None),
    );
    let response = block_on(
        m.fx.token
            .exchange(&Mtls::ctx(Some(&cert)), public_id(&id), request),
    )
    .unwrap();
    let info = block_on(
        m.fx.token
            .verify_access_token(response.access_token.expose()),
    )
    .unwrap()
    .unwrap();
    assert_eq!(info.dpop_jkt.unwrap().as_str(), key.jkt);
}
