//! Certificate-bound access tokens at the token endpoint (RFC 8705 §3; mtls-bound-tokens design
//! §5.3, F-1 to F-7).

mod common;

use std::sync::Arc;

use common::*;
use komainu_application::{
    AuditKind, ClientAuthentication, ClientCertificate, Clock, IntrospectionRequest,
    RegisterClient, RequestContext, TokenError, TokenRequest, TokenResponse,
};
use komainu_domain::{
    AccessTokenFormat, AccessTokenUpdate, ClientId, ClientUpdate, GrantType, OpaqueToken,
    ResourceUri, Secret, SigningAlgorithm, TlsClientAuthSubject, TokenEndpointAuthMethod, X5tS256,
};
use komainu_jose::SigningKey;
use komainu_jose::x509::test_util::{ClientCertOptions, TestCa, TestCurve};
use komainu_testkit::TestEnv;
use serde_json::json;
use time::OffsetDateTime;

const API: &str = "https://api.example";
const SUBJECT: &str = "client.example.com";

struct Mtls {
    fx: Fixture,
    ca: TestCa,
}

/// A registered client and the secret it authenticates with, if any.
struct Client {
    id: ClientId,
    secret: Option<OpaqueToken>,
}

impl Client {
    fn auth(&self) -> ClientAuthentication {
        match &self.secret {
            Some(secret) => ClientAuthentication::Basic {
                client_id: self.id.as_inner().to_string(),
                secret: Secret::new(secret.expose().to_string()),
            },
            None => ClientAuthentication::PublicId {
                client_id: self.id.as_inner().to_string(),
            },
        }
    }
}

impl Mtls {
    fn new() -> Self {
        Self::build(|env| env)
    }

    /// `extend` adds what a test needs to the environment (extension points, credential
    /// datasets).
    fn build(extend: impl FnOnce(TestEnv) -> TestEnv) -> Self {
        // The CA must be valid at the fixture's clock.
        let start = TestEnv::new(config()).clock.now();
        let ca = TestCa::iaca(TestCurve::P256, start);
        let mut config = config()
            .with_client_certificates(true)
            .with_tls_client_auth_trust_anchors(Some(ca.trust_anchors()));
        config.allow_public_clients = true;
        let env = extend(signing_env(config, &[SigningAlgorithm::Rs256]));
        let fx = Fixture::with_env(env);
        create_user(&fx, "alice");
        Self { fx, ca }
    }

    fn now(&self) -> OffsetDateTime {
        self.fx.env.clock.now()
    }

    fn unix_now(&self) -> i64 {
        self.now().unix_timestamp()
    }

    /// A fresh certificate of the trusted CA whose subject alternative name is [`SUBJECT`].
    fn cert(&self) -> ClientCertificate {
        let key = SigningKey::generate_es256().unwrap();
        let options = ClientCertOptions {
            dns_names: vec![SUBJECT.to_owned()],
            ..ClientCertOptions::new("CN=client-1,O=Example")
        };
        let chain = self
            .ca
            .issue_client(&key.verifying_key(), &options, self.now());
        let ders = chain.certificates();
        ClientCertificate::from_der(ders[0].clone(), ders[1..].to_vec()).unwrap()
    }

    fn register(&self, input: RegisterClient) -> Client {
        let registered = block_on(self.fx.admin.register_client(&ctx(), input)).unwrap();
        Client {
            id: registered.client.id,
            secret: registered.secret,
        }
    }

    /// A `tls_client_auth` client with JWT access tokens for [`API`].
    fn tls_client(&self, flag: bool) -> Client {
        self.register({
            let mut v = jwt_input();
            v.access_token.tls_client_certificate_bound = flag;
            v.auth_method = TokenEndpointAuthMethod::TlsClientAuth;
            v.tls_client_auth_subject = Some(TlsClientAuthSubject::SanDns(SUBJECT.to_owned()));
            v
        })
    }

    /// A `client_secret_basic` client with JWT access tokens for [`API`].
    fn secret_client(&self, flag: bool) -> Client {
        self.register({
            let mut v = jwt_input();
            v.access_token.tls_client_certificate_bound = flag;
            v
        })
    }

    /// A public (`none`) client that may use refresh tokens.
    fn public_client(&self, flag: bool) -> Client {
        self.register({
            let mut v = public(&[GrantType::AuthorizationCode, GrantType::RefreshToken]);
            v.access_token.tls_client_certificate_bound = flag;
            v.access_token.format = AccessTokenFormat::Jwt;
            v.access_token.audiences = vec![ResourceUri::try_new(API.to_owned()).unwrap()];
            v.access_token.signing_alg = SigningAlgorithm::Rs256;
            v
        })
    }

    fn set_flag(&self, client: &Client, flag: bool) {
        block_on(self.fx.admin.update_client(
            &ctx(),
            &client.id,
            ClientUpdate {
                access_token: AccessTokenUpdate {
                    tls_client_certificate_bound: Some(flag),
                    ..Default::default()
                },
                ..Default::default()
            },
        ))
        .unwrap();
    }

    fn exchange(
        &self,
        client: &Client,
        cert: Option<&ClientCertificate>,
        request: TokenRequest,
    ) -> Result<TokenResponse, TokenError> {
        self.exchange_as(client.auth(), cert, request)
    }

    fn exchange_as(
        &self,
        auth: ClientAuthentication,
        cert: Option<&ClientCertificate>,
        request: TokenRequest,
    ) -> Result<TokenResponse, TokenError> {
        let ctx = RequestContext {
            request_id: "req-1".to_owned(),
            client_ip: None,
            client_certificate: cert.map(|c| Arc::new(c.clone())),
        };
        block_on(self.fx.token.exchange(&ctx, auth, request))
    }

    fn client_credentials(
        &self,
        client: &Client,
        cert: Option<&ClientCertificate>,
    ) -> Result<TokenResponse, TokenError> {
        self.exchange(
            client,
            cert,
            grant_request("client_credentials", Some("read")),
        )
    }

    /// An authorization code of `client` for the user `alice`.
    fn code(&self, client: &Client) -> String {
        obtain_code(&self.fx, &client.id, "alice", &[("scope", "read")])
    }

    fn proof_request(&self, request: TokenRequest, key: &DpopKey, jti: &str) -> TokenRequest {
        with_dpop(request, key.proof(jti, self.unix_now(), None))
    }

    /// The `cnf` claim of a JWT access token.
    fn cnf(response: &TokenResponse) -> Option<serde_json::Value> {
        jws_part(response.access_token.expose(), 1).remove("cnf")
    }

    fn info(&self, response: &TokenResponse) -> komainu_application::AccessTokenInfo {
        block_on(
            self.fx
                .token
                .verify_access_token(response.access_token.expose()),
        )
        .unwrap()
        .unwrap()
    }

    /// Asserts that the token is bound to `cert` and that the audit of the last issuance says so.
    fn assert_bound(&self, response: &TokenResponse, cert: &ClientCertificate) {
        assert_eq!(response.token_type, "Bearer");
        assert_eq!(Mtls::cnf(response), Some(x5t_cnf(cert)));
        let issued = self.issued_events();
        assert_eq!(issued.last().unwrap().details["x5t_s256"], thumbprint(cert));
    }

    fn issued_events(&self) -> Vec<komainu_application::AuditEvent> {
        self.fx
            .env
            .store
            .audit_events()
            .into_iter()
            .filter(|e| e.kind == AuditKind::TokenIssued)
            .collect()
    }
}

fn jwt_input() -> RegisterClient {
    jwt_input_with(&[
        GrantType::AuthorizationCode,
        GrantType::ClientCredentials,
        GrantType::RefreshToken,
    ])
}

/// JWT access tokens for [`API`], and `grant_types`.
fn jwt_input_with(grant_types: &[GrantType]) -> RegisterClient {
    let mut v = confidential(grant_types);
    v.access_token.format = AccessTokenFormat::Jwt;
    v.access_token.audiences = vec![ResourceUri::try_new(API.to_owned()).unwrap()];
    v.access_token.signing_alg = SigningAlgorithm::Rs256;
    v.client_id = None;
    v.authorization_details_types = Vec::new();
    v
}

fn thumbprint(cert: &ClientCertificate) -> String {
    X5tS256::of_der(cert.leaf_der()).as_str().to_owned()
}

fn x5t_cnf(cert: &ClientCertificate) -> serde_json::Value {
    json!({ "x5t#S256": thumbprint(cert) })
}

// ---- F-1 ----

#[test]
fn f1_a_tls_client_auth_token_is_bound_to_the_certificate() {
    let m = Mtls::new();
    let client = m.tls_client(false);
    let cert = m.cert();
    let response = m.client_credentials(&client, Some(&cert)).unwrap();
    assert_eq!(response.token_type, "Bearer");
    assert_eq!(Mtls::cnf(&response), Some(x5t_cnf(&cert)));
    let info = m.info(&response);
    assert_eq!(info.x5t_s256.unwrap().as_str(), thumbprint(&cert));
    assert!(info.dpop_jkt.is_none());
    // The audit records the certificate that the token was bound to.
    let issued = m.issued_events();
    assert_eq!(issued.len(), 1);
    assert_eq!(issued[0].details["x5t_s256"], thumbprint(&cert));
    assert!(!issued[0].details.contains_key("dpop_jkt"));
}

// ---- F-2 ----

#[test]
fn f2_the_flag_binds_the_tokens_of_every_authentication_method() {
    let m = Mtls::new();
    let cert = m.cert();
    let expected = Some(x5t_cnf(&cert));

    let secret = m.secret_client(true);
    let response = m.client_credentials(&secret, Some(&cert)).unwrap();
    assert_eq!(response.token_type, "Bearer");
    assert_eq!(Mtls::cnf(&response), expected);

    let key = key_with_kid("k1");
    let private_key = m.register({
        let mut v = jwt_input();
        v.access_token.tls_client_certificate_bound = true;
        v.auth_method = TokenEndpointAuthMethod::PrivateKeyJwt;
        v.keys = Some(jwks_keys(&[&key]));
        v
    });
    let auth = assertion_auth(None, assertion(&m.fx, &key, &private_key.id, "a1"));
    let response = m
        .exchange_as(
            auth,
            Some(&cert),
            grant_request("client_credentials", Some("read")),
        )
        .unwrap();
    assert_eq!(Mtls::cnf(&response), expected);

    let post = m.register({
        let mut v = jwt_input();
        v.access_token.tls_client_certificate_bound = true;
        v.auth_method = TokenEndpointAuthMethod::ClientSecretPost;
        v
    });
    let auth = ClientAuthentication::Post {
        client_id: post.id.as_inner().to_string(),
        secret: Secret::new(post.secret.as_ref().unwrap().expose().to_string()),
    };
    let response = m
        .exchange_as(
            auth,
            Some(&cert),
            grant_request("client_credentials", Some("read")),
        )
        .unwrap();
    assert_eq!(Mtls::cnf(&response), expected);

    // A public client binds the code's tokens.
    let public = m.public_client(true);
    let code = m.code(&public);
    let response = m
        .exchange(&public, Some(&cert), code_request(&code))
        .unwrap();
    assert_eq!(response.token_type, "Bearer");
    assert_eq!(Mtls::cnf(&response), expected);
}

#[test]
fn f2_without_the_flag_a_certificate_binds_nothing() {
    let m = Mtls::new();
    let cert = m.cert();
    let secret = m.secret_client(false);
    let response = m.client_credentials(&secret, Some(&cert)).unwrap();
    assert_eq!(response.token_type, "Bearer");
    assert_eq!(Mtls::cnf(&response), None);
    let info = m.info(&response);
    assert!(info.x5t_s256.is_none() && info.dpop_jkt.is_none());
    assert!(!m.issued_events()[0].details.contains_key("x5t_s256"));

    let key = key_with_kid("k1");
    let private_key = m.register(RegisterClient {
        auth_method: TokenEndpointAuthMethod::PrivateKeyJwt,
        keys: Some(jwks_keys(&[&key])),
        ..jwt_input()
    });
    let auth = assertion_auth(None, assertion(&m.fx, &key, &private_key.id, "a1"));
    let response = m
        .exchange_as(
            auth,
            Some(&cert),
            grant_request("client_credentials", Some("read")),
        )
        .unwrap();
    assert_eq!(Mtls::cnf(&response), None);

    // N-1: no certificate, no `cnf` either.
    let response = m.client_credentials(&secret, None).unwrap();
    assert_eq!(Mtls::cnf(&response), None);
}

// ---- F-3 ----

#[test]
fn f3_neither_a_certificate_nor_a_proof_is_invalid_request() {
    let m = Mtls::new();
    let secret = m.secret_client(true);
    assert!(matches!(
        m.client_credentials(&secret, None),
        Err(TokenError::InvalidRequest)
    ));
    assert!(m.issued_events().is_empty());
    assert!(m.fx.env.store.state().access_tokens.is_empty());
}

#[test]
fn f3_the_code_is_not_consumed_by_the_refusal() {
    let m = Mtls::new();
    let client = m.secret_client(true);
    let code = m.code(&client);
    assert!(matches!(
        m.exchange(&client, None, code_request(&code)),
        Err(TokenError::InvalidRequest)
    ));
    let cert = m.cert();
    let response = m
        .exchange(&client, Some(&cert), code_request(&code))
        .unwrap();
    assert_eq!(Mtls::cnf(&response), Some(x5t_cnf(&cert)));
}

#[test]
fn f3_a_refresh_token_is_not_consumed_by_the_refusal() {
    let m = Mtls::new();
    let client = m.public_client(true);
    let cert = m.cert();
    let code = m.code(&client);
    let first = m
        .exchange(&client, Some(&cert), code_request(&code))
        .unwrap();
    let refresh = first.refresh_token.unwrap();
    assert!(matches!(
        m.exchange(&client, None, refresh_request(refresh.expose(), None)),
        Err(TokenError::InvalidRequest)
    ));
    let second = m
        .exchange(
            &client,
            Some(&cert),
            refresh_request(refresh.expose(), None),
        )
        .unwrap();
    assert_eq!(Mtls::cnf(&second), Some(x5t_cnf(&cert)));
}

// ---- F-4 ----

#[test]
fn f4_a_proof_wins_over_a_certificate() {
    let m = Mtls::new();
    let cert = m.cert();
    let key = DpopKey::new();
    for (client, cert) in [
        (m.tls_client(false), Some(&cert)),
        (m.secret_client(true), Some(&cert)),
        // A proof is enough for a client that asks for certificate-bound tokens.
        (m.secret_client(true), None),
    ] {
        let request = m.proof_request(
            grant_request("client_credentials", Some("read")),
            &key,
            &format!("j{}", m.fx.env.store.state().access_tokens.len()),
        );
        let response = m.exchange(&client, cert, request).unwrap();
        assert_eq!(response.token_type, "DPoP");
        assert_eq!(Mtls::cnf(&response), Some(json!({ "jkt": key.jkt })));
        let info = m.info(&response);
        assert!(info.x5t_s256.is_none());
        assert_eq!(info.dpop_jkt.unwrap().as_str(), key.jkt);
    }
    let issued = m.issued_events();
    assert!(
        issued
            .iter()
            .all(|e| e.details["dpop_jkt"] == key.jkt && !e.details.contains_key("x5t_s256"))
    );
}

// ---- F-5 ----

#[test]
fn f5_introspection_shows_the_certificate() {
    let m = Mtls::new();
    let rs = m.register({
        let mut v = jwt_input();
        v.introspection.allowed = true;
        v.introspection.resources = vec![ResourceUri::try_new(API.to_owned()).unwrap()];
        v
    });
    let client = m.tls_client(false);
    let cert = m.cert();
    let token = m.client_credentials(&client, Some(&cert)).unwrap();
    let access = token.access_token.expose().to_string();
    let request = || IntrospectionRequest {
        token: Some(access.clone()),
        ..IntrospectionRequest::default()
    };
    let plain = block_on(m.fx.token.introspect(&ctx(), rs.auth(), request())).unwrap();
    let json = serde_json::to_value(&plain).unwrap();
    assert_eq!(json["active"], true);
    assert_eq!(json["token_type"], "Bearer");
    assert_eq!(json["cnf"], x5t_cnf(&cert));

    // RFC 9701: the same members inside `token_introspection`.
    let signed = block_on(m.fx.token.introspect_jwt(&ctx(), rs.auth(), request())).unwrap();
    assert_eq!(signed.introspection, plain);
    let payload = jws_part(&signed.jwt, 1);
    assert_eq!(payload["token_introspection"], json);
    assert_eq!(payload["token_introspection"]["token_type"], "Bearer");
    assert_eq!(payload["token_introspection"]["cnf"], x5t_cnf(&cert));
}

// ---- F-6 ----

#[test]
fn f6_a_public_clients_refresh_token_is_bound_to_the_certificate() {
    let m = Mtls::new();
    let client = m.public_client(true);
    let cert = m.cert();
    let code = m.code(&client);
    let first = m
        .exchange(&client, Some(&cert), code_request(&code))
        .unwrap();
    let refresh = first.refresh_token.unwrap();
    let request = || refresh_request(refresh.expose(), None);

    // Another certificate, even one that the CA issued for the same subject.
    let other = m.cert();
    assert!(matches!(
        m.exchange(&client, Some(&other), request()),
        Err(TokenError::InvalidGrant)
    ));
    // No certificate and no proof: the same refusal as at issuance.
    assert!(matches!(
        m.exchange(&client, None, request()),
        Err(TokenError::InvalidRequest)
    ));
    // A proof does not stand in for the certificate.
    let key = DpopKey::new();
    assert!(matches!(
        m.exchange(&client, None, m.proof_request(request(), &key, "p1")),
        Err(TokenError::InvalidGrant)
    ));
    assert!(matches!(
        m.exchange(
            &client,
            Some(&other),
            m.proof_request(request(), &key, "p2")
        ),
        Err(TokenError::InvalidGrant)
    ));

    // The refusals left the token usable; the right certificate refreshes without rotation.
    for _ in 0..2 {
        let next = m.exchange(&client, Some(&cert), request()).unwrap();
        assert!(next.refresh_token.is_none());
        assert_eq!(Mtls::cnf(&next), Some(x5t_cnf(&cert)));
    }
}

#[test]
fn f6_with_the_certificate_and_a_proof_the_access_token_follows_the_proof() {
    let m = Mtls::new();
    let client = m.public_client(true);
    let cert = m.cert();
    let code = m.code(&client);
    let first = m
        .exchange(&client, Some(&cert), code_request(&code))
        .unwrap();
    let refresh = first.refresh_token.unwrap();
    let key = DpopKey::new();
    let request = m.proof_request(refresh_request(refresh.expose(), None), &key, "p1");
    let next = m.exchange(&client, Some(&cert), request).unwrap();
    assert_eq!(next.token_type, "DPoP");
    assert_eq!(Mtls::cnf(&next), Some(json!({ "jkt": key.jkt })));
}

#[test]
fn f6_a_token_bound_before_the_flag_went_false_still_needs_the_certificate() {
    let m = Mtls::new();
    let client = m.public_client(true);
    let cert = m.cert();
    let code = m.code(&client);
    let first = m
        .exchange(&client, Some(&cert), code_request(&code))
        .unwrap();
    let refresh = first.refresh_token.unwrap();
    m.set_flag(&client, false);
    let request = || refresh_request(refresh.expose(), None);

    // Without the flag, no certificate is `invalid_grant`, not `invalid_request`.
    assert!(matches!(
        m.exchange(&client, None, request()),
        Err(TokenError::InvalidGrant)
    ));
    let key = DpopKey::new();
    assert!(matches!(
        m.exchange(&client, None, m.proof_request(request(), &key, "p1")),
        Err(TokenError::InvalidGrant)
    ));
    assert!(matches!(
        m.exchange(&client, Some(&m.cert()), request()),
        Err(TokenError::InvalidGrant)
    ));

    // With the certificate the access token is still bound, and the audit says so.
    let next = m.exchange(&client, Some(&cert), request()).unwrap();
    assert_eq!(next.token_type, "Bearer");
    assert_eq!(Mtls::cnf(&next), Some(x5t_cnf(&cert)));
    let issued = m.issued_events();
    assert_eq!(
        issued.last().unwrap().details["x5t_s256"],
        thumbprint(&cert)
    );
}

#[test]
fn f6_an_unbound_token_of_a_client_that_turned_the_flag_on_is_replaced_by_a_bound_one() {
    let m = Mtls::new();
    let client = m.public_client(false);
    let code = m.code(&client);
    let first = m.exchange(&client, None, code_request(&code)).unwrap();
    let old = first.refresh_token.unwrap();
    m.set_flag(&client, true);
    let cert = m.cert();
    let second = m
        .exchange(&client, Some(&cert), refresh_request(old.expose(), None))
        .unwrap();
    assert_eq!(Mtls::cnf(&second), Some(x5t_cnf(&cert)));
    let new = second.refresh_token.expect("the old token is rotated");
    // The old token is spent and the new one needs the certificate.
    assert!(
        m.exchange(&client, Some(&cert), refresh_request(old.expose(), None))
            .is_err()
    );
    assert!(matches!(
        m.exchange(
            &client,
            Some(&m.cert()),
            refresh_request(new.expose(), None)
        ),
        Err(TokenError::InvalidGrant)
    ));
}

// ---- F-7 ----

#[test]
fn f7_a_confidential_clients_refresh_token_follows_the_certificate_of_the_request() {
    let m = Mtls::new();
    let client = m.tls_client(false);
    let old = m.cert();
    let code = m.code(&client);
    let first = m
        .exchange(&client, Some(&old), code_request(&code))
        .unwrap();
    assert_eq!(Mtls::cnf(&first), Some(x5t_cnf(&old)));
    let refresh = first.refresh_token.unwrap();

    // A renewed certificate of the same subject.
    let renewed = m.cert();
    assert_ne!(thumbprint(&old), thumbprint(&renewed));
    let next = m
        .exchange(
            &client,
            Some(&renewed),
            refresh_request(refresh.expose(), None),
        )
        .unwrap();
    assert_eq!(Mtls::cnf(&next), Some(x5t_cnf(&renewed)));
    // Not bound to the certificate and used in place.
    assert!(next.refresh_token.is_none());
    let again = m
        .exchange(&client, Some(&old), refresh_request(refresh.expose(), None))
        .unwrap();
    assert_eq!(Mtls::cnf(&again), Some(x5t_cnf(&old)));
}

#[test]
fn f7_a_confidential_clients_refresh_token_is_not_bound_to_the_certificate() {
    // The access token of the code is bound, its refresh token is not: a proof alone refreshes it.
    let m = Mtls::new();
    let client = m.secret_client(true);
    let cert = m.cert();
    let code = m.code(&client);
    let first = m
        .exchange(&client, Some(&cert), code_request(&code))
        .unwrap();
    let refresh = first.refresh_token.unwrap();
    let key = DpopKey::new();
    let request = m.proof_request(refresh_request(refresh.expose(), None), &key, "p1");
    let next = m.exchange(&client, None, request).unwrap();
    assert_eq!(next.token_type, "DPoP");
}

// ---- other grants ----

#[test]
fn opaque_access_tokens_are_bound_too() {
    let m = Mtls::new();
    let client = m.register({
        let mut v = confidential(&[GrantType::ClientCredentials]);
        v.access_token.tls_client_certificate_bound = true;
        v.redirect_uris = Vec::new();
        v
    });
    let cert = m.cert();
    let response = m.client_credentials(&client, Some(&cert)).unwrap();
    assert_eq!(response.token_type, "Bearer");
    assert_eq!(
        m.info(&response).x5t_s256.unwrap().as_str(),
        thumbprint(&cert)
    );
}

// ---- self-signed certificates ----

#[test]
fn a_self_signed_tls_client_auth_token_is_bound_without_the_flag() {
    use base64::Engine;
    use komainu_jose::x509::test_util::self_signed_client;
    let m = Mtls::new();
    let key = key_with_kid("k1");
    let der = self_signed_client(&key, &ClientCertOptions::new("CN=client-1"), m.now());
    let mut jwks: serde_json::Value = serde_json::from_str(&jwks_json(&[&key])).unwrap();
    jwks["keys"][0]["x5c"] = json!([base64::engine::general_purpose::STANDARD.encode(&der)]);
    let client = m.register(RegisterClient {
        auth_method: TokenEndpointAuthMethod::SelfSignedTlsClientAuth,
        keys: Some(komainu_domain::ClientKeys::Jwks(
            komainu_domain::JwksDocument::try_new(jwks.to_string()).unwrap(),
        )),
        ..jwt_input()
    });
    let cert = ClientCertificate::from_der(der, Vec::new()).unwrap();
    let response = m.client_credentials(&client, Some(&cert)).unwrap();
    m.assert_bound(&response, &cert);
}

// ---- extension client authentication ----

mod extension_auth {
    use super::*;
    use komainu_application::port::BoxFuture;
    use komainu_application::{
        ClientAuthRejection, ClientAuthRequest, ClientAuthVerified, CredentialNames,
        ExtensionClientAuth, PresentedClientCredentials,
    };

    const METHOD: &str = "attest_jwt";

    /// `X-Attest: <client_id>`; always verifies.
    struct Attest;

    impl ExtensionClientAuth for Attest {
        fn method(&self) -> &str {
            METHOD
        }
        fn credential_names(&self) -> CredentialNames {
            CredentialNames::new(vec!["X-Attest".to_owned()], Vec::new())
        }
        fn signing_alg_values(&self) -> Vec<String> {
            vec!["ES256".to_owned()]
        }
        fn identify(&self, presented: &PresentedClientCredentials) -> Option<String> {
            presented.header("x-attest").map(str::to_owned)
        }
        fn verify<'a>(
            &'a self,
            _request: ClientAuthRequest<'a>,
        ) -> BoxFuture<'a, Result<ClientAuthVerified, ClientAuthRejection>> {
            Box::pin(async { Ok(ClientAuthVerified::new()) })
        }
    }

    #[test]
    fn the_flag_binds_the_tokens_of_an_extension_method() {
        let m = Mtls::build(|env| env.with_extension_client_auth(Arc::new(Attest)));
        let cert = m.cert();
        let client = m.register({
            let mut v = jwt_input();
            v.access_token.tls_client_certificate_bound = true;
            v.auth_method = METHOD.parse().unwrap();
            v
        });
        let auth = || {
            ClientAuthentication::Extension(PresentedClientCredentials::new(
                None,
                vec![("x-attest".to_owned(), client.id.as_inner().to_string())],
                Vec::new(),
            ))
        };
        let request = || grant_request("client_credentials", Some("read"));
        let response = m.exchange_as(auth(), Some(&cert), request()).unwrap();
        m.assert_bound(&response, &cert);
        assert!(matches!(
            m.exchange_as(auth(), None, request()),
            Err(TokenError::InvalidRequest)
        ));
    }
}

// ---- jwt-bearer ----

#[test]
fn jwt_bearer_binds_to_the_certificate() {
    use komainu_application::RegisterIssuer;
    use komainu_domain::{ExternalSubject, IssuerId, Username};
    const IDP: &str = "https://idp.example.com";
    const GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
    let m = Mtls::new();
    let client = m.register({
        let mut v = jwt_input_with(&[GrantType::JwtBearer]);
        v.access_token.tls_client_certificate_bound = true;
        v.redirect_uris = Vec::new();
        v
    });
    let key = key_with_kid("idp-1");
    let issuer = IssuerId::try_new(IDP.to_owned()).unwrap();
    block_on(m.fx.admin.register_issuer(
        &ctx(),
        RegisterIssuer {
            id: issuer.clone(),
            keys: komainu_domain::ClientKeys::Jwks(
                komainu_domain::JwksDocument::try_new(jwks_json(&[&key])).unwrap(),
            ),
            allowed_clients: [client.id.clone()].into(),
            software_statements_allowed: false,
        },
    ))
    .unwrap();
    block_on(m.fx.admin.map_subject(
        &ctx(),
        &issuer,
        ExternalSubject::try_new("u-1".to_owned()).unwrap(),
        &Username::try_new("alice".to_owned()).unwrap(),
    ))
    .unwrap();
    let request = |jti: &str| TokenRequest {
        assertion: Some(assertion_with(&m.fx, &key, IDP, "u-1", jti, ISSUER, 60)),
        ..grant_request(GRANT, None)
    };
    // The refusal comes before the assertion is checked, so the same assertion works later.
    assert!(matches!(
        m.exchange(&client, None, request("a1")),
        Err(TokenError::InvalidRequest)
    ));
    let cert = m.cert();
    let response = m.exchange(&client, Some(&cert), request("a1")).unwrap();
    m.assert_bound(&response, &cert);
}

// ---- pre-authorized code ----

#[test]
fn a_pre_authorized_code_binds_to_the_certificate() {
    use komainu_application::{
        BoxFuture, CredentialDatasetError, CredentialDatasetRequest, CredentialDatasets,
        IssuerStateRequest, PreAuthorizationService, PreAuthorizedCodeRequest,
    };
    use komainu_domain::{AuthorizationDetailType, Subject};

    struct Datasets;

    impl CredentialDatasets for Datasets {
        fn credential_configuration_ids(&self) -> Vec<String> {
            vec!["identity_sd_jwt".to_owned()]
        }
        fn credential_identifiers<'a>(
            &'a self,
            _request: CredentialDatasetRequest<'a>,
        ) -> BoxFuture<'a, Result<Vec<String>, CredentialDatasetError>> {
            Box::pin(async { Ok(vec!["ds-1".to_owned()]) })
        }
        fn accept_issuer_state<'a>(
            &'a self,
            _request: IssuerStateRequest<'a>,
        ) -> BoxFuture<'a, Result<bool, CredentialDatasetError>> {
            Box::pin(async { Ok(true) })
        }
    }

    let m = Mtls::build(|env| env.with_credential_datasets(Arc::new(Datasets)));
    let client = m.register({
        let mut v = jwt_input_with(&[GrantType::PreAuthorizedCode]);
        v.access_token.tls_client_certificate_bound = true;
        v.access_token.format = AccessTokenFormat::Opaque;
        v.redirect_uris = Vec::new();
        v.authorization_details_types =
            vec![AuthorizationDetailType::try_new("openid_credential").unwrap()];
        v
    });
    let pre = PreAuthorizationService::new(m.fx.env.deps.clone());
    let issued = block_on(pre.issue(
        &ctx(),
        PreAuthorizedCodeRequest::new(
            Subject::try_new("alice".to_owned()).unwrap(),
            vec!["identity_sd_jwt".to_owned()],
        ),
    ))
    .unwrap();
    let request = TokenRequest {
        pre_authorized_code: Some(issued.code.expose_secret_ref().to_owned()),
        ..grant_request("urn:ietf:params:oauth:grant-type:pre-authorized_code", None)
    };
    assert!(matches!(
        m.exchange(&client, None, request.clone()),
        Err(TokenError::InvalidRequest)
    ));
    let cert = m.cert();
    let response = m.exchange(&client, Some(&cert), request).unwrap();
    // Opaque access token: read the binding from the store.
    assert_eq!(response.token_type, "Bearer");
    assert_eq!(
        m.info(&response).x5t_s256.unwrap().as_str(),
        thumbprint(&cert)
    );
    assert_eq!(
        m.issued_events().last().unwrap().details["x5t_s256"],
        thumbprint(&cert)
    );
}

// ---- extension grant ----

#[test]
fn an_extension_grant_binds_to_the_certificate() {
    use komainu_application::port::BoxFuture;
    use komainu_application::{
        ExtensionGrant, ExtensionGrantRequest, GrantDecision, GrantRejection,
    };
    use komainu_domain::Subject;
    const URN: &str = "urn:example:grant:magic";

    struct Magic;

    impl ExtensionGrant for Magic {
        fn grant_type(&self) -> &str {
            URN
        }
        fn handle<'a>(
            &'a self,
            _request: ExtensionGrantRequest<'a>,
        ) -> BoxFuture<'a, Result<GrantDecision, GrantRejection>> {
            Box::pin(async {
                Ok(GrantDecision::new(
                    Some(Subject::try_new("alice".to_owned()).unwrap()),
                    scopes("read"),
                ))
            })
        }
    }

    let m = Mtls::build(|env| env.with_extension_grant(Arc::new(Magic)));
    let client = m.register({
        let mut v = jwt_input_with(&[URN.parse().unwrap()]);
        v.access_token.tls_client_certificate_bound = true;
        v.redirect_uris = Vec::new();
        v
    });
    let request = || TokenRequest::from_pairs(vec![("grant_type".to_owned(), URN.to_owned())]);
    assert!(matches!(
        m.exchange(&client, None, request()),
        Err(TokenError::InvalidRequest)
    ));
    let cert = m.cert();
    let response = m.exchange(&client, Some(&cert), request()).unwrap();
    m.assert_bound(&response, &cert);
}
