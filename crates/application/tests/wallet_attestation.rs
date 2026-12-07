//! `WalletAttestationAuth` (wallet-attestation-auth.md): normal and combined mode, the claims,
//! challenges, freshness, metadata and the instance key.

mod common;

use std::sync::Arc;
use std::time::Duration as StdDuration;

use common::*;
use komainu_application::{
    ATTEST_JWT_CLIENT_AUTH, ATTEST_JWT_CLIENT_AUTH_DPOP, AttestationChallengeConfig,
    AttestationChallenges, CLIENT_ATTESTATION_HEADER, CLIENT_ATTESTATION_POP_HEADER,
    ChallengeSecret, ClientAuthentication, Clock, ExtensionClientAuth, PresentedClientCredentials,
    PushedAuthorizationService, StatusListFetchError, StatusListFetcher, TokenError, TokenRequest,
    WalletAttestationAuth, WalletAttestationConfig, WalletAttestationConfigError,
};
use komainu_domain::{
    Client, ClientId, ClientName, ClientType, DynamicRegistration, GrantType, NewClient,
    OpaqueToken, RedirectUri, RegistrationMetadata, Secret, TokenEndpointAuthMethod,
};
use komainu_jose::jws::{self, SignOptions};
use komainu_jose::x509::test_util::{DsOptions, TestCa, TestCurve};
use komainu_jose::{CertificateChain, Kid, SigningKey};
use komainu_status_list::{Bits, Status, StatusList};
use komainu_testkit::TestEnv;
use serde_json::{Value, json};
use std::sync::Mutex;
use time::Duration;

const ID: &str = "wallet-app";

struct Setup {
    fx: Fixture,
    auth: Arc<WalletAttestationAuth>,
    ca: TestCa,
    /// The key of the wallet instance (`cnf.jwk`).
    instance: SigningKey,
    now: i64,
}

fn setup(
    method: &str,
    configure: impl FnOnce(WalletAttestationConfig) -> WalletAttestationConfig,
) -> Setup {
    setup_with(method, configure, None)
}

fn setup_with(
    method: &str,
    configure: impl FnOnce(WalletAttestationConfig) -> WalletAttestationConfig,
    fetcher: Option<Arc<dyn StatusListFetcher>>,
) -> Setup {
    let env = TestEnv::new(config());
    let ca = TestCa::iaca(TestCurve::P256, env.clock.now());
    let config = configure(WalletAttestationConfig::new().trust(ID, ca.trust_anchors()));
    let mut auth = WalletAttestationAuth::new(config, Arc::new(env.clock.clone())).unwrap();
    if let Some(fetcher) = fetcher {
        auth = auth.with_status_fetcher(fetcher);
    }
    let auth = Arc::new(auth);
    let now = env.clock.now().unix_timestamp();
    let fx = Fixture::with_env(env.with_extension_client_auth(auth.clone()));
    insert_client(&fx, ID, method);
    Setup {
        fx,
        auth,
        ca,
        instance: SigningKey::generate_es256().unwrap(),
        now,
    }
}

/// A confidential client with no secret that may use the code and refresh grants.
fn insert_client(fx: &Fixture, id: &str, method: &str) {
    let template = confidential(&[
        GrantType::ClientCredentials,
        GrantType::AuthorizationCode,
        GrantType::RefreshToken,
    ]);
    let hash = OpaqueToken::try_new(Secret::new(format!("{:0<43}", format!("reg-{id}"))))
        .unwrap()
        .hash();
    let id = ClientId::try_new(id.to_owned()).unwrap();
    let client = Client::register_dynamic(
        NewClient {
            id,
            name: ClientName::try_new("Wallet".to_owned()).unwrap(),
            client_type: ClientType::Confidential,
            auth_method: method.parse::<TokenEndpointAuthMethod>().unwrap(),
            redirect_uris: vec![RedirectUri::try_new(REDIRECT.to_owned()).unwrap()],
            grant_types: template.grant_types,
            allowed_scopes: template.allowed_scopes,
            default_scopes: template.default_scopes,
            skip_consent: true,
            keys: None,
            allowed_origins: Vec::new(),
            frame_ancestors: Vec::new(),
            access_token_format: template.access_token_format,
            access_token_audiences: Vec::new(),
            authorization_details_types: Vec::new(),
            access_token_signing_alg: template.access_token_signing_alg,
            introspection_allowed: false,
            introspection_signed_response_alg: template.introspection_signed_response_alg,
            introspection_encryption: template.introspection_encryption,
            introspection_resources: Vec::new(),
            dpop_bound_access_tokens: false,
            require_pushed_authorization_requests: false,
        },
        None,
        DynamicRegistration {
            metadata: RegistrationMetadata::default(),
            registration_token_hash: hash,
        },
        fx.env.deps.clock.now(),
    )
    .unwrap();
    block_on(async {
        let mut uow = fx.env.deps.store.begin().await.unwrap();
        uow.clients().insert(&client).await.unwrap();
        uow.commit().await.unwrap();
    });
}

impl Setup {
    fn jwk_of(key: &SigningKey) -> Value {
        serde_json::from_str(&key.verifying_key().to_jwk()).unwrap()
    }

    /// An attestation for `cnf` (default: the instance key), changed by `edit`.
    fn attestation_with(&self, cnf: Value, edit: impl FnOnce(&mut Value)) -> String {
        self.attestation_full(&self.ca, SignOptions::new(), cnf, edit, true)
    }

    fn attestation_full(
        &self,
        ca: &TestCa,
        options: SignOptions,
        cnf: Value,
        edit: impl FnOnce(&mut Value),
        with_x5c: bool,
    ) -> String {
        self.attestation_kid(ca, options, cnf, edit, with_x5c, None, false)
    }

    #[allow(clippy::too_many_arguments)]
    fn attestation_kid(
        &self,
        ca: &TestCa,
        mut options: SignOptions,
        cnf: Value,
        edit: impl FnOnce(&mut Value),
        with_x5c: bool,
        kid: Option<&str>,
        with_anchor: bool,
    ) -> String {
        let mut attester = SigningKey::generate_es256().unwrap();
        if let Some(kid) = kid {
            attester = attester.with_kid(Kid::try_new(kid.to_owned()).unwrap());
        }
        let now = self.fx.env.clock.now();
        let chain = ca.issue(
            &attester.verifying_key(),
            &DsOptions {
                basic: true,
                ..DsOptions::default()
            },
            now,
        );
        let chain = if with_anchor {
            use base64::Engine as _;
            let pem: String = ca
                .certificate_pem()
                .lines()
                .filter(|l| !l.starts_with("-----"))
                .collect();
            let mut ders = chain.certificates().to_vec();
            ders.push(
                base64::engine::general_purpose::STANDARD
                    .decode(pem)
                    .unwrap(),
            );
            CertificateChain::from_der(ders).unwrap()
        } else {
            chain
        };
        if with_x5c {
            options = options.x5c(chain);
        }
        let mut claims = json!({
            "sub": ID,
            "iat": self.now,
            "exp": self.now + 3600,
            "cnf": {"jwk": cnf},
        });
        edit(&mut claims);
        jws::sign(
            claims.to_string().as_bytes(),
            &attester,
            &options.typ("oauth-client-attestation+jwt"),
        )
        .unwrap()
    }

    fn attestation(&self) -> String {
        self.attestation_with(Self::jwk_of(&self.instance), |_| {})
    }

    fn pop_with(&self, key: &SigningKey, typ: &str, edit: impl FnOnce(&mut Value)) -> String {
        let mut claims = json!({"aud": ISSUER, "jti": "pop-1", "iat": self.now});
        edit(&mut claims);
        jws::sign(
            claims.to_string().as_bytes(),
            key,
            &SignOptions::new().typ(typ),
        )
        .unwrap()
    }

    fn pop(&self, edit: impl FnOnce(&mut Value)) -> String {
        self.pop_with(&self.instance, "oauth-client-attestation-pop+jwt", edit)
    }
}

fn present(attestation: &str, pop: Option<&str>) -> ClientAuthentication {
    let mut headers = vec![(CLIENT_ATTESTATION_HEADER.to_owned(), attestation.to_owned())];
    if let Some(pop) = pop {
        headers.push((CLIENT_ATTESTATION_POP_HEADER.to_owned(), pop.to_owned()));
    }
    ClientAuthentication::Extension(PresentedClientCredentials::new(None, headers, Vec::new()))
}

fn cc() -> TokenRequest {
    grant_request("client_credentials", None)
}

fn normal(s: &Setup) -> Result<komainu_application::TokenResponse, TokenError> {
    exchange(&s.fx, present(&s.attestation(), Some(&s.pop(|_| {}))), cc())
}

fn assert_invalid(
    result: Result<komainu_application::TokenResponse, TokenError>,
    s: &Setup,
    reason: &str,
) {
    assert!(
        matches!(result, Err(TokenError::InvalidClient { .. })),
        "{reason}: {result:?}"
    );
    assert_eq!(
        failure_reasons(&s.fx).last().map(String::as_str),
        Some(reason)
    );
}

fn s_normal() -> Setup {
    setup(ATTEST_JWT_CLIENT_AUTH, |c| c)
}

#[test]
fn a_valid_attestation_and_pop_authenticate() {
    let s = s_normal();
    assert!(normal(&s).is_ok());
}

#[test]
fn the_client_id_is_read_from_the_attestation_sub() {
    let s = s_normal();
    let auth: &dyn ExtensionClientAuth = s.auth.as_ref();
    let presented = PresentedClientCredentials::new(
        None,
        vec![(CLIENT_ATTESTATION_HEADER.to_owned(), s.attestation())],
        Vec::new(),
    );
    assert_eq!(auth.identify(&presented).as_deref(), Some(ID));
    // Fractional times do not matter to `identify`.
    let fractional = s.attestation_with(Setup::jwk_of(&s.instance), |c| {
        c["iat"] = json!(1_700_000_000.5);
    });
    let presented = PresentedClientCredentials::new(
        None,
        vec![(CLIENT_ATTESTATION_HEADER.to_owned(), fractional)],
        Vec::new(),
    );
    assert_eq!(auth.identify(&presented).as_deref(), Some(ID));
    let none = PresentedClientCredentials::new(None, Vec::new(), Vec::new());
    assert_eq!(auth.identify(&none), None);
}

#[test]
fn a_chain_of_another_clients_anchors_is_invalid() {
    let ca_b = TestCa::iaca(TestCurve::P256, TestEnv::new(config()).clock.now());
    let s = setup(ATTEST_JWT_CLIENT_AUTH, |c| {
        c.trust("wallet-b", ca_b.trust_anchors())
    });
    // Signed by a chain that only wallet-b trusts.
    let att = s.attestation_full(
        &ca_b,
        SignOptions::new(),
        Setup::jwk_of(&s.instance),
        |_| {},
        true,
    );
    assert_invalid(
        exchange(&s.fx, present(&att, Some(&s.pop(|_| {}))), cc()),
        &s,
        "attestation_chain",
    );
}

#[test]
fn a_client_that_is_not_trusted_is_invalid() {
    let s = s_normal();
    insert_client(&s.fx, "wallet-b", ATTEST_JWT_CLIENT_AUTH);
    let att = s.attestation_with(Setup::jwk_of(&s.instance), |c| c["sub"] = json!("wallet-b"));
    assert_invalid(
        exchange(&s.fx, present(&att, Some(&s.pop(|_| {}))), cc()),
        &s,
        "untrusted_client",
    );
}

#[test]
fn the_trust_anchor_may_be_in_x5c() {
    let s = s_normal();
    let att = s.attestation_kid(
        &s.ca,
        SignOptions::new(),
        Setup::jwk_of(&s.instance),
        |_| {},
        true,
        None,
        true,
    );
    assert!(exchange(&s.fx, present(&att, Some(&s.pop(|_| {}))), cc()).is_ok());
}

#[test]
fn kid_headers_are_ignored() {
    let s = s_normal();
    // The attestation has a kid the chain's key does not have.
    let att = s.attestation_kid(
        &s.ca,
        SignOptions::new(),
        Setup::jwk_of(&s.instance),
        |_| {},
        true,
        Some("att-1"),
        false,
    );
    assert!(exchange(&s.fx, present(&att, Some(&s.pop(|_| {}))), cc()).is_ok());
    // A PoP kid that differs from the kid of cnf.jwk, and a cnf.jwk with no kid.
    let with_kid = SigningKey::generate_es256()
        .unwrap()
        .with_kid(Kid::try_new("cnf-kid".to_owned()).unwrap());
    let att = s.attestation_with(Setup::jwk_of(&with_kid), |_| {});
    let signer = with_kid
        .clone()
        .with_kid(Kid::try_new("pop-kid".to_owned()).unwrap());
    let pop = s.pop_with(&signer, "oauth-client-attestation-pop+jwt", |c| {
        c["jti"] = json!("k1")
    });
    assert!(exchange(&s.fx, present(&att, Some(&pop)), cc()).is_ok());
    let plain = SigningKey::generate_es256().unwrap();
    let att = s.attestation_with(Setup::jwk_of(&plain), |_| {});
    let signer = plain.with_kid(Kid::try_new("pop-kid".to_owned()).unwrap());
    let pop = s.pop_with(&signer, "oauth-client-attestation-pop+jwt", |c| {
        c["jti"] = json!("k2")
    });
    assert!(exchange(&s.fx, present(&att, Some(&pop)), cc()).is_ok());
}

#[test]
fn an_attestation_without_x5c_is_invalid() {
    let s = s_normal();
    let att = s.attestation_full(
        &s.ca,
        SignOptions::new(),
        Setup::jwk_of(&s.instance),
        |_| {},
        false,
    );
    assert_invalid(
        exchange(&s.fx, present(&att, Some(&s.pop(|_| {}))), cc()),
        &s,
        "attestation_chain",
    );
}

#[test]
fn the_attestation_claims_are_checked() {
    let s = s_normal();
    type Edit = Box<dyn Fn(&mut Value)>;
    let cases: Vec<(&str, Edit)> = vec![
        ("expired", Box::new(|c| c["exp"] = json!(0))),
        (
            "no exp",
            Box::new(|c| {
                c.as_object_mut().unwrap().remove("exp");
            }),
        ),
        (
            "iat in the future",
            Box::new(|c| c["iat"] = json!(c["iat"].as_i64().unwrap() + 3600)),
        ),
        (
            "nbf in the future",
            Box::new(|c| c["nbf"] = json!(c["iat"].as_i64().unwrap() + 3600)),
        ),
        (
            "no cnf",
            Box::new(|c| {
                c.as_object_mut().unwrap().remove("cnf");
            }),
        ),
    ];
    for (name, edit) in cases {
        let att = s.attestation_with(Setup::jwk_of(&s.instance), |c| edit(c));
        let r = exchange(&s.fx, present(&att, Some(&s.pop(|_| {}))), cc());
        assert!(
            matches!(r, Err(TokenError::InvalidClient { .. })),
            "{name}: {r:?}"
        );
        assert_eq!(
            failure_reasons(&s.fx).last().unwrap(),
            "attestation_claims",
            "{name}"
        );
    }
}

#[test]
fn a_cnf_jwk_with_a_private_key_is_invalid() {
    let s = s_normal();
    let mut jwk = Setup::jwk_of(&s.instance);
    jwk["d"] = json!("AAAA");
    let att = s.attestation_with(jwk, |_| {});
    assert_invalid(
        exchange(&s.fx, present(&att, Some(&s.pop(|_| {}))), cc()),
        &s,
        "attestation_claims",
    );
}

#[test]
fn the_wrong_typ_is_invalid() {
    let s = s_normal();
    let attester = SigningKey::generate_es256().unwrap();
    let chain = s.ca.issue(
        &attester.verifying_key(),
        &DsOptions {
            basic: true,
            ..DsOptions::default()
        },
        s.fx.env.clock.now(),
    );
    let claims = json!({"sub": ID, "iat": s.now, "exp": s.now + 3600, "cnf": {"jwk": Setup::jwk_of(&s.instance)}});
    let att = jws::sign(
        claims.to_string().as_bytes(),
        &attester,
        &SignOptions::new().typ("jwt").x5c(chain),
    )
    .unwrap();
    assert_invalid(
        exchange(&s.fx, present(&att, Some(&s.pop(|_| {}))), cc()),
        &s,
        "attestation_signature",
    );
}

#[test]
fn an_unpadded_base64url_x5c_is_invalid() {
    let s = s_normal();
    let att = s.attestation();
    let mut parts: Vec<String> = att.split('.').map(str::to_owned).collect();
    let header = {
        use base64::Engine as _;
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        let mut h: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&parts[0]).unwrap()).unwrap();
        let list = h["x5c"].as_array().unwrap().clone();
        h["x5c"] = list
            .iter()
            .map(|c| {
                let der = STANDARD.decode(c.as_str().unwrap()).unwrap();
                Value::String(URL_SAFE_NO_PAD.encode(der))
            })
            .collect();
        URL_SAFE_NO_PAD.encode(h.to_string())
    };
    parts[0] = header;
    let bad = parts.join(".");
    assert_invalid(
        exchange(&s.fx, present(&bad, Some(&s.pop(|_| {}))), cc()),
        &s,
        "attestation_chain",
    );
}

#[test]
fn the_pop_claims_and_signature_are_checked() {
    let s = s_normal();
    let wrong_aud = s.pop(|c| c["aud"] = json!("https://other.example"));
    let skewed = s.pop(|c| c["iat"] = json!(s.now - 61));
    let future = s.pop(|c| c["iat"] = json!(s.now + 61));
    let no_jti = s.pop(|c| {
        c.as_object_mut().unwrap().remove("jti");
    });
    let other_key = s.pop_with(
        &SigningKey::generate_es256().unwrap(),
        "oauth-client-attestation-pop+jwt",
        |_| {},
    );
    let wrong_typ = s.pop_with(&s.instance, "jwt", |_| {});
    for (name, pop, reason) in [
        ("aud", wrong_aud, "pop_claims"),
        ("iat", skewed, "pop_claims"),
        ("iat future", future, "pop_claims"),
        ("jti", no_jti, "pop_claims"),
        ("key", other_key, "pop_signature"),
        ("typ", wrong_typ, "pop_signature"),
    ] {
        let r = exchange(&s.fx, present(&s.attestation(), Some(&pop)), cc());
        assert!(matches!(r, Err(TokenError::InvalidClient { .. })), "{name}");
        assert_eq!(failure_reasons(&s.fx).last().unwrap(), reason, "{name}");
    }
    // An audience list that contains the issuer is fine, and so is the edge of the window.
    let list = s.pop(|c| {
        c["aud"] = json!(["https://x.example", ISSUER]);
        c["iat"] = json!(s.now - 60);
    });
    assert!(exchange(&s.fx, present(&s.attestation(), Some(&list)), cc()).is_ok());
    let ahead = s.pop(|c| {
        c["iat"] = json!(s.now + 60);
        c["jti"] = json!("ahead");
    });
    assert!(exchange(&s.fx, present(&s.attestation(), Some(&ahead)), cc()).is_ok());
}

#[test]
fn a_replayed_pop_is_invalid() {
    let s = s_normal();
    let att = s.attestation();
    let pop = s.pop(|_| {});
    assert!(exchange(&s.fx, present(&att, Some(&pop)), cc()).is_ok());
    assert_invalid(
        exchange(&s.fx, present(&att, Some(&pop)), cc()),
        &s,
        "replayed",
    );
}

#[test]
fn a_missing_pop_is_invalid() {
    let s = setup(ATTEST_JWT_CLIENT_AUTH, |c| c);
    assert_invalid(
        exchange(&s.fx, present(&s.attestation(), None), cc()),
        &s,
        "missing_pop",
    );
    // A DPoP proof does not stand in for it with `attest_jwt_client_auth`.
    let dpop = DpopKey::new();
    let att = s.attestation_with(dpop.jwk.clone(), |_| {});
    let proof = dpop.proof("p1", s.now, None);
    assert_invalid(
        exchange(&s.fx, present(&att, None), with_dpop(cc(), proof)),
        &s,
        "missing_pop",
    );
}

#[test]
fn combined_mode_accepts_the_dpop_key_of_the_attestation() {
    let s = setup(ATTEST_JWT_CLIENT_AUTH_DPOP, |c| c);
    let dpop = DpopKey::new();
    let att = s.attestation_with(dpop.jwk.clone(), |_| {});
    let proof = dpop.proof("p1", s.now, None);
    assert!(exchange(&s.fx, present(&att, None), with_dpop(cc(), proof)).is_ok());
    // A DPoP key that differs from `cnf.jwk`.
    let other = DpopKey::new();
    let proof = other.proof("p2", s.now, None);
    assert_invalid(
        exchange(&s.fx, present(&att, None), with_dpop(cc(), proof)),
        &s,
        "dpop_key_mismatch",
    );
    // Neither a PoP nor a DPoP proof.
    assert_invalid(
        exchange(&s.fx, present(&att, None), cc()),
        &s,
        "missing_pop",
    );
}

#[test]
fn the_dpop_method_also_takes_a_pop_jwt() {
    let s = setup(ATTEST_JWT_CLIENT_AUTH_DPOP, |c| c);
    assert!(normal(&s).is_ok());
}

#[test]
fn combined_mode_can_be_turned_off() {
    let s = setup(ATTEST_JWT_CLIENT_AUTH_DPOP, |c| c.combined_mode(false));
    let dpop = DpopKey::new();
    let att = s.attestation_with(dpop.jwk.clone(), |_| {});
    let proof = dpop.proof("p1", s.now, None);
    assert_invalid(
        exchange(&s.fx, present(&att, None), with_dpop(cc(), proof)),
        &s,
        "method_disabled",
    );
    assert!(normal(&s).is_ok());
}

#[test]
fn par_takes_the_normal_mode() {
    let s = s_normal();
    let service = PushedAuthorizationService::new(s.fx.authz.clone(), s.fx.token.clone());
    let client = ClientId::try_new(ID.to_owned()).unwrap();
    let mut body = params(&client, &[("scope", "read")]);
    body.client_id = None;
    let pop = s.pop(|_| {});
    let result = block_on(service.push(&ctx(), present(&s.attestation(), Some(&pop)), body, None));
    assert!(result.is_ok(), "{result:?}");
}

#[test]
fn par_takes_the_combined_mode() {
    let s = setup(ATTEST_JWT_CLIENT_AUTH_DPOP, |c| c);
    let service = PushedAuthorizationService::new(s.fx.authz.clone(), s.fx.token.clone());
    let client = ClientId::try_new(ID.to_owned()).unwrap();
    let body = || {
        let mut body = params(&client, &[("scope", "read")]);
        body.client_id = None;
        body
    };
    let dpop = DpopKey::new();
    let att = s.attestation_with(dpop.jwk.clone(), |_| {});
    let proof = dpop.proof_for("POST", &format!("{ISSUER}/par"), "p1", s.now, None);
    let result = block_on(service.push(&ctx(), present(&att, None), body(), Some(&proof)));
    assert!(result.is_ok(), "{result:?}");
    // A DPoP key that differs from `cnf.jwk`.
    let other = DpopKey::new();
    let proof = other.proof_for("POST", &format!("{ISSUER}/par"), "p2", s.now, None);
    let result = block_on(service.push(&ctx(), present(&att, None), body(), Some(&proof)));
    assert!(
        matches!(
            result,
            Err(komainu_application::PushedAuthorizationError::InvalidClient { .. })
        ),
        "{result:?}"
    );
    assert_eq!(
        failure_reasons(&s.fx).last().map(String::as_str),
        Some("dpop_key_mismatch")
    );
}

/// The refresh token is bound to the instance key of the first request.
fn bound_refresh(s: &Setup, first: ClientAuthentication, first_req: TokenRequest) -> String {
    create_user(&s.fx, "alice");
    let client = ClientId::try_new(ID.to_owned()).unwrap();
    let code = obtain_code(&s.fx, &client, "alice", &[("scope", "read")]);
    let _ = first_req;
    let response = exchange(&s.fx, first, code_request(&code)).unwrap();
    response.refresh_token.unwrap().expose().to_owned()
}

#[test]
fn the_instance_key_binds_the_refresh_token_in_normal_mode() {
    let s = s_normal();
    let pop = s.pop(|_| {});
    let refresh = bound_refresh(&s, present(&s.attestation(), Some(&pop)), cc());
    let other = SigningKey::generate_es256().unwrap();
    let att = s.attestation_with(Setup::jwk_of(&other), |_| {});
    let pop = s.pop_with(&other, "oauth-client-attestation-pop+jwt", |c| {
        c["jti"] = json!("p2")
    });
    let err = exchange(
        &s.fx,
        present(&att, Some(&pop)),
        refresh_request(&refresh, None),
    )
    .unwrap_err();
    assert!(matches!(err, TokenError::InvalidGrant));
    // The token is sender-constrained: it is not rotated and the same key can use it again (F-3).
    for jti in ["p3", "p4"] {
        let pop = s.pop(|c| c["jti"] = json!(jti));
        let response = exchange(
            &s.fx,
            present(&s.attestation(), Some(&pop)),
            refresh_request(&refresh, None),
        )
        .unwrap();
        assert!(response.refresh_token.is_none());
    }
}

#[test]
fn the_instance_key_binds_the_refresh_token_in_combined_mode() {
    let s = setup(ATTEST_JWT_CLIENT_AUTH_DPOP, |c| c);
    let a = DpopKey::new();
    let att_a = s.attestation_with(a.jwk.clone(), |_| {});
    let proof = a.proof("c1", s.now, None);
    create_user(&s.fx, "alice");
    let client = ClientId::try_new(ID.to_owned()).unwrap();
    let code = obtain_code(&s.fx, &client, "alice", &[("scope", "read")]);
    let first = exchange(
        &s.fx,
        present(&att_a, None),
        with_dpop(code_request(&code), proof),
    )
    .unwrap();
    let refresh = first.refresh_token.unwrap().expose().to_owned();
    let b = DpopKey::new();
    let att_b = s.attestation_with(b.jwk.clone(), |_| {});
    let proof = b.proof("c2", s.now, None);
    let err = exchange(
        &s.fx,
        present(&att_b, None),
        with_dpop(refresh_request(&refresh, None), proof),
    )
    .unwrap_err();
    assert!(matches!(err, TokenError::InvalidGrant));
    let proof = a.proof("c3", s.now, None);
    assert!(
        exchange(
            &s.fx,
            present(&att_a, None),
            with_dpop(refresh_request(&refresh, None), proof)
        )
        .is_ok()
    );
}

fn challenge_config(required: bool) -> AttestationChallengeConfig {
    AttestationChallengeConfig::new(
        ChallengeSecret::new(vec![7; 32]).unwrap(),
        StdDuration::from_secs(60),
    )
    .unwrap()
    .required(required)
}

fn challenge_of(r: Result<komainu_application::TokenResponse, TokenError>) -> String {
    match r {
        Err(TokenError::UseAttestationChallenge { challenge }) => challenge,
        other => panic!("expected use_attestation_challenge, got {other:?}"),
    }
}

#[test]
fn a_required_challenge_is_asked_for_and_then_accepted() {
    let s = setup(ATTEST_JWT_CLIENT_AUTH, |c| {
        c.challenges(challenge_config(true))
    });
    let challenges: AttestationChallenges = s.auth.challenges().unwrap();
    let att = s.attestation();
    // Missing.
    let issued = challenge_of(exchange(&s.fx, present(&att, Some(&s.pop(|_| {}))), cc()));
    assert!(challenges.verify(&issued));
    // Invalid.
    let bad = s.pop(|c| c["challenge"] = json!("bogus"));
    challenge_of(exchange(&s.fx, present(&att, Some(&bad)), cc()));
    // The challenge that was handed out.
    let good = s.pop(|c| c["challenge"] = json!(issued));
    assert!(exchange(&s.fx, present(&att, Some(&good)), cc()).is_ok());
    // An old one.
    let old = challenges.issue();
    s.fx.env.clock.advance(Duration::seconds(120));
    let pop = s.pop(|c| {
        c["challenge"] = json!(old);
        c["iat"] = json!(s.now + 120);
        c["jti"] = json!("late");
    });
    challenge_of(exchange(&s.fx, present(&att, Some(&pop)), cc()));
}

#[test]
fn an_optional_challenge_is_only_checked_when_present() {
    let s = setup(ATTEST_JWT_CLIENT_AUTH, |c| {
        c.challenges(challenge_config(false))
    });
    assert!(normal(&s).is_ok());
    let bad = s.pop(|c| {
        c["challenge"] = json!("bogus");
        c["jti"] = json!("p2");
    });
    challenge_of(exchange(&s.fx, present(&s.attestation(), Some(&bad)), cc()));
}

#[test]
fn a_challenge_is_ignored_when_none_is_configured() {
    let s = s_normal();
    let pop = s.pop(|c| c["challenge"] = json!("whatever"));
    assert!(exchange(&s.fx, present(&s.attestation(), Some(&pop)), cc()).is_ok());
    assert!(s.auth.challenges().is_none());
}

#[test]
fn combined_mode_does_not_use_the_challenge() {
    let s = setup(ATTEST_JWT_CLIENT_AUTH_DPOP, |c| {
        c.challenges(challenge_config(true))
    });
    let dpop = DpopKey::new();
    let att = s.attestation_with(dpop.jwk.clone(), |_| {});
    let proof = dpop.proof("p1", s.now, None);
    assert!(exchange(&s.fx, present(&att, None), with_dpop(cc(), proof)).is_ok());
}

#[test]
fn an_old_attestation_asks_for_a_fresh_one() {
    let s = setup(ATTEST_JWT_CLIENT_AUTH, |c| {
        c.max_attestation_age(StdDuration::from_secs(600))
    });
    let old = s.attestation_with(Setup::jwk_of(&s.instance), |c| {
        c["iat"] = json!(s.now - 601)
    });
    let r = exchange(&s.fx, present(&old, Some(&s.pop(|_| {}))), cc());
    assert!(matches!(r, Err(TokenError::UseFreshAttestation)), "{r:?}");
    let ok = s.attestation_with(Setup::jwk_of(&s.instance), |c| {
        c["iat"] = json!(s.now - 600)
    });
    assert!(exchange(&s.fx, present(&ok, Some(&s.pop(|_| {}))), cc()).is_ok());
}

const LIST_URI: &str = "https://wallet-provider.example/statuslists/1";

/// A fetcher that answers from memory and counts the calls.
#[derive(Default)]
struct MemoryFetcher {
    answer: Mutex<Option<Result<String, StatusListFetchError>>>,
    calls: Mutex<Vec<String>>,
}

impl MemoryFetcher {
    fn answer(&self, token: Result<String, StatusListFetchError>) {
        *self.answer.lock().unwrap() = Some(token);
    }

    fn calls(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}

impl StatusListFetcher for MemoryFetcher {
    fn fetch<'a>(
        &'a self,
        uri: &'a str,
    ) -> komainu_application::BoxFuture<'a, Result<String, StatusListFetchError>> {
        self.calls.lock().unwrap().push(uri.to_owned());
        let answer = match self.answer.lock().unwrap().as_ref() {
            Some(Ok(token)) => Ok(token.clone()),
            _ => Err(StatusListFetchError::Timeout),
        };
        Box::pin(async move { answer })
    }
}

/// 8 entries of 2 bits: 0 valid, 1 invalid, 2 suspended, the rest valid.
fn status_list() -> StatusList {
    let mut list = StatusList::new(Bits::Two, 8).unwrap();
    list.set(1, Status::INVALID).unwrap();
    list.set(2, Status::SUSPENDED).unwrap();
    list
}

impl Setup {
    /// A Status List Token signed through `ca`; `edit` changes the payload.
    fn list_token(&self, ca: &TestCa, typ: &str, edit: impl FnOnce(&mut Value)) -> String {
        let key = SigningKey::generate_es256().unwrap();
        let chain = ca.issue(
            &key.verifying_key(),
            &DsOptions {
                basic: true,
                ..DsOptions::default()
            },
            self.fx.env.clock.now(),
        );
        let mut claims = json!({
            "sub": LIST_URI,
            "iat": self.now,
            "exp": self.now + 3600,
            "ttl": 600,
            "status_list": {"bits": 2, "lst": status_list().to_lst()},
        });
        edit(&mut claims);
        jws::sign(
            claims.to_string().as_bytes(),
            &key,
            &SignOptions::new().typ(typ).x5c(chain),
        )
        .unwrap()
    }

    fn good_list(&self) -> String {
        self.list_token(&self.ca, "statuslist+jwt", |_| {})
    }

    fn with_idx(&self, idx: u32) -> String {
        self.attestation_with(Setup::jwk_of(&self.instance), |c| {
            c["status"] = json!({"status_list": {"idx": idx, "uri": LIST_URI}});
        })
    }

    fn call(
        &self,
        attestation: &str,
        jti: &str,
    ) -> Result<komainu_application::TokenResponse, TokenError> {
        let pop = self.pop(|c| c["jti"] = json!(jti));
        exchange(&self.fx, present(attestation, Some(&pop)), cc())
    }
}

fn status_setup(max_cache: u64) -> (Setup, Arc<MemoryFetcher>) {
    let fetcher = Arc::new(MemoryFetcher::default());
    let s = setup_with(
        ATTEST_JWT_CLIENT_AUTH,
        |c| c.status_checking(StdDuration::from_secs(max_cache)),
        Some(fetcher.clone()),
    );
    fetcher.answer(Ok(s.good_list()));
    (s, fetcher)
}

#[test]
fn the_status_decides_the_result() {
    let (s, _) = status_setup(300);
    assert!(s.auth.status_checking_enabled());
    assert!(s.call(&s.with_idx(0), "a").is_ok());
    assert!(s.call(&s.with_idx(7), "b").is_ok());
    for (idx, jti) in [(1, "c"), (2, "d")] {
        let r = s.call(&s.with_idx(idx), jti);
        assert_invalid(r, &s, "attestation_revoked");
    }
    let r = s.call(&s.with_idx(8), "e");
    assert_invalid(r, &s, "attestation_status");
}

#[test]
fn a_malformed_status_is_invalid() {
    let (s, fetcher) = status_setup(300);
    for (i, status) in [
        json!(null),
        json!({}),
        json!({"status_list": {"uri": LIST_URI}}),
        json!({"status_list": {"idx": -1, "uri": LIST_URI}}),
        json!({"status_list": {"idx": 4294967296u64, "uri": LIST_URI}}),
        json!({"status_list": {"idx": 1}}),
        json!({"status_list": {"idx": 1, "uri": "http://wallet-provider.example/sl"}}),
    ]
    .into_iter()
    .enumerate()
    {
        let att = s.attestation_with(Setup::jwk_of(&s.instance), |c| c["status"] = status);
        let r = s.call(&att, &format!("m{i}"));
        assert_invalid(r, &s, "attestation_status");
    }
    assert_eq!(fetcher.calls(), 0);
}

#[test]
fn a_list_is_reused_until_max_cache_passes() {
    let (s, fetcher) = status_setup(10);
    assert!(s.call(&s.with_idx(0), "a").is_ok());
    assert!(s.call(&s.with_idx(0), "b").is_ok());
    assert_eq!(fetcher.calls(), 1);
    s.fx.env.clock.advance(Duration::seconds(11));
    // The token is fetched again; it is still valid at this time.
    assert!(s.call(&s.with_idx(0), "c").is_ok());
    assert_eq!(fetcher.calls(), 2);
}

#[test]
fn the_ttl_of_the_list_shortens_the_cache() {
    let (s, fetcher) = status_setup(300);
    fetcher.answer(Ok(
        s.list_token(&s.ca, "statuslist+jwt", |c| c["ttl"] = json!(5))
    ));
    assert!(s.call(&s.with_idx(0), "a").is_ok());
    s.fx.env.clock.advance(Duration::seconds(6));
    assert!(s.call(&s.with_idx(0), "b").is_ok());
    assert_eq!(fetcher.calls(), 2);
}

#[test]
fn the_exp_of_the_list_ends_the_cache_when_there_is_no_ttl() {
    let (s, fetcher) = status_setup(300);
    fetcher.answer(Ok(s.list_token(&s.ca, "statuslist+jwt", |c| {
        c["exp"] = json!(s.now + 5);
        c.as_object_mut().unwrap().remove("ttl");
    })));
    assert!(s.call(&s.with_idx(0), "a").is_ok());
    assert!(s.call(&s.with_idx(0), "b").is_ok());
    assert_eq!(fetcher.calls(), 1);
    s.fx.env.clock.advance(Duration::seconds(6));
    // Fetched again; the same (now expired) token is rejected.
    let r = s.call(&s.with_idx(0), "c");
    assert!(
        matches!(r, Err(TokenError::TemporarilyUnavailable)),
        "{r:?}"
    );
    assert_eq!(fetcher.calls(), 2);
}

#[test]
fn a_typ_with_the_application_prefix_is_accepted() {
    let (s, fetcher) = status_setup(300);
    fetcher.answer(Ok(s.list_token(
        &s.ca,
        "application/statuslist+jwt",
        |_| {},
    )));
    assert!(s.call(&s.with_idx(0), "a").is_ok());
}

#[test]
fn the_cache_is_kept_per_client() {
    const B: &str = "wallet-b";
    let ca_b = TestCa::iaca(TestCurve::P256, TestEnv::new(config()).clock.now());
    let fetcher = Arc::new(MemoryFetcher::default());
    let anchors_b = ca_b.trust_anchors();
    let s = setup_with(
        ATTEST_JWT_CLIENT_AUTH,
        |c| {
            c.trust(B, anchors_b)
                .status_checking(StdDuration::from_secs(300))
        },
        Some(fetcher.clone()),
    );
    insert_client(&s.fx, B, ATTEST_JWT_CLIENT_AUTH);
    // A list that only B's CA signed, for the same uri.
    fetcher.answer(Ok(s.list_token(&ca_b, "statuslist+jwt", |_| {})));
    let status = json!({"status_list": {"idx": 0, "uri": LIST_URI}});
    let b_att = s.attestation_full(
        &ca_b,
        SignOptions::new(),
        Setup::jwk_of(&s.instance),
        |c| {
            c["sub"] = json!(B);
            c["status"] = status;
        },
        true,
    );
    assert!(s.call(&b_att, "b1").is_ok());
    assert_eq!(fetcher.calls(), 1);
    // A must not use the list that B verified.
    let r = s.call(&s.with_idx(0), "a1");
    assert!(
        matches!(r, Err(TokenError::TemporarilyUnavailable)),
        "{r:?}"
    );
    assert_eq!(
        failure_reasons(&s.fx).last().map(String::as_str),
        Some("status_list_unavailable")
    );
    assert_eq!(fetcher.calls(), 2);
}

#[test]
fn a_failed_fetch_is_unavailable() {
    let (s, fetcher) = status_setup(300);
    *fetcher.answer.lock().unwrap() = Some(Err(StatusListFetchError::Timeout));
    let r = s.call(&s.with_idx(0), "a");
    assert!(
        matches!(r, Err(TokenError::TemporarilyUnavailable)),
        "{r:?}"
    );
    assert_eq!(
        failure_reasons(&s.fx).last().map(String::as_str),
        Some("status_list_unavailable")
    );
}

#[test]
fn a_bad_status_list_token_is_unavailable() {
    let (s, fetcher) = status_setup(300);
    let other_ca = TestCa::iaca(TestCurve::P256, s.fx.env.clock.now());
    let bad = [
        s.list_token(&other_ca, "statuslist+jwt", |_| {}),
        s.list_token(&s.ca, "statuslist+jwt", |c| {
            c["sub"] = json!("https://wallet-provider.example/statuslists/2")
        }),
        s.list_token(&s.ca, "other+jwt", |_| {}),
        s.list_token(&s.ca, "statuslist+jwt", |c| c["exp"] = json!(s.now)),
        s.list_token(&s.ca, "statuslist+jwt", |c| {
            c.as_object_mut().unwrap().remove("iat");
        }),
        s.list_token(&s.ca, "statuslist+jwt", |c| c["ttl"] = json!(0)),
        s.list_token(&s.ca, "statuslist+jwt", |c| {
            c["status_list"]["bits"] = json!(3)
        }),
        s.list_token(&s.ca, "statuslist+jwt", |c| {
            c["status_list"]["lst"] = json!("!!")
        }),
        "not-a-jwt".to_owned(),
    ];
    for (i, token) in bad.into_iter().enumerate() {
        fetcher.answer(Ok(token));
        let r = s.call(&s.with_idx(0), &format!("j{i}"));
        assert!(
            matches!(r, Err(TokenError::TemporarilyUnavailable)),
            "{i}: {r:?}"
        );
        assert_eq!(
            failure_reasons(&s.fx).last().map(String::as_str),
            Some("status_list_unavailable")
        );
    }
}

#[test]
fn status_without_checking_or_a_fetcher_fails_closed() {
    // Checking off.
    let s = s_normal();
    assert!(!s.auth.status_checking_enabled());
    let r = s.call(&s.with_idx(0), "a");
    assert!(
        matches!(r, Err(TokenError::TemporarilyUnavailable)),
        "{r:?}"
    );
    assert_eq!(
        failure_reasons(&s.fx).last().map(String::as_str),
        Some("status_unchecked")
    );
    // Checking on, no fetcher.
    let s = setup(ATTEST_JWT_CLIENT_AUTH, |c| {
        c.status_checking(StdDuration::from_secs(60))
    });
    assert!(s.auth.status_checking_enabled());
    let r = s.call(&s.with_idx(0), "a");
    assert!(
        matches!(r, Err(TokenError::TemporarilyUnavailable)),
        "{r:?}"
    );
    assert_eq!(
        failure_reasons(&s.fx).last().map(String::as_str),
        Some("status_unchecked")
    );
}

#[test]
fn an_attestation_without_status_does_not_fetch() {
    let (s, fetcher) = status_setup(300);
    assert!(normal(&s).is_ok());
    assert_eq!(fetcher.calls(), 0);
}

#[test]
fn a_mismatched_form_client_id_is_invalid() {
    let s = s_normal();
    let auth = ClientAuthentication::Extension(PresentedClientCredentials::new(
        Some("someone-else".to_owned()),
        vec![
            (CLIENT_ATTESTATION_HEADER.to_owned(), s.attestation()),
            (CLIENT_ATTESTATION_POP_HEADER.to_owned(), s.pop(|_| {})),
        ],
        Vec::new(),
    ));
    assert_invalid(exchange(&s.fx, auth, cc()), &s, "client_id_mismatch");
}

#[test]
fn the_metadata_follows_the_settings() {
    let s = s_normal();
    let auth: &dyn ExtensionClientAuth = s.auth.as_ref();
    assert_eq!(auth.method(), ATTEST_JWT_CLIENT_AUTH);
    assert_eq!(
        auth.advertised_methods(),
        [ATTEST_JWT_CLIENT_AUTH, ATTEST_JWT_CLIENT_AUTH_DPOP]
    );
    let names = auth.credential_names();
    assert_eq!(
        names.headers,
        [CLIENT_ATTESTATION_HEADER, CLIENT_ATTESTATION_POP_HEADER]
    );
    let m = auth.metadata(ISSUER);
    assert_eq!(
        m["client_attestation_signing_alg_values_supported"],
        json!(["ES256", "RS256"])
    );
    assert_eq!(
        m["client_attestation_pop_signing_alg_values_supported"],
        json!(["ES256", "RS256"])
    );
    assert!(!m.contains_key("client_attestation_pop_methods_supported"));
    assert!(!m.contains_key("challenge_endpoint"));

    let s = setup(ATTEST_JWT_CLIENT_AUTH, |c| {
        c.advertise_pop_methods(true)
            .challenges(challenge_config(false))
    });
    let m = s.auth.metadata(ISSUER);
    assert_eq!(
        m["client_attestation_pop_methods_supported"],
        json!(["attestation_pop_jwt", "dpop_combined"])
    );
    assert_eq!(
        m["challenge_endpoint"],
        json!(format!("{ISSUER}/challenge"))
    );

    let s = setup(ATTEST_JWT_CLIENT_AUTH, |c| {
        c.advertise_pop_methods(true).combined_mode(false)
    });
    assert_eq!(s.auth.advertised_methods(), [ATTEST_JWT_CLIENT_AUTH]);
    let m = s.auth.metadata(ISSUER);
    assert_eq!(
        m["client_attestation_pop_methods_supported"],
        json!(["attestation_pop_jwt"])
    );
}

#[test]
fn the_config_is_checked() {
    let clock = || Arc::new(TestEnv::new(config()).clock) as Arc<dyn komainu_application::Clock>;
    let ca = TestCa::iaca(TestCurve::P256, TestEnv::new(config()).clock.now());
    let base = || WalletAttestationConfig::new().trust(ID, ca.trust_anchors());
    let err = |c: WalletAttestationConfig| WalletAttestationAuth::new(c, clock()).unwrap_err();
    assert_eq!(
        err(WalletAttestationConfig::new()),
        WalletAttestationConfigError::NoTrustedClient
    );
    for secs in [0, 601] {
        assert_eq!(
            err(base().pop_iat_window(StdDuration::from_secs(secs))),
            WalletAttestationConfigError::PopIatWindow
        );
    }
    assert!(
        WalletAttestationAuth::new(base().pop_iat_window(StdDuration::from_secs(600)), clock())
            .is_ok()
    );
    assert_eq!(
        err(base().max_attestation_age(StdDuration::ZERO)),
        WalletAttestationConfigError::MaxAttestationAge
    );
    for secs in [0, 3601] {
        assert_eq!(
            err(base().status_checking(StdDuration::from_secs(secs))),
            WalletAttestationConfigError::StatusMaxCache
        );
    }
    for secs in [1, 3600] {
        assert!(
            WalletAttestationAuth::new(
                base().status_checking(StdDuration::from_secs(secs)),
                clock()
            )
            .is_ok()
        );
    }
}

#[test]
fn debug_hides_the_trust_anchors() {
    let ca = TestCa::iaca(
        TestCurve::P256,
        time::OffsetDateTime::UNIX_EPOCH + Duration::days(1),
    );
    let config = WalletAttestationConfig::new().trust(ID, ca.trust_anchors());
    let text = format!("{config:?}");
    assert!(text.contains(ID));
    assert!(!text.contains("Certificate"), "{text}");
    assert!(!text.contains("ders"), "{text}");
}
