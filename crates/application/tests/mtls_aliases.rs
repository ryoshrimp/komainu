//! The `mtls_base_url` aliases (RFC 8705 §5; design §5.4): capabilities, the DPoP `htu` at
//! `/token`, and the `aud` of client and jwt-bearer assertions.

mod common;

use common::*;
use komainu_application::{ApplicationConfig, RegisterClient, RegisterIssuer, TokenError};
use komainu_domain::{ExternalSubject, GrantType, IssuerId, Username};

const MTLS: &str = "https://mtls.as.example.com";
const GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/// `config` with certificates on and the alias base URL set.
fn aliased() -> ApplicationConfig {
    config()
        .with_client_certificates(true)
        .with_mtls_base_url(Some(MTLS.to_owned()))
}

/// The same alias URL set while client certificates are off: nothing may accept it.
fn aliased_without_certificates() -> ApplicationConfig {
    config().with_mtls_base_url(Some(MTLS.to_owned()))
}

// ---- capabilities ----

#[test]
fn capabilities_follow_client_certificates() {
    let on = caps_of(&aliased());
    assert!(on.tls_client_certificate_bound_access_tokens);
    assert_eq!(on.mtls_base_url.as_deref(), Some(MTLS));
    // Certificates without an alias.
    let plain = caps_of(&config().with_client_certificates(true));
    assert!(plain.tls_client_certificate_bound_access_tokens);
    assert_eq!(plain.mtls_base_url, None);
    // An alias without certificates is dropped.
    let off = caps_of(&aliased_without_certificates());
    assert!(!off.tls_client_certificate_bound_access_tokens);
    assert_eq!(off.mtls_base_url, None);
}

// ---- DPoP htu ----

fn cc(config: ApplicationConfig) -> (Fixture, Registered) {
    let fx = Fixture::with_config(config);
    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.redirect_uris.clear();
    let client = register(&fx, input);
    (fx, client)
}

fn dpop_at(fx: &Fixture, key: &DpopKey, htu: &str, jti: &str) -> komainu_application::TokenRequest {
    let iat = fx.env.deps.clock.now().unix_timestamp();
    with_dpop(
        grant_request("client_credentials", None),
        key.proof_for("POST", htu, jti, iat, None),
    )
}

#[test]
fn a_proof_for_the_alias_is_accepted_and_binds_its_key() {
    let (fx, client) = cc(aliased());
    let key = DpopKey::new();
    let request = dpop_at(&fx, &key, &format!("{MTLS}/token"), "j1");
    let response = exchange(&fx, client.basic(), request).unwrap();
    assert_eq!(response.token_type, "DPoP");
    // The own URL still works.
    let own = dpop_at(&fx, &key, &format!("{ISSUER}/token"), "j2");
    exchange(&fx, client.basic(), own).unwrap();
}

#[test]
fn an_alias_proof_is_recorded_once_and_replays_are_refused() {
    let (fx, client) = cc(aliased());
    let key = DpopKey::new();
    exchange(
        &fx,
        client.basic(),
        dpop_at(&fx, &key, &format!("{MTLS}/token"), "same"),
    )
    .unwrap();
    // The same `jti` is a replay at either URL.
    for htu in [format!("{MTLS}/token"), format!("{ISSUER}/token")] {
        assert!(matches!(
            exchange(&fx, client.basic(), dpop_at(&fx, &key, &htu, "same")),
            Err(TokenError::InvalidDpopProof)
        ));
    }
}

#[test]
fn an_alias_proof_is_refused_without_the_alias_or_certificates() {
    let key = DpopKey::new();
    for config in [config(), aliased_without_certificates()] {
        let (fx, client) = cc(config);
        let request = dpop_at(&fx, &key, &format!("{MTLS}/token"), "j1");
        assert!(matches!(
            exchange(&fx, client.basic(), request),
            Err(TokenError::InvalidDpopProof)
        ));
    }
}

#[test]
fn only_the_alias_of_the_endpoint_itself_is_accepted() {
    let (fx, client) = cc(aliased());
    let key = DpopKey::new();
    for (n, htu) in [
        format!("{MTLS}/par"),
        format!("{MTLS}/revoke"),
        format!("{MTLS}/token/extra"),
        "https://other.example/token".to_owned(),
    ]
    .iter()
    .enumerate()
    {
        let request = dpop_at(&fx, &key, htu, &format!("j{n}"));
        assert!(matches!(
            exchange(&fx, client.basic(), request),
            Err(TokenError::InvalidDpopProof)
        ));
    }
}

// ---- client assertion aud ----

fn assertion_token(
    fx: &Fixture,
    key: &komainu_jose::SigningKey,
    id: &komainu_domain::ClientId,
    jti: &str,
    aud: &str,
) -> Result<komainu_application::TokenResponse, TokenError> {
    let cid = id.as_inner();
    let jwt = assertion_with(fx, key, cid, cid, jti, aud, 60);
    exchange(
        fx,
        assertion_auth(None, jwt),
        grant_request("client_credentials", Some("read")),
    )
}

#[test]
fn a_non_fapi_assertion_may_name_the_alias_of_the_token_endpoint() {
    let fx = Fixture::with_config(aliased());
    let key = key_with_kid("k1");
    let id = register_private_key_jwt(&fx, jwks_keys(&[&key]));
    assertion_token(&fx, &key, &id, "a", &format!("{MTLS}/token")).unwrap();
    // The alias of another endpoint is not an audience of `/token`.
    assert!(assertion_token(&fx, &key, &id, "b", &format!("{MTLS}/revoke")).is_err());
    assert!(assertion_token(&fx, &key, &id, "c", MTLS).is_err());
    assert_eq!(failure_reasons(&fx), ["audience", "audience"]);
}

#[test]
fn at_revoke_an_assertion_may_name_the_alias_of_revoke_and_of_token() {
    let fx = Fixture::with_config(aliased());
    let key = key_with_kid("k1");
    let id = register_private_key_jwt(&fx, jwks_keys(&[&key]));
    let cid = id.as_inner();
    let revoke = |jti: &str, path: &str| {
        let aud = format!("{MTLS}/{path}");
        let jwt = assertion_with(&fx, &key, cid, cid, jti, &aud, 60);
        let request = komainu_application::RevocationRequest {
            token: Some("unknown-token".to_owned()),
            ..komainu_application::RevocationRequest::default()
        };
        block_on(fx.token.revoke(&ctx(), assertion_auth(None, jwt), request))
    };
    revoke("a", "revoke").unwrap();
    revoke("b", "token").unwrap();
    assert!(failure_reasons(&fx).is_empty());
    // The alias of another endpoint is refused.
    assert!(revoke("c", "introspect").is_err());
    assert_eq!(failure_reasons(&fx), ["audience"]);
}

#[test]
fn a_fapi_assertion_never_names_the_alias() {
    let fx = Fixture::with_config(aliased());
    let key = komainu_jose::SigningKey::generate_es256().unwrap();
    let id = register_fapi2(&fx, &key);
    let err = assertion_token(&fx, &key, &id, "a", &format!("{MTLS}/token")).unwrap_err();
    assert!(matches!(err, TokenError::InvalidClient { .. }));
    assert_eq!(failure_reasons(&fx), ["audience"]);
}

#[test]
fn without_the_alias_or_certificates_no_alias_audience_is_accepted() {
    for config in [config(), aliased_without_certificates()] {
        let fx = Fixture::with_config(config);
        let key = key_with_kid("k1");
        let id = register_private_key_jwt(&fx, jwks_keys(&[&key]));
        assert!(assertion_token(&fx, &key, &id, "a", &format!("{MTLS}/token")).is_err());
        assert_eq!(failure_reasons(&fx), ["audience"]);
    }
}

// ---- jwt-bearer external assertion aud ----

struct Bearer {
    fx: Fixture,
    client: komainu_domain::ClientId,
    /// The secret of a non-FAPI client; a FAPI client signs with `client_key`.
    secret: Option<Registered>,
    client_key: komainu_jose::SigningKey,
    idp_key: komainu_jose::SigningKey,
    dpop: DpopKey,
    n: std::cell::Cell<u32>,
}

/// A client with the jwt-bearer grant, a trusted issuer and a mapped subject `u-1`. A FAPI
/// client authenticates with `private_key_jwt` and sends a Proof.
fn bearer_setup(config: ApplicationConfig, fapi: bool) -> Bearer {
    const IDP: &str = "https://idp.example.com";
    let fx = Fixture::with_config(config);
    let client_key = komainu_jose::SigningKey::generate_es256().unwrap();
    let (client, secret) = if fapi {
        let input = RegisterClient {
            grant_types: [GrantType::JwtBearer].into(),
            redirect_uris: vec![],
            ..fapi2_input(&[&client_key])
        };
        let id = block_on(fx.admin.register_client(&ctx(), input))
            .unwrap()
            .client
            .id;
        (id, None)
    } else {
        let mut input = confidential(&[GrantType::JwtBearer]);
        input.redirect_uris.clear();
        let registered = register(&fx, input);
        (registered.id.clone(), Some(registered))
    };
    let idp_key = key_with_kid("idp-1");
    block_on(fx.admin.register_issuer(
        &ctx(),
        RegisterIssuer {
            id: IssuerId::try_new(IDP.to_owned()).unwrap(),
            keys: komainu_domain::ClientKeys::Jwks(
                komainu_domain::JwksDocument::try_new(jwks_json(&[&idp_key])).unwrap(),
            ),
            allowed_clients: [client.clone()].into(),
            software_statements_allowed: false,
        },
    ))
    .unwrap();
    create_user(&fx, "alice");
    block_on(fx.admin.map_subject(
        &ctx(),
        &IssuerId::try_new(IDP.to_owned()).unwrap(),
        ExternalSubject::try_new("u-1".to_owned()).unwrap(),
        &Username::try_new("alice".to_owned()).unwrap(),
    ))
    .unwrap();
    Bearer {
        fx,
        client,
        secret,
        client_key,
        idp_key,
        dpop: DpopKey::new(),
        n: 0.into(),
    }
}

impl Bearer {
    /// Exchanges an external assertion whose `aud` is `aud`.
    fn exchange(&self, aud: &str) -> Result<komainu_application::TokenResponse, TokenError> {
        self.n.set(self.n.get() + 1);
        let jti = format!("j{}", self.n.get());
        let assertion = assertion_with(
            &self.fx,
            &self.idp_key,
            "https://idp.example.com",
            "u-1",
            &jti,
            aud,
            60,
        );
        let mut request = komainu_application::TokenRequest {
            assertion: Some(assertion),
            ..grant_request(GRANT, None)
        };
        let auth = match &self.secret {
            Some(client) => client.basic(),
            None => {
                let cid = self.client.as_inner();
                let own = assertion_with(
                    &self.fx,
                    &self.client_key,
                    cid,
                    cid,
                    &format!("c{jti}"),
                    ISSUER,
                    60,
                );
                let iat = self.fx.env.deps.clock.now().unix_timestamp();
                request.dpop_proof =
                    Some(
                        self.dpop
                            .proof_for("POST", &format!("{ISSUER}/token"), &jti, iat, None),
                    );
                assertion_auth(None, own)
            }
        };
        exchange(&self.fx, auth, request)
    }
}

#[test]
fn a_jwt_bearer_assertion_may_name_the_alias_for_any_client() {
    for fapi in [false, true] {
        let b = bearer_setup(aliased(), fapi);
        b.exchange(&format!("{MTLS}/token"))
            .unwrap_or_else(|e| panic!("fapi={fapi}: {e:?}"));
        // Other alias URLs are not audiences.
        for aud in [format!("{MTLS}/revoke"), MTLS.to_owned()] {
            assert!(
                matches!(b.exchange(&aud), Err(TokenError::InvalidGrant)),
                "fapi={fapi} {aud}"
            );
        }
    }
}

#[test]
fn without_the_alias_or_certificates_a_jwt_bearer_alias_audience_is_refused() {
    for config in [config(), aliased_without_certificates()] {
        let b = bearer_setup(config, false);
        assert!(matches!(
            b.exchange(&format!("{MTLS}/token")),
            Err(TokenError::InvalidGrant)
        ));
        // Sanity: the same assertion shape with the issuer as `aud` passes.
        b.exchange(ISSUER).unwrap();
    }
}
