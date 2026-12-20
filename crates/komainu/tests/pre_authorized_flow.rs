//! The Pre-Authorized Code flow end to end (OID4VCI 1.0 section 3.5): issue a code, publish the
//! Credential Offer, fetch it by reference, redeem the code with its `tx_code`, ask for a nonce
//! and receive an SD-JWT VC, all through one `Router`.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use komainu::application::port::{
    BoxFuture, CredentialDatasetError, CredentialDatasetRequest, CredentialDatasets,
};
use komainu::application::{
    ApplicationConfig, PreAuthorizedCodeRequest, RegisterClient, RequestContext, TxCodeSpec,
};
use komainu::domain::{
    AccessTokenFormat, AccessTokenSettings, AuthorizationDetailType, AuthorizationSettings,
    ClientName, ClientType, GrantType, IntrospectionSettings, ResourceUri, ScopeSet,
    SigningAlgorithm, Subject, TokenEndpointAuthMethod,
};
use komainu::http::{HttpConfig, TokenServiceVerifier};
use komainu::resource_server::{BearerConfig, BearerLayer};
use komainu::vci::{
    CredentialConfiguration, CredentialData, CredentialDataError, CredentialDataRequest,
    CredentialDataSource, CredentialEndpoint, CredentialIssuance, CredentialIssuerMetadata,
    CredentialOffer, CredentialOfferEndpoint, InMemoryCredentialOfferStore, KeySigner, NonceIssuer,
    NonceKey, OfferUri, PreAuthorizedCodeGrant, SigningKey, TxCode, Url,
};
use komainu::{Komainu, SigningConfig, SigningPolicy};
use komainu_jose::jws::{self, SignOptions, VerifyOptions};
use komainu_testkit::{InMemoryUnitOfWorkFactory, TestKeySealer};
use serde_json::{Value, json};
use tower::ServiceExt;

const ISSUER: &str = "http://127.0.0.1:3000";
const CONFIGURATION: &str = "identity_sd_jwt";
const URN: &str = "urn:ietf:params:oauth:grant-type:pre-authorized_code";

struct Datasets;

impl CredentialDatasets for Datasets {
    fn credential_configuration_ids(&self) -> Vec<String> {
        vec![CONFIGURATION.to_owned()]
    }

    fn credential_identifiers<'a>(
        &'a self,
        _request: CredentialDatasetRequest<'a>,
    ) -> BoxFuture<'a, Result<Vec<String>, CredentialDatasetError>> {
        Box::pin(async { Ok(vec!["dataset-1".to_owned()]) })
    }
}

struct Claims;

impl CredentialDataSource for Claims {
    fn credential_data<'a>(
        &'a self,
        _request: &'a CredentialDataRequest<'a>,
    ) -> BoxFuture<'a, Result<CredentialIssuance, CredentialDataError>> {
        Box::pin(async {
            let claims = json!({ "given_name": "Alice", "family_name": "Doe" });
            Ok(CredentialData::new(claims.as_object().unwrap().clone())
                .disclosable("/given_name")
                .into())
        })
    }
}

fn ctx() -> RequestContext {
    RequestContext {
        request_id: "test".to_owned(),
        client_ip: None,
        client_certificate: None,
    }
}

struct Env {
    komainu: Komainu,
    app: Router,
    offers: CredentialOfferEndpoint,
    issuer_key: komainu::vci::VerifyingKey,
    client: (String, String),
}

async fn env() -> Env {
    let komainu = Komainu::builder()
        .store(InMemoryUnitOfWorkFactory::new())
        .application_config(ApplicationConfig::new(ISSUER).with_signing(
            SigningConfig::new(vec![SigningAlgorithm::Es256], SigningPolicy::default()).unwrap(),
        ))
        .key_sealer(Arc::new(TestKeySealer))
        .http_config(HttpConfig::new_insecure(ISSUER).unwrap())
        .credential_datasets(Arc::new(Datasets))
        .build()
        .unwrap();
    let registered = komainu
        .admin()
        .register_client(
            &ctx(),
            RegisterClient {
                client_id: None,
                authorization_details_types: vec![
                    AuthorizationDetailType::try_new("openid_credential").unwrap(),
                ],
                name: ClientName::try_new("Wallet".to_owned()).unwrap(),
                client_type: ClientType::Confidential,
                auth_method: TokenEndpointAuthMethod::ClientSecretPost,
                redirect_uris: Vec::new(),
                grant_types: [GrantType::PreAuthorizedCode].into_iter().collect(),
                allowed_scopes: ScopeSet::empty(),
                default_scopes: ScopeSet::empty(),
                skip_consent: false,
                keys: None,
                allowed_origins: Vec::new(),
                frame_ancestors: Vec::new(),
                tls_client_auth_subject: None,
                security_profile: None,
                access_token: AccessTokenSettings {
                    tls_client_certificate_bound: false,
                    format: AccessTokenFormat::Opaque,
                    audiences: vec![ResourceUri::try_new(format!("{ISSUER}/credential")).unwrap()],
                    signing_alg: SigningAlgorithm::Es256,
                    dpop_bound: false,
                },
                introspection: IntrospectionSettings {
                    allowed: false,
                    signed_response_alg: SigningAlgorithm::Es256,
                    encryption: None,
                    resources: Vec::new(),
                },
                authorization: AuthorizationSettings {
                    require_pushed_requests: false,
                    require_signed_request_object: false,
                    response_modes: None,
                    signed_response_alg: SigningAlgorithm::Es256,
                },
            },
        )
        .await
        .unwrap();
    let client = (
        registered.client.id.as_inner().to_string(),
        registered.secret.unwrap().expose().to_owned(),
    );

    let metadata = CredentialIssuerMetadata::builder(ISSUER)
        .authorization_server(ISSUER)
        .credential_configuration(
            CONFIGURATION,
            CredentialConfiguration::sd_jwt_vc(format!("{ISSUER}/identity")).key_binding(["ES256"]),
        )
        .build()
        .unwrap();
    let nonces = NonceIssuer::new(NonceKey::from_bytes(&[9u8; 32]).unwrap());
    let signing_key = SigningKey::generate_es256().unwrap();
    let issuer_key = signing_key.verifying_key();
    let endpoint = CredentialEndpoint::builder(
        &metadata,
        nonces.clone(),
        Arc::new(KeySigner::new(signing_key)),
        Arc::new(Claims),
    )
    .build()
    .unwrap();
    let bearer = BearerLayer::new(
        BearerConfig::new(format!("{ISSUER}/credential")).unwrap(),
        Arc::new(TokenServiceVerifier::new(komainu.token().clone())),
    );
    let offers =
        CredentialOfferEndpoint::new(&metadata, Arc::new(InMemoryCredentialOfferStore::new()));
    let app = komainu
        .router()
        .merge(komainu_vc_http::metadata_router(&metadata))
        .merge(komainu_vc_http::nonce_router(&nonces, &metadata))
        .merge(komainu_vc_http::credential_router(&endpoint, bearer))
        .merge(komainu_vc_http::credential_offer_router(&offers));
    Env {
        komainu,
        app,
        offers,
        issuer_key,
        client,
    }
}

struct Reply {
    status: StatusCode,
    body: String,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|_| panic!("not JSON: {}", self.body))
    }
}

impl Env {
    async fn send(&self, request: Request<Body>) -> Reply {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        Reply {
            status,
            body: String::from_utf8(body.to_vec()).unwrap(),
        }
    }

    async fn get(&self, uri: &str) -> Reply {
        self.send(Request::get(uri).body(Body::empty()).unwrap())
            .await
    }

    async fn post(
        &self,
        uri: &str,
        content_type: &str,
        bearer: Option<&str>,
        body: String,
    ) -> Reply {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, content_type);
        if let Some(token) = bearer {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        self.send(builder.body(Body::from(body)).unwrap()).await
    }

    /// Issues a code with a 6 digit `tx_code`, publishes the offer and returns the by reference
    /// URI and the `tx_code`.
    async fn offer(&self) -> (OfferUri, String) {
        let issued = self
            .komainu
            .pre_authorization()
            .issue(
                &ctx(),
                PreAuthorizedCodeRequest::new(
                    Subject::try_new("alice".to_owned()).unwrap(),
                    vec![CONFIGURATION.to_owned()],
                )
                .with_tx_code(TxCodeSpec::numeric(6)),
            )
            .await
            .unwrap();
        let offer = CredentialOffer::builder(ISSUER)
            .credential_configuration_id(CONFIGURATION)
            .pre_authorized_code(
                PreAuthorizedCodeGrant::new(issued.code.expose_secret_ref())
                    .tx_code(TxCode::numeric(6)),
            )
            .build()
            .unwrap();
        let uri = self
            .offers
            .publish(&offer, issued.expires_at)
            .await
            .unwrap();
        (uri, issued.tx_code.unwrap().expose_secret_ref().to_owned())
    }

    /// What a wallet does with the URI: fetches the offer and returns the pre-authorized code.
    async fn fetch_code(&self, uri: &OfferUri) -> String {
        let outer = Url::parse(uri.as_str()).unwrap();
        let (_, reference) = outer
            .query_pairs()
            .find(|(name, _)| name == "credential_offer_uri")
            .expect("by reference");
        let reference = Url::parse(&reference).unwrap();
        let reply = self.get(reference.path()).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        let offer = CredentialOffer::from_json(&reply.body).unwrap();
        assert_eq!(offer.credential_configuration_ids(), [CONFIGURATION]);
        let grant = offer.pre_authorized_code().expect("pre-authorized grant");
        grant.code().to_owned()
    }

    async fn token(&self, code: &str, tx_code: &str) -> Reply {
        self.post(
            "/token",
            "application/x-www-form-urlencoded",
            None,
            format!(
                "grant_type={}&pre-authorized_code={code}&tx_code={tx_code}&client_id={}&client_secret={}",
                URN.replace(':', "%3A"),
                self.client.0,
                self.client.1
            ),
        )
        .await
    }
}

#[tokio::test]
async fn an_offer_with_a_tx_code_yields_an_sd_jwt_vc() {
    let env = env().await;
    let (uri, tx_code) = env.offer().await;
    let code = env.fetch_code(&uri).await;

    let token = env.token(&code, &tx_code).await;
    assert_eq!(token.status, StatusCode::OK, "{}", token.body);
    let token = token.json();
    let access_token = token["access_token"].as_str().unwrap();
    let identifier = token["authorization_details"][0]["credential_identifiers"][0]
        .as_str()
        .unwrap();
    assert_eq!(identifier, "dataset-1");

    let nonce = env
        .post("/nonce", "application/json", None, String::new())
        .await;
    assert_eq!(nonce.status, StatusCode::OK, "{}", nonce.body);
    let c_nonce = nonce.json()["c_nonce"].as_str().unwrap().to_owned();

    let holder = SigningKey::generate_es256().unwrap();
    let claims = json!({
        "aud": ISSUER,
        "iat": time::OffsetDateTime::now_utc().unix_timestamp(),
        "iss": env.client.0,
        "nonce": c_nonce,
    });
    let proof = jws::sign(
        &serde_json::to_vec(&claims).unwrap(),
        &holder,
        &SignOptions::new().typ("openid4vci-proof+jwt").embed_jwk(),
    )
    .unwrap();
    let credential = env
        .post(
            "/credential",
            "application/json",
            Some(access_token),
            json!({ "credential_identifier": identifier, "proofs": { "jwt": [proof] } })
                .to_string(),
        )
        .await;
    assert_eq!(credential.status, StatusCode::OK, "{}", credential.body);
    let sd_jwt = credential.json()["credentials"][0]["credential"]
        .as_str()
        .unwrap()
        .to_owned();

    // `<issuer-signed JWT>~<disclosure>~`, signed by the issuer and bound to the holder key.
    let jwt = sd_jwt.split('~').next().unwrap();
    let verified = jws::verify(
        jwt,
        std::slice::from_ref(&env.issuer_key),
        &VerifyOptions::new().require_typ("dc+sd-jwt"),
    )
    .unwrap();
    let payload: Value = serde_json::from_slice(&verified.payload).unwrap();
    assert_eq!(payload["vct"], format!("{ISSUER}/identity"));
    assert_eq!(payload["iss"], ISSUER);
    assert!(payload["cnf"]["jwk"].is_object());
    assert!(sd_jwt.split('~').count() >= 3, "{sd_jwt}");

    // The code is single use.
    let again = env.token(&code, &tx_code).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    assert_eq!(again.json()["error"], "invalid_grant");
}

#[tokio::test]
async fn a_wrong_tx_code_is_an_invalid_grant() {
    let env = env().await;
    let (uri, tx_code) = env.offer().await;
    let code = env.fetch_code(&uri).await;
    let wrong = if tx_code == "000000" {
        "111111"
    } else {
        "000000"
    };

    let reply = env.token(&code, wrong).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.body);
    assert_eq!(reply.json()["error"], "invalid_grant");
}
