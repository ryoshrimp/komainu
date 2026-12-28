//! A Credential Issuer that hands out a Credential Offer with a pre-authorized code and a
//! `tx_code` (OID4VCI 1.0 section 3.5): the authorization server, the Credential Issuer
//! metadata, the Nonce Endpoint, the Credential Endpoint and the Credential Offer Endpoint in one
//! process. No database is needed: the store lives in memory.
//!
//! The example prints the Credential Offer URI, the `tx_code` and the QR code (SVG) of the URI.
//! Show the QR code to a wallet and tell the user the `tx_code` over another channel.
//!
//! ```text
//! cargo run -p komainu --example pre_authorized_offer --features vci
//! ```

use std::net::SocketAddr;
use std::sync::Arc;

use komainu::Komainu;
use komainu::adapter_std::{OsSecureRandom, SystemClock};
use komainu::application::port::{
    BoxFuture, CredentialDatasetError, CredentialDatasetRequest, CredentialDatasets,
};
use komainu::application::{
    ApplicationConfig, PreAuthorizedCodeRequest, RegisterClient, RequestContext, TxCodeSpec,
    new_uuid_v7,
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
    NonceKey, PreAuthorizedCodeGrant, SigningKey, TxCode, qr_svg,
};
use komainu_testkit::InMemoryUnitOfWorkFactory;

const ISSUER: &str = "http://127.0.0.1:3000";
const CONFIGURATION: &str = "identity_sd_jwt";

/// The one dataset every offer points to.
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

/// The claims of the Credential.
struct Claims;

impl CredentialDataSource for Claims {
    fn credential_data<'a>(
        &'a self,
        _request: &'a CredentialDataRequest<'a>,
    ) -> BoxFuture<'a, Result<CredentialIssuance, CredentialDataError>> {
        Box::pin(async {
            let claims = serde_json::json!({ "given_name": "Alice", "family_name": "Doe" });
            Ok(
                CredentialData::new(claims.as_object().expect("an object").clone())
                    .disclosable("/given_name")
                    .into(),
            )
        })
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let komainu = Komainu::builder()
        .store(InMemoryUnitOfWorkFactory::new())
        .application_config(ApplicationConfig::new(ISSUER))
        .http_config(HttpConfig::new_insecure(ISSUER)?)
        .credential_datasets(Arc::new(Datasets))
        .build()?;
    let ctx = RequestContext {
        request_id: new_uuid_v7(&SystemClock, &OsSecureRandom).to_string(),
        client_ip: None,
        client_certificate: None,
    };

    // A wallet that may redeem pre-authorized codes.
    let wallet = komainu
        .admin()
        .register_client(
            &ctx,
            RegisterClient {
                client_id: None,
                authorization_details_types: vec![AuthorizationDetailType::try_new(
                    "openid_credential",
                )?],
                name: ClientName::try_new("Wallet".to_owned())?,
                client_type: ClientType::Confidential,
                auth_method: TokenEndpointAuthMethod::ClientSecretBasic,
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
                    audiences: vec![ResourceUri::try_new(format!("{ISSUER}/credential"))?],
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
        .await?;
    println!("wallet client (set these in the wallet):");
    println!("  client_id:     {}", wallet.client.id.as_inner());
    println!(
        "  client_secret: {}",
        wallet
            .secret
            .as_ref()
            .ok_or("no client secret was issued")?
            .expose()
    );

    // The Credential Issuer.
    let metadata = CredentialIssuerMetadata::builder(ISSUER)
        .authorization_server(ISSUER)
        .credential_configuration(
            CONFIGURATION,
            CredentialConfiguration::sd_jwt_vc(format!("{ISSUER}/identity")).key_binding(["ES256"]),
        )
        .build()?;
    let nonces = NonceIssuer::new(NonceKey::generate()?);
    let endpoint = CredentialEndpoint::builder(
        &metadata,
        nonces.clone(),
        Arc::new(KeySigner::new(SigningKey::generate_es256()?)),
        Arc::new(Claims),
    )
    .build()?;
    let bearer = BearerLayer::new(
        BearerConfig::new(format!("{ISSUER}/credential"))?,
        Arc::new(TokenServiceVerifier::new(komainu.token().clone())),
    );
    let offers =
        CredentialOfferEndpoint::new(&metadata, Arc::new(InMemoryCredentialOfferStore::new()));

    // The pre-authorized code and the offer that carries it.
    let issued = komainu
        .pre_authorization()
        .issue(
            &ctx,
            PreAuthorizedCodeRequest::new(
                Subject::try_new("alice".to_owned())?,
                vec![CONFIGURATION.to_owned()],
            )
            .with_tx_code(TxCodeSpec::numeric(6)),
        )
        .await?;
    let offer = CredentialOffer::builder(ISSUER)
        .credential_configuration_id(CONFIGURATION)
        .pre_authorized_code(
            PreAuthorizedCodeGrant::new(issued.code.expose_secret_ref())
                .tx_code(TxCode::numeric(6)),
        )
        .build()?;
    let uri = offers.publish(&offer, issued.expires_at).await?;

    println!("credential offer URI:");
    println!("  {uri}");
    println!(
        "tx_code (give it to the user over another channel): {}",
        issued
            .tx_code
            .as_ref()
            .ok_or("no tx_code was issued")?
            .expose_secret_ref()
    );
    println!("QR code of the URI (SVG):");
    println!("{}", qr_svg(&uri)?);

    let app = komainu
        .router()
        .merge(komainu_vc_http::metadata_router(&metadata))
        .merge(komainu_vc_http::nonce_router(&nonces, &metadata))
        .merge(komainu_vc_http::credential_router(&endpoint, bearer))
        .merge(komainu_vc_http::credential_offer_router(&offers));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
