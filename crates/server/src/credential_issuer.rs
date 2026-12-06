//! The Credential Issuer on the `serve` router: [`ServerCredentialDatasets`], the notification
//! handler and the assembly of the library's endpoints from `[credential_issuer]`.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use komainu::application::port::{
    CredentialDatasetError, CredentialDatasetRequest, CredentialDatasets,
};
use komainu::http::{TokenServiceVerifier, Url};
use komainu::vci::{
    BoxFuture, ClaimDescription, ClaimDisplay, ClaimPathElement, CredentialConfiguration,
    CredentialDisplay, CredentialEndpoint, CredentialIssuerMetadata, CredentialSigningAlg,
    IssuerDisplay, KeyAttestationRequirement, KeyAttestationsRequired, NonceIssuer, NonceKey,
    Notification, NotificationError, NotificationHandler, PostgresIssuanceStore, RequestEncryption,
    ResponseEncryption, StaticDecryptionKeys,
};
use komainu::{Komainu, StoreCredentialSigner};
use komainu_resource_server::{
    BearerConfig, BearerLayer, DpopConfig, DpopMode, InMemoryDpopReplayCache,
};
use sqlx::PgPool;

use crate::config::{CredentialIssuerSettings, KeyAttestations};
use crate::credential_data::{
    ConfigurationFormat, CredentialDataRepository, DbCredentialDataSource,
};

/// How long a fetched Status List Token is reused when checking Key Attestation status.
const STATUS_LIST_CACHE: std::time::Duration = std::time::Duration::from_secs(300);

/// Request body limit of the Credential Issuer endpoints: an encrypted Credential Request and
/// the key proofs of a batch are larger than the form endpoints' limit.
const MAX_BODY_BYTES: usize = 256 * 1024;

/// What the AS needs to know about the configurations: their IDs become `credential_identifier`s.
#[derive(Debug)]
pub(crate) struct ServerCredentialDatasets {
    ids: Vec<String>,
}

impl ServerCredentialDatasets {
    pub(crate) fn new(settings: &CredentialIssuerSettings) -> Self {
        Self {
            ids: settings
                .configurations
                .iter()
                .map(|c| c.id.clone())
                .collect(),
        }
    }
}

impl CredentialDatasets for ServerCredentialDatasets {
    fn credential_configuration_ids(&self) -> Vec<String> {
        self.ids.clone()
    }

    fn credential_identifiers<'a>(
        &'a self,
        request: CredentialDatasetRequest<'a>,
    ) -> BoxFuture<'a, Result<Vec<String>, CredentialDatasetError>> {
        Box::pin(async move { Ok(vec![request.credential_configuration_id.to_owned()]) })
    }
}

/// Logs the events of the Notification Endpoint.
#[derive(Debug)]
struct LoggingNotificationHandler;

impl NotificationHandler for LoggingNotificationHandler {
    fn notify<'a>(
        &'a self,
        notification: &'a Notification,
    ) -> BoxFuture<'a, Result<(), NotificationError>> {
        Box::pin(async move {
            tracing::info!(
                event = notification.event.as_str(),
                configuration = %notification.issued.credential_configuration_id,
                has_description = notification.event_description.is_some(),
                "credential notification"
            );
            Ok(())
        })
    }
}

/// The router of the Credential Issuer and the store the cleanup job purges.
pub(crate) struct CredentialIssuer {
    pub router: Router,
    pub issuance_store: Option<Arc<PostgresIssuanceStore>>,
}

/// Assembles metadata, Nonce, Credential, Deferred and Notification Endpoints.
pub(crate) fn build(
    settings: &CredentialIssuerSettings,
    komainu: &Komainu,
    pool: &PgPool,
) -> anyhow::Result<CredentialIssuer> {
    let mut metadata = CredentialIssuerMetadata::builder(settings.issuer.clone());
    if let Some((name, locale)) = settings.display.clone() {
        let mut display = IssuerDisplay::new(name);
        if let Some(locale) = locale {
            display = display.locale(locale);
        }
        metadata = metadata.display(display);
    }
    let mut has_mdoc = false;
    for configuration in &settings.configurations {
        let mut built = match configuration.format {
            ConfigurationFormat::SdJwtVc => {
                CredentialConfiguration::sd_jwt_vc(configuration.type_value.clone())
                    .credential_signing_algs([CredentialSigningAlg::jose("ES256")])
            }
            ConfigurationFormat::MsoMdoc => {
                has_mdoc = true;
                CredentialConfiguration::mso_mdoc(configuration.type_value.clone())
                    .credential_signing_algs([CredentialSigningAlg::cose(-7)])
            }
        };
        if let Some(scope) = &configuration.scope {
            built = built.scope(scope.clone());
        }
        if !configuration.proof_signing_algs.is_empty() {
            built = built.key_binding(configuration.proof_signing_algs.clone());
        }
        match &configuration.key_attestations {
            KeyAttestations::None => {}
            KeyAttestations::Optional => {
                built = built.key_attestations(KeyAttestationRequirement::Optional);
            }
            KeyAttestations::Required {
                key_storage,
                user_authentication,
            } => {
                let mut required = KeyAttestationsRequired::new();
                if !key_storage.is_empty() {
                    required = required.key_storage(key_storage.clone());
                }
                if !user_authentication.is_empty() {
                    required = required.user_authentication(user_authentication.clone());
                }
                built = built.key_attestations(KeyAttestationRequirement::Required(required));
            }
        }
        if let Some((name, locale)) = configuration.display.clone() {
            let mut display = CredentialDisplay::new(name);
            if let Some(locale) = locale {
                display = display.locale(locale);
            }
            built = built.display(display);
        }
        for claim in &configuration.claims {
            let mut description = ClaimDescription::new(
                claim
                    .path
                    .iter()
                    .map(|name| ClaimPathElement::name(name.clone())),
            )
            .mandatory(claim.mandatory);
            if let Some(name) = &claim.display_name {
                description = description.display(ClaimDisplay::new(name.clone()));
            }
            built = built.claim(description);
        }
        metadata = metadata.credential_configuration(configuration.id.clone(), built);
    }
    if let Some(size) = settings.batch_size {
        metadata = metadata.batch_size(size);
    }
    if settings.deferred {
        metadata = metadata.deferred_credential_endpoint();
    }
    if settings.notification {
        metadata = metadata.notification_endpoint();
    }
    if let Some(encryption) = &settings.request_encryption {
        metadata = metadata.credential_request_encryption(
            RequestEncryption::new(Arc::new(StaticDecryptionKeys::new(encryption.keys.clone())))
                .enc_values(encryption.enc_values.clone())
                .required(encryption.required),
        );
    }
    if let Some(encryption) = &settings.response_encryption {
        metadata = metadata.credential_response_encryption(
            ResponseEncryption::new()
                .enc_values(encryption.enc_values.clone())
                .required(encryption.required),
        );
    }
    let metadata = metadata.build()?;

    let make_nonces = || -> anyhow::Result<NonceIssuer> {
        let key = match &settings.nonce_key {
            Some(secret) => NonceKey::from_bytes(secret.expose_secret_ref())?,
            None => NonceKey::generate()?,
        };
        Ok(NonceIssuer::new(key).ttl(settings.nonce_ttl))
    };
    if settings.nonce_key.is_none() {
        tracing::warn!(
            "credential_issuer.nonce_secret is empty: nonces are signed with a key made at start and are not valid on other instances"
        );
    }
    let nonces = make_nonces()?;

    let credential_keys = komainu
        .credential_keys()
        .ok_or_else(|| anyhow::anyhow!("credential keys are not enabled"))?
        .clone();
    let formats: HashMap<String, ConfigurationFormat> = settings
        .configurations
        .iter()
        .map(|c| (c.id.clone(), c.format))
        .collect();
    let data = Arc::new(DbCredentialDataSource::new(
        CredentialDataRepository::new(pool.clone()),
        formats,
        settings.deferred,
    ));
    let mut endpoint = CredentialEndpoint::builder(
        &metadata,
        nonces.clone(),
        Arc::new(StoreCredentialSigner::sd_jwt_vc(credential_keys.clone())),
        data,
    )
    .iat_leeway(settings.dpop_iat_leeway);
    if has_mdoc {
        endpoint = endpoint.mdoc_signer(Arc::new(StoreCredentialSigner::mdoc(credential_keys)));
    }
    if let Some(anchors) = &settings.key_attestation_trust {
        endpoint = endpoint.key_attestation_trust(anchors.clone());
    }
    let issuance_store = (settings.deferred || settings.notification)
        .then(|| Arc::new(PostgresIssuanceStore::new(pool.clone())));
    if let Some(store) = &issuance_store {
        endpoint = endpoint.issuance_store(store.clone());
    }
    if settings.notification {
        endpoint = endpoint.notification_handler(Arc::new(LoggingNotificationHandler));
    }
    if settings.key_attestation_status_check {
        let fetcher = komainu_adapter_reqwest::ReqwestStatusListFetcher::new(
            komainu_adapter_reqwest::StatusListFetcherConfig::default(),
        )?;
        endpoint = endpoint.key_attestation_status(Arc::new(
            komainu_status_list::StatusListChecker::new(Arc::new(fetcher), STATUS_LIST_CACHE),
        ));
    }
    let endpoint = endpoint.build()?;

    let mut origin = Url::parse(&settings.issuer)?;
    origin.set_path("/");
    // DPoP is required (as HAIP asks); `[dpop].iat_leeway_secs` and the nonce of `[dpop]` carry
    // over.
    let mut dpop = DpopConfig::new(
        DpopMode::Required,
        origin,
        Arc::new(InMemoryDpopReplayCache::new()),
    )?
    .with_iat_leeway(settings.dpop_iat_leeway)?;
    if let Some(nonces) = komainu.dpop_nonces() {
        dpop = dpop.with_nonces(nonces);
    }
    let bearer = BearerLayer::new(
        BearerConfig::new(format!(
            "{}/credential",
            settings.issuer.trim_end_matches('/')
        ))?
        .with_dpop(dpop),
        Arc::new(TokenServiceVerifier::new(komainu.token().clone())),
    );

    let router = Router::new()
        .merge(metadata.router())
        .merge(nonces.router(&metadata))
        .merge(endpoint.router(bearer))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES));
    Ok(CredentialIssuer {
        router,
        issuance_store,
    })
}
