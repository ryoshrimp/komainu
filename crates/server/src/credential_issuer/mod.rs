//! The Credential Issuer on the `serve` router: [`ServerCredentialDatasets`], the notification
//! handler and the assembly of the library's endpoints from `[credential_issuer]`.

pub(crate) mod data;
pub(crate) mod issuer_state;

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use komainu::application::port::{
    CredentialDatasetError, CredentialDatasetRequest, CredentialDatasets, IssuerStateRequest,
};
use komainu::http::{TokenServiceVerifier, Url};
use komainu::vci::{
    BoxFuture, ClaimDescription, ClaimDisplay, ClaimPathElement, CredentialConfiguration,
    CredentialDisplay, CredentialEndpoint, CredentialIssuerMetadata, CredentialOfferEndpoint,
    CredentialSigningAlg, IssuerDisplay, KeyAttestationRequirement, KeyAttestationsRequired,
    NonceIssuer, NonceKey, Notification, NotificationError, NotificationHandler, RequestEncryption,
    ResponseEncryption, StaticDecryptionKeys,
};
use komainu::{Komainu, StoreCredentialSigner, StoreStatusListSigner};
use komainu_resource_server::{
    BearerConfig, BearerLayer, DpopConfig, DpopMode, InMemoryDpopReplayCache,
};
use komainu_vc_postgres::{
    PostgresCredentialOfferStore, PostgresIssuanceStore, PostgresStatusListStore,
};
use sqlx::PgPool;

use self::data::{ConfigurationFormat, CredentialDataRepository, DbCredentialDataSource};
use self::issuer_state::{IssuerStateError, IssuerStateKey};
use crate::config::{CredentialIssuerSettings, KeyAttestations, StatusListSettings};

/// How long a fetched Status List Token is reused when checking Key Attestation status.
const STATUS_LIST_CACHE: std::time::Duration = std::time::Duration::from_secs(300);

/// Request body limit of the Credential Issuer endpoints: an encrypted Credential Request and
/// the key proofs of a batch are larger than the form endpoints' limit.
const MAX_BODY_BYTES: usize = 256 * 1024;

/// What the AS needs to know about the configurations: their IDs become `credential_identifier`s.
#[derive(Debug)]
pub(crate) struct ServerCredentialDatasets {
    ids: Vec<String>,
    issuer_state: IssuerStateKey,
}

impl ServerCredentialDatasets {
    pub(crate) fn new(settings: &CredentialIssuerSettings) -> Result<Self, IssuerStateError> {
        Ok(Self {
            ids: settings
                .configurations
                .iter()
                .map(|c| c.id.clone())
                .collect(),
            issuer_state: issuer_state_key(settings)?,
        })
    }
}

/// The key of `issuer_state_secret`; a fresh one when the secret is empty.
pub(crate) fn issuer_state_key(
    settings: &CredentialIssuerSettings,
) -> Result<IssuerStateKey, IssuerStateError> {
    match &settings.issuer_state_key {
        Some(secret) => IssuerStateKey::new(secret.expose_secret_ref().clone()),
        None => IssuerStateKey::generate(),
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

    fn accept_issuer_state<'a>(
        &'a self,
        request: IssuerStateRequest<'a>,
    ) -> BoxFuture<'a, Result<bool, CredentialDatasetError>> {
        // Any client may carry the value: the wallet that gets the offer is not known beforehand.
        let accepted = self
            .issuer_state
            .verify(request.issuer_state, time::OffsetDateTime::now_utc());
        Box::pin(async move { Ok(accepted) })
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
    pub offer_store: Arc<PostgresCredentialOfferStore>,
}

/// The Credential Issuer metadata of `[credential_issuer]`. Needs no keys, so the CLI builds it
/// too.
pub(crate) fn build_metadata(
    settings: &CredentialIssuerSettings,
) -> anyhow::Result<CredentialIssuerMetadata> {
    let mut metadata = CredentialIssuerMetadata::builder(settings.issuer.clone());
    if let Some((name, locale)) = settings.display.clone() {
        let mut display = IssuerDisplay::new(name);
        if let Some(locale) = locale {
            display = display.locale(locale);
        }
        metadata = metadata.display(display);
    }
    for configuration in &settings.configurations {
        let mut built = match configuration.format {
            ConfigurationFormat::SdJwtVc => {
                CredentialConfiguration::sd_jwt_vc(configuration.type_value.clone())
                    .credential_signing_algs([CredentialSigningAlg::jose("ES256")])
            }
            ConfigurationFormat::MsoMdoc => {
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
                .zip_values(encryption.zip_values.clone())
                .required(encryption.required),
        );
    }
    if let Some(encryption) = &settings.response_encryption {
        metadata = metadata.credential_response_encryption(
            ResponseEncryption::new()
                .enc_values(encryption.enc_values.clone())
                .zip_values(encryption.zip_values.clone())
                .required(encryption.required),
        );
    }
    Ok(metadata.build()?)
}

/// The Status List manager of `[credential_issuer.status_list]`, on the server's database and
/// the `status-list` key of the issuer key store. The CLI builds it too.
pub(crate) fn status_list_manager(
    issuer: &str,
    status: &StatusListSettings,
    pool: &PgPool,
    credential_keys: &komainu::CredentialKeyService,
) -> anyhow::Result<komainu_status_list::StatusListManager> {
    let config = komainu_status_list::StatusListConfig::new(Url::parse(issuer)?)
        .bits(status.bits)
        .list_size(status.list_size)
        .ttl(status.ttl)
        .validity(status.validity);
    Ok(komainu_status_list::StatusListManager::builder(
        config,
        Arc::new(PostgresStatusListStore::new(pool.clone())),
        Arc::new(StoreStatusListSigner::new(credential_keys.clone())),
    )
    .build()?)
}

/// Assembles metadata, Nonce, Credential, Deferred, Notification and Credential Offer Endpoints.
pub(crate) fn build(
    settings: &CredentialIssuerSettings,
    komainu: &Komainu,
    pool: &PgPool,
) -> anyhow::Result<CredentialIssuer> {
    let metadata = build_metadata(settings)?;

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
    let status_list = settings
        .status_list
        .as_ref()
        .map(|status| status_list_manager(&settings.issuer, status, pool, &credential_keys))
        .transpose()?;
    let mut endpoint = CredentialEndpoint::builder(
        &metadata,
        nonces.clone(),
        Arc::new(StoreCredentialSigner::sd_jwt_vc(credential_keys.clone())),
        data,
    )
    .iat_leeway(settings.dpop_iat_leeway)
    .issuance_time(settings.issuance_time);
    if settings
        .configurations
        .iter()
        .any(|c| c.format == ConfigurationFormat::MsoMdoc)
    {
        endpoint = endpoint.mdoc_signer(Arc::new(StoreCredentialSigner::mdoc(credential_keys)));
    }
    if let Some(manager) = &status_list {
        endpoint = endpoint.status_list(manager.clone());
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

    let offer_store = Arc::new(PostgresCredentialOfferStore::new(pool.clone()));
    let offers = CredentialOfferEndpoint::new(&metadata, offer_store.clone());

    let mut router = Router::new()
        .merge(komainu_vc_http::metadata_router(&metadata))
        .merge(komainu_vc_http::credential_offer_router(&offers))
        .merge(komainu_vc_http::nonce_router(&nonces, &metadata))
        .merge(komainu_vc_http::credential_router(&endpoint, bearer))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES));
    if let Some(manager) = &status_list {
        router = router.merge(komainu_vc_http::status_list_router(manager));
    }
    Ok(CredentialIssuer {
        router,
        issuance_store,
        offer_store,
    })
}
