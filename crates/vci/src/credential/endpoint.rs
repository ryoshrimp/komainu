//! The Credential Endpoint (OID4VCI 1.0 section 8).
#![allow(clippy::result_large_err)] // private helpers whose `Err` is the HTTP answer itself

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use komainu_jose::VerifyingKey;
use komainu_jose::jwe::{self, DecryptOptions, EncryptOptions};
use komainu_jose::x509::TrustAnchors;
use komainu_resource_server::{
    Authenticated, BearerLayer, BearerRejection, Clock, SystemClock, VerifiedToken,
};
use komainu_sd_jwt::vc::SdJwtVcBuilder;
use serde_json::{Map, Value};
use time::OffsetDateTime;

use super::data::CredentialDataSource;
use super::data::{
    CredentialData, CredentialDataError, CredentialDataRequest, CredentialIssuance, Pending,
};
use super::issuance_time::IssuanceTime;
use super::notification::NotificationHandler;
use super::request::{self, ErrorCode, MAX_BODY_BYTES, Proofs, ResponseEncryptionParams, Selector};
use super::signer::CredentialSigner;
use super::store::{IdHash, IssuanceStore, IssuedCredentials, PendingIssuance};
use crate::configuration::CredentialSigningAlg;
use crate::encryption::{RequestEncryption, ResponseEncryption, response_encryption};
use crate::error::CredentialEndpointError;
use crate::metadata::CredentialIssuerMetadata;
use crate::nonce::NonceIssuer;
use crate::proof::{ProofContext, ProofVerifier, VerifiedProof};

#[cfg(feature = "status-list")]
pub(super) type StatusContext = komainu_status_list::EntryContext;
#[cfg(not(feature = "status-list"))]
pub(super) type StatusContext = std::convert::Infallible;

const JSON_CONTENT_TYPE: &str = "application/json;charset=UTF-8";
const JWT_CONTENT_TYPE: &str = "application/jwt";
/// The longest `Pending::reference`.
const MAX_REFERENCE_BYTES: usize = 1024;
/// The default of `transaction_ttl` and `notification_ttl`.
const DEFAULT_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// The longest `transaction_ttl` and `notification_ttl` that is used (a longer one is cut to this).
const MAX_TTL_SECS: u64 = 365 * 24 * 60 * 60;

/// What the endpoint copies from a credential configuration.
pub(super) struct Configuration {
    pub(super) kind: Kind,
    pub(super) scope: Option<String>,
    pub(super) key_binding: bool,
    /// Accepts the `attestation` proof type.
    key_attestation: bool,
}

pub(super) enum Kind {
    SdJwtVc {
        vct: String,
    },
    #[cfg(feature = "mso-mdoc")]
    MsoMdoc {
        doctype: String,
    },
}

pub(super) struct Inner {
    path: String,
    deferred_path: Option<String>,
    notification_path: Option<String>,
    credential_issuer: String,
    batch_size: usize,
    pub(super) configurations: HashMap<String, Configuration>,
    proofs: ProofVerifier,
    signer: Arc<dyn CredentialSigner>,
    #[cfg(feature = "mso-mdoc")]
    mdoc_signer: Option<Arc<dyn super::signer::MdocSigner>>,
    #[cfg(feature = "mso-mdoc")]
    mdoc_validity: time::Duration,
    issuance_time: IssuanceTime,
    pub(super) data: Arc<dyn CredentialDataSource>,
    pub(super) clock: Arc<dyn Clock>,
    /// Set when the metadata declares the Deferred Credential or the Notification Endpoint.
    pub(super) store: Option<Arc<dyn IssuanceStore>>,
    /// The metadata declares the Deferred Credential Endpoint.
    deferred: bool,
    /// `transaction_ttl` in whole seconds.
    transaction_ttl_secs: i64,
    /// Set when the metadata declares the Notification Endpoint.
    pub(super) notifications: Option<Arc<dyn NotificationHandler>>,
    /// `notification_ttl` in whole seconds.
    notification_ttl_secs: i64,
    request_encryption: Option<RequestEncryption>,
    pub(super) response_encryption: Option<ResponseEncryption>,
    #[cfg(feature = "status-list")]
    pub(super) status_list: Option<komainu_status_list::StatusListManager>,
    #[cfg(feature = "status-list")]
    key_attestation_status: Option<Arc<komainu_status_list::StatusListChecker>>,
}

/// The Credential Endpoint (OID4VCI 1.0 section 8) for `dc+sd-jwt` and, with the feature
/// `mso-mdoc`, `mso_mdoc`, and the Deferred Credential Endpoint (section 9) when the metadata
/// declares it.
///
/// A [`CredentialDataSource`] answering [`CredentialIssuance::Pending`] makes the Credential
/// Endpoint reply `202` with a `transaction_id`; the wallet then polls `POST` at the path of
/// `deferred_credential_endpoint`, which [`router`](Self::router) serves too (an
/// [`IssuanceStore`] is required).
///
/// [`router`](Self::router) serves `POST` at the path of the metadata's `credential_endpoint`,
/// behind a [`BearerLayer`]. The request is checked in this order, and the first failure is the
/// answer: the access token (401), `Content-Type`, body size, JSON object, response encryption,
/// the identifier or configuration id, the authorization of the configuration, the proofs, then
/// the [`CredentialDataSource`] is called once, and every Credential is built and signed.
///
/// Every answer except 401 has `Cache-Control: no-store`. A 400 has the body
/// `{"error":"<code>"}` only. A failure of the data source or the signer is a 500 with no body,
/// and only the `Display` of the error is logged.
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
#[derive(Clone)]
pub struct CredentialEndpoint {
    inner: Arc<Inner>,
}

impl CredentialEndpoint {
    /// Starts a builder. `nonces` must be the issuer of the Nonce Endpoint (or share its key).
    pub fn builder(
        metadata: &CredentialIssuerMetadata,
        nonces: NonceIssuer,
        signer: Arc<dyn CredentialSigner>,
        data: Arc<dyn CredentialDataSource>,
    ) -> CredentialEndpointBuilder {
        CredentialEndpointBuilder {
            metadata: metadata.clone(),
            proofs: ProofVerifier::new(metadata, nonces),
            signer,
            #[cfg(feature = "mso-mdoc")]
            mdoc_signer: None,
            #[cfg(feature = "mso-mdoc")]
            mdoc_validity: time::Duration::days(365),
            issuance_time: IssuanceTime::default(),
            data,
            clock: Arc::new(SystemClock),
            leeway: None,
            issuance_store: None,
            transaction_ttl: DEFAULT_TTL,
            notification_handler: None,
            notification_ttl: DEFAULT_TTL,
            #[cfg(feature = "status-list")]
            status_list: None,
            #[cfg(feature = "status-list")]
            key_attestation_status: None,
            key_attestation_anchors: None,
        }
    }

    /// A router answering `POST` at the path of `metadata.credential_endpoint()`, and at the paths
    /// of `metadata.deferred_credential_endpoint()` and `metadata.notification_endpoint()` when
    /// the metadata declares them, behind `bearer` (which checks the access token). Other methods
    /// get 405.
    pub fn router<S>(&self, bearer: BearerLayer) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        let inner = Arc::clone(&self.inner);
        let mut router = Router::new().route(
            &self.inner.path,
            post(move |auth: Authenticated, headers: HeaderMap, body: Body| {
                let inner = Arc::clone(&inner);
                async move { inner.handle(auth, headers, body).await }
            }),
        );
        if let Some(path) = &self.inner.deferred_path {
            let inner = Arc::clone(&self.inner);
            router = router.route(
                path,
                post(move |auth: Authenticated, headers: HeaderMap, body: Body| {
                    let inner = Arc::clone(&inner);
                    async move { inner.handle_deferred(auth, headers, body).await }
                }),
            );
        }
        if let Some(path) = &self.inner.notification_path {
            let inner = Arc::clone(&self.inner);
            router = router.route(
                path,
                post(move |auth: Authenticated, headers: HeaderMap, body: Body| {
                    let inner = Arc::clone(&inner);
                    async move { inner.handle_notification(auth, headers, body).await }
                }),
            );
        }
        router.route_layer(bearer)
    }
}

/// A builder of [`CredentialEndpoint`].
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
#[must_use]
pub struct CredentialEndpointBuilder {
    metadata: CredentialIssuerMetadata,
    proofs: ProofVerifier,
    signer: Arc<dyn CredentialSigner>,
    #[cfg(feature = "mso-mdoc")]
    mdoc_signer: Option<Arc<dyn super::signer::MdocSigner>>,
    #[cfg(feature = "mso-mdoc")]
    mdoc_validity: time::Duration,
    issuance_time: IssuanceTime,
    data: Arc<dyn CredentialDataSource>,
    clock: Arc<dyn Clock>,
    leeway: Option<Duration>,
    issuance_store: Option<Arc<dyn IssuanceStore>>,
    transaction_ttl: Duration,
    notification_handler: Option<Arc<dyn NotificationHandler>>,
    notification_ttl: Duration,
    #[cfg(feature = "status-list")]
    status_list: Option<komainu_status_list::StatusListManager>,
    #[cfg(feature = "status-list")]
    key_attestation_status: Option<Arc<komainu_status_list::StatusListChecker>>,
    key_attestation_anchors: Option<TrustAnchors>,
}

impl CredentialEndpointBuilder {
    /// The time source. Default [`SystemClock`].
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Passed to [`ProofVerifier::iat_leeway`].
    pub fn iat_leeway(mut self, leeway: Duration) -> Self {
        self.leeway = Some(leeway);
        self
    }

    /// The trust anchors of the signers of Key Attestations (OID4VCI 1.0 Appendix D), shared by
    /// all configurations. Passed to [`ProofVerifier::key_attestation_trust`]. Required when a
    /// configuration uses key attestations.
    pub fn key_attestation_trust(mut self, anchors: TrustAnchors) -> Self {
        self.key_attestation_anchors = Some(anchors);
        self
    }

    /// Checks the `status` of Key Attestations against their Status List. The Status List Token
    /// is verified with the anchors of
    /// [`key_attestation_trust`](Self::key_attestation_trust). Without a checker, a Key
    /// Attestation that has a `status` is an `invalid_proof`; a failure to fetch or verify the
    /// list is a 503.
    #[cfg(feature = "status-list")]
    #[cfg_attr(docsrs, doc(cfg(feature = "status-list")))]
    pub fn key_attestation_status(
        mut self,
        checker: Arc<komainu_status_list::StatusListChecker>,
    ) -> Self {
        self.key_attestation_status = Some(checker);
        self
    }

    /// Where transactions and notification ids are kept. Required when the metadata declares
    /// the Deferred Credential Endpoint or the Notification Endpoint, and an error otherwise.
    pub fn issuance_store(mut self, store: Arc<dyn IssuanceStore>) -> Self {
        self.issuance_store = Some(store);
        self
    }

    /// How long a `transaction_id` is valid, counted from the first 202. Default 24 hours.
    /// Rounded up to whole seconds (at least 1) and cut to 365 days.
    pub fn transaction_ttl(mut self, ttl: Duration) -> Self {
        self.transaction_ttl = ttl;
        self
    }

    /// Receives the notifications of the Notification Endpoint. Required when the metadata
    /// declares it, and an error otherwise. With it, every 200 of the Credential and the Deferred
    /// Credential Endpoint carries a `notification_id`.
    pub fn notification_handler(mut self, handler: Arc<dyn NotificationHandler>) -> Self {
        self.notification_handler = Some(handler);
        self
    }

    /// How long a `notification_id` is valid, counted from the 200. Default 24 hours.
    /// Rounded up to whole seconds (at least 1) and cut to 365 days.
    pub fn notification_ttl(mut self, ttl: Duration) -> Self {
        self.notification_ttl = ttl;
        self
    }

    /// Gives every Credential a Token Status List entry (draft-ietf-oauth-status-list-21):
    /// one index per Credential of a batch, written as `status.status_list`, with the context
    /// recorded so the Credential can be revoked later with `StatusListManager::set_status`.
    ///
    /// The context is the `sub` and the client of the access token, the configuration id and the
    /// `credential_identifier`. Data that sets [`CredentialData::status`] itself is a 500, and so
    /// is a failure of the manager (only the `Display` of the error is logged). An entry
    /// allocated before a later failure stays VALID and unused.
    #[cfg(feature = "status-list")]
    #[cfg_attr(docsrs, doc(cfg(feature = "status-list")))]
    pub fn status_list(mut self, manager: komainu_status_list::StatusListManager) -> Self {
        self.status_list = Some(manager);
        self
    }

    /// The signer of the `issuerAuth` of `mso_mdoc` Credentials. Needed by every `mso_mdoc`
    /// configuration, and not used for `dc+sd-jwt`.
    #[cfg(feature = "mso-mdoc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "mso-mdoc")))]
    pub fn mdoc_signer(mut self, signer: Arc<dyn super::signer::MdocSigner>) -> Self {
        self.mdoc_signer = Some(signer);
        self
    }

    /// How long an mdoc is valid when the data has no `expires_at`: `validUntil` is
    /// `validFrom` plus this, clipped to the `notAfter` of the signing certificate. Default 365
    /// days. A value that is not positive makes `build` fail.
    #[cfg(feature = "mso-mdoc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "mso-mdoc")))]
    pub fn mdoc_validity(mut self, validity: time::Duration) -> Self {
        self.mdoc_validity = validity;
        self
    }

    /// How the times of a Credential (`iat`, `nbf`, `exp`, and the validity of an mdoc) are
    /// chosen (OpenID4VCI 1.0 section 15.4.1). Default: [`IssuanceTime::default`], a random
    /// move back of up to 24 hours for each Credential. Use [`IssuanceTime::Exact`] for the
    /// time of the request. A `window` or `unit` outside 1 second to 7 days makes `build` fail.
    pub fn issuance_time(mut self, time: IssuanceTime) -> Self {
        self.issuance_time = time;
        self
    }

    /// Checks every configuration and builds the endpoint.
    ///
    /// # Errors
    ///
    /// The first error in the order of the configurations:
    /// [`CredentialEndpointError::UnsupportedFormat`] for an `mso_mdoc` configuration without
    /// the feature `mso-mdoc`, and
    /// [`CredentialEndpointError::SigningAlgorithmNotSupported`] when a configuration lists
    /// `credential_signing_alg_values_supported` without the signer's algorithm (for
    /// `mso_mdoc`, without -7 or -9, checked after `MdocKeyBindingRequired`).
    ///
    /// With the feature `mso-mdoc`, an `mso_mdoc` configuration also fails with
    /// `MdocSignerMissing` (no [`mdoc_signer`](Self::mdoc_signer)), `MdocKeyBindingRequired`
    /// (no key binding) or `MdocProofAlgorithmNotSupported` (a proof algorithm other than
    /// `ES256`), in this order, and a non-positive [`mdoc_validity`](Self::mdoc_validity) with
    /// `InvalidMdocValidity` before any of them. An [`issuance_time`](Self::issuance_time) out of
    /// range fails with `InvalidIssuanceTime` right after `InvalidMdocValidity` (first without
    /// the feature `mso-mdoc`).
    ///
    /// A configuration that uses key attestations fails with
    /// [`CredentialEndpointError::KeyAttestationTrustMissing`] when
    /// [`key_attestation_trust`](Self::key_attestation_trust) was not called (checked after the
    /// errors above, for the first such configuration).
    ///
    /// Then, in this order: [`CredentialEndpointError::MissingIssuanceStore`] when the metadata declares the
    /// Deferred Credential or the Notification Endpoint and there is no `issuance_store`, and
    /// [`CredentialEndpointError::UnusedIssuanceStore`] when there is one and the metadata
    /// declares neither. Then [`CredentialEndpointError::MissingNotificationHandler`] when the
    /// metadata declares the Notification Endpoint and there is no `notification_handler`, and
    /// [`CredentialEndpointError::UnusedNotificationHandler`] when there is one and the metadata
    /// does not declare it.
    pub fn build(self) -> Result<CredentialEndpoint, CredentialEndpointError> {
        #[cfg(feature = "mso-mdoc")]
        if !self.mdoc_validity.is_positive() {
            return Err(CredentialEndpointError::InvalidMdocValidity);
        }
        if !self.issuance_time.is_valid() {
            return Err(CredentialEndpointError::InvalidIssuanceTime);
        }
        let algorithm = CredentialSigningAlg::jose(self.signer.algorithm());
        let mut configurations = HashMap::new();
        let mut trust_missing = None;
        for (id, configuration) in self.metadata.configurations() {
            let key_attestation = configuration.key_attestation_requirement().is_some();
            if key_attestation && trust_missing.is_none() {
                trust_missing = Some(id.to_owned());
            }
            let kind = if let Some(vct) = configuration.vct() {
                if configuration
                    .signing_algs()
                    .is_some_and(|algs| !algs.contains(&algorithm))
                {
                    return Err(CredentialEndpointError::SigningAlgorithmNotSupported(
                        id.to_owned(),
                    ));
                }
                Kind::SdJwtVc {
                    vct: vct.to_owned(),
                }
            } else {
                #[cfg(feature = "mso-mdoc")]
                {
                    self.check_mdoc(id, configuration)?;
                    Kind::MsoMdoc {
                        doctype: configuration.doctype().unwrap_or_default().to_owned(),
                    }
                }
                #[cfg(not(feature = "mso-mdoc"))]
                return Err(CredentialEndpointError::UnsupportedFormat(id.to_owned()));
            };
            configurations.insert(
                id.to_owned(),
                Configuration {
                    kind,
                    scope: configuration.scope_value().map(str::to_owned),
                    key_binding: configuration.proof_signing_algs().is_some(),
                    key_attestation,
                },
            );
        }
        if let Some(id) = trust_missing
            && self.key_attestation_anchors.is_none()
        {
            return Err(CredentialEndpointError::KeyAttestationTrustMissing(id));
        }
        let deferred = self.metadata.deferred_credential_endpoint().is_some();
        let needs_store = deferred || self.metadata.notification_endpoint().is_some();
        match (needs_store, self.issuance_store.is_some()) {
            (true, false) => return Err(CredentialEndpointError::MissingIssuanceStore),
            (false, true) => return Err(CredentialEndpointError::UnusedIssuanceStore),
            _ => {}
        }
        let notification = self.metadata.notification_endpoint().is_some();
        match (notification, self.notification_handler.is_some()) {
            (true, false) => return Err(CredentialEndpointError::MissingNotificationHandler),
            (false, true) => return Err(CredentialEndpointError::UnusedNotificationHandler),
            _ => {}
        }
        let mut proofs = self.proofs;
        if let Some(anchors) = self.key_attestation_anchors {
            proofs = proofs.key_attestation_trust(anchors);
        }
        if let Some(leeway) = self.leeway {
            proofs = proofs.iat_leeway(leeway);
        }
        let batch_size = self.metadata.batch_size().map_or(1, |n| n as usize);
        Ok(CredentialEndpoint {
            inner: Arc::new(Inner {
                path: self.metadata.credential_endpoint().path().to_owned(),
                deferred_path: self
                    .metadata
                    .deferred_credential_endpoint()
                    .map(|url| url.path().to_owned()),
                notification_path: self
                    .metadata
                    .notification_endpoint()
                    .map(|url| url.path().to_owned()),
                credential_issuer: self.metadata.credential_issuer().to_owned(),
                batch_size,
                configurations,
                proofs,
                signer: self.signer,
                #[cfg(feature = "mso-mdoc")]
                mdoc_signer: self.mdoc_signer,
                #[cfg(feature = "mso-mdoc")]
                mdoc_validity: self.mdoc_validity,
                issuance_time: self.issuance_time,
                data: self.data,
                clock: self.clock,
                store: self.issuance_store,
                deferred,
                transaction_ttl_secs: ttl_secs(self.transaction_ttl),
                notifications: self.notification_handler,
                notification_ttl_secs: ttl_secs(self.notification_ttl),
                request_encryption: self.metadata.credential_request_encryption().cloned(),
                response_encryption: self.metadata.credential_response_encryption().cloned(),
                #[cfg(feature = "status-list")]
                status_list: self.status_list,
                #[cfg(feature = "status-list")]
                key_attestation_status: self.key_attestation_status,
            }),
        })
    }
}

#[cfg(feature = "mso-mdoc")]
impl CredentialEndpointBuilder {
    /// The checks of an `mso_mdoc` configuration (F-16).
    fn check_mdoc(
        &self,
        id: &str,
        configuration: &crate::CredentialConfiguration,
    ) -> Result<(), CredentialEndpointError> {
        if self.mdoc_signer.is_none() {
            return Err(CredentialEndpointError::MdocSignerMissing(id.to_owned()));
        }
        let Some(proof_algs) = configuration.proof_signing_algs() else {
            return Err(CredentialEndpointError::MdocKeyBindingRequired(
                id.to_owned(),
            ));
        };
        // ESP256 (-9, RFC 9864) is accepted; the `alg` of the issuerAuth stays ES256 (-7).
        if configuration.signing_algs().is_some_and(|algs| {
            !algs.contains(&CredentialSigningAlg::cose(-7))
                && !algs.contains(&CredentialSigningAlg::cose(-9))
        }) {
            return Err(CredentialEndpointError::SigningAlgorithmNotSupported(
                id.to_owned(),
            ));
        }
        if proof_algs.iter().any(|alg| alg != "ES256") {
            return Err(CredentialEndpointError::MdocProofAlgorithmNotSupported(
                id.to_owned(),
            ));
        }
        Ok(())
    }
}

/// A `ttl` in whole seconds: rounded up, at least 1, at most 365 days.
fn ttl_secs(ttl: Duration) -> i64 {
    let secs = ttl
        .as_secs()
        .saturating_add(u64::from(ttl.subsec_nanos() > 0))
        .clamp(1, MAX_TTL_SECS);
    i64::try_from(secs).unwrap_or(i64::MAX)
}

/// A signed Credential and the `status` claim that was put into it.
pub(super) struct Issued {
    pub(super) credential: String,
    pub(super) status: Option<Map<String, Value>>,
}

impl Inner {
    async fn handle(&self, auth: Authenticated, headers: HeaderMap, body: Body) -> Response {
        no_store(self.serve(&auth, &headers, body).await)
    }

    async fn serve(
        &self,
        auth: &Authenticated,
        headers: &HeaderMap,
        body: Body,
    ) -> Result<Response, Response> {
        let (bytes, encrypted) = self.read_request(headers, body).await?;
        let request = request::parse(&bytes).map_err(error)?;
        let response_encryption = response_encryption(
            request.response_encryption,
            self.response_encryption.as_ref(),
            encrypted,
        )
        .map_err(error)?;
        let token = auth.token();

        let (configuration_id, identifier) = self
            .select(auth, &request.selector)
            .map_err(IntoResponse::into_response)?;
        let configuration = &self.configurations[configuration_id];

        let now = self.now();
        let proofs = self
            .verify_proofs(configuration, configuration_id, &request.proofs, token, now)
            .await?;

        let data_request =
            CredentialDataRequest::new(configuration_id, identifier, token).proofs(&proofs);
        let data = match self.data.credential_data(&data_request).await {
            Ok(CredentialIssuance::Ready(data)) => data,
            Ok(CredentialIssuance::Pending(pending)) => {
                return self
                    .defer(
                        token,
                        configuration_id,
                        identifier,
                        &proofs,
                        &pending,
                        now,
                        response_encryption.as_ref(),
                    )
                    .await;
            }
            Err(CredentialDataError::Denied) => return Err(error("credential_request_denied")),
            Err(e @ CredentialDataError::Unavailable(_)) => return Err(internal(&e)),
        };

        check_data(configuration, &data)?;

        let context = self.status_context(
            &data,
            token.subject.as_deref(),
            &token.client_id,
            configuration_id,
            identifier,
            now,
        )?;
        let keys: Vec<&VerifyingKey> = proofs.iter().flat_map(VerifiedProof::keys).collect();
        let credentials = self
            .issue_all(configuration, &data, &keys, now, context.as_ref())
            .await?;
        self.ok(
            credentials,
            configuration_id,
            identifier,
            &token.client_id,
            token.subject.as_deref(),
            now,
            response_encryption.as_ref(),
        )
        .await
    }

    /// Steps 1 and 2 of the processing order: the body of the request as plaintext JSON, and
    /// whether it was a JWE (`application/jwt`).
    ///
    /// Shared with the Deferred Credential Endpoint.
    pub(super) async fn read_request(
        &self,
        headers: &HeaderMap,
        body: Body,
    ) -> Result<(Vec<u8>, bool), Response> {
        const INVALID: ErrorCode = "invalid_encryption_parameters";
        let encrypted = if request::is_json(headers) {
            if self.request_encryption.as_ref().is_some_and(|e| e.required) {
                return Err(error(INVALID));
            }
            false
        } else if request::is_jwt(headers) && self.request_encryption.is_some() {
            true
        } else {
            return Err(error("invalid_credential_request"));
        };
        let bytes = axum::body::to_bytes(body, MAX_BODY_BYTES)
            .await
            .map_err(|_| error("invalid_credential_request"))?;
        let Some(settings) = self.request_encryption.as_ref().filter(|_| encrypted) else {
            return Ok((bytes.to_vec(), false));
        };
        let jwe = std::str::from_utf8(&bytes).map_err(|_| error(INVALID))?;
        let header = jwe::peek_header(jwe).map_err(|_| error(INVALID))?;
        if header.kid.is_none()
            || !settings.enc_values.contains(&header.enc)
            || header
                .zip
                .is_some_and(|z| !settings.zip_values.contains(&z))
        {
            return Err(error(INVALID));
        }
        let keys = settings.keys.keys().await.map_err(|e| internal(&e))?;
        let options = DecryptOptions::new(&settings.enc_values)
            .allowed_zip(&settings.zip_values)
            .max_plaintext_len(MAX_BODY_BYTES);
        let decrypted =
            jwe::decrypt_with_any_options(jwe, &keys, &options).map_err(|_| error(INVALID))?;
        Ok((decrypted.plaintext.to_vec(), true))
    }

    /// The 200: the Credentials, and a `notification_id` when the Notification Endpoint is on.
    ///
    /// A failure of the store is a 500 and the signed Credentials are dropped.
    #[allow(clippy::too_many_arguments)] // the encryption is one more fact of the same answer
    pub(super) async fn ok(
        &self,
        issued: Vec<Issued>,
        configuration_id: &str,
        identifier: Option<&str>,
        client_id: &str,
        subject: Option<&str>,
        now: OffsetDateTime,
        encryption: Option<&ResponseEncryptionParams>,
    ) -> Result<Response, Response> {
        let mut notification_id = None;
        if let (Some(_), Some(store)) = (&self.notifications, &self.store) {
            let (id, hash) = IdHash::new_id()
                .ok_or_else(|| internal(&"the OS random number generator failed"))?;
            let record = IssuedCredentials::new(
                configuration_id.to_owned(),
                identifier.map(str::to_owned),
                client_id.to_owned(),
                subject.map(str::to_owned),
                now,
                issued.iter().map(|i| i.status.clone()).collect(),
                now + time::Duration::seconds(self.notification_ttl_secs),
            );
            store
                .put_notification(&hash, &record, now)
                .await
                .map_err(|e| internal(&e))?;
            notification_id = Some(id);
        }
        let credentials = issued.into_iter().map(|i| i.credential).collect();
        answer(
            StatusCode::OK,
            credentials_body(credentials, notification_id.as_deref()),
            encryption,
        )
    }

    /// The time of the request in whole seconds.
    pub(super) fn now(&self) -> OffsetDateTime {
        let now = self.clock.now();
        now.replace_nanosecond(0).unwrap_or(now)
    }

    /// A `Pending` answer: keeps the transaction and answers 202.
    #[allow(clippy::too_many_arguments)] // the encryption is one more fact of the same answer
    async fn defer(
        &self,
        token: &VerifiedToken,
        configuration_id: &str,
        identifier: Option<&str>,
        proofs: &[VerifiedProof],
        pending: &Pending,
        now: OffsetDateTime,
        encryption: Option<&ResponseEncryptionParams>,
    ) -> Result<Response, Response> {
        let store = match &self.store {
            Some(store) if self.deferred => store,
            _ => {
                return Err(internal(
                    &"CredentialDataSource returned Pending without the Deferred Credential Endpoint",
                ));
            }
        };
        if pending
            .reference
            .as_ref()
            .is_some_and(|r| r.len() > MAX_REFERENCE_BYTES)
        {
            return Err(internal(&"Pending reference is longer than 1024 bytes"));
        }
        let mut holder_keys = Vec::new();
        for key in proofs.iter().flat_map(VerifiedProof::keys) {
            let jwk = key.to_jwk();
            if jwk.is_empty() {
                return Err(internal(&"a holder key cannot be written as a JWK"));
            }
            holder_keys.push(jwk);
        }
        let (id, hash) =
            IdHash::new_id().ok_or_else(|| internal(&"the OS random number generator failed"))?;
        let record = PendingIssuance::new(
            configuration_id.to_owned(),
            identifier.map(str::to_owned),
            token.client_id.clone(),
            token.subject.clone(),
            holder_keys,
            pending.reference.clone(),
            now + time::Duration::seconds(self.transaction_ttl_secs),
        );
        store
            .put_transaction(&hash, &record, now)
            .await
            .map_err(|e| internal(&e))?;
        pending_response(&id, pending.interval_secs(), encryption)
    }

    /// Step 6: the configuration id (and the identifier, if the request used one).
    ///
    /// `Err` is the answer, or (for a `scope` configuration) the 403 of `require_scopes`.
    pub(super) fn select<'a>(
        &'a self,
        auth: &Authenticated,
        selector: &'a Selector,
    ) -> Result<(&'a str, Option<&'a str>), Rejected> {
        let token = auth.token();
        match selector {
            Selector::Identifier(identifier) => {
                let id = token
                    .authorization_details
                    .iter()
                    .filter(|d| d.get("type").and_then(Value::as_str) == Some("openid_credential"))
                    .find_map(|d| {
                        let id = d.get("credential_configuration_id")?.as_str()?;
                        let identifiers = d.get("credential_identifiers")?.as_array()?;
                        identifiers.iter().all(Value::is_string).then_some(())?;
                        identifiers
                            .iter()
                            .any(|i| i.as_str() == Some(identifier))
                            .then_some(id)
                    })
                    .and_then(|id| self.configurations.get_key_value(id))
                    .ok_or(Rejected::Code("unknown_credential_identifier"))?
                    .0;
                Ok((id.as_str(), Some(identifier.as_str())))
            }
            Selector::Configuration(id) => {
                let Some((key, configuration)) = self.configurations.get_key_value(id.as_str())
                else {
                    return Err(Rejected::Code("unknown_credential_configuration"));
                };
                let allowed_by_details = token.authorization_details.iter().any(|d| {
                    d.get("type").and_then(Value::as_str) == Some("openid_credential")
                        && d.get("credential_configuration_id").and_then(Value::as_str)
                            == Some(id.as_str())
                });
                if allowed_by_details {
                    return Err(Rejected::Code("invalid_credential_request"));
                }
                let Some(scope) = &configuration.scope else {
                    return Err(Rejected::Code("invalid_credential_request"));
                };
                auth.require_scopes(&[scope]).map_err(Rejected::Scope)?;
                Ok((key.as_str(), None))
            }
        }
    }

    /// Step 7: the verified proofs. Empty without key binding.
    ///
    /// The keys of all proofs together are at most `batch_size` and have no duplicate.
    async fn verify_proofs(
        &self,
        configuration: &Configuration,
        configuration_id: &str,
        proofs: &Option<Value>,
        token: &VerifiedToken,
        now: OffsetDateTime,
    ) -> Result<Vec<VerifiedProof>, Response> {
        let proofs = match (configuration.key_binding, proofs) {
            (true, None) => return Err(error("invalid_proof")),
            (false, Some(_)) => return Err(error("invalid_credential_request")),
            (false, None) => return Ok(Vec::new()),
            (true, Some(proofs)) => proofs,
        };
        let verified = match request::proofs(proofs, self.batch_size).map_err(error)? {
            Proofs::Jwt(jwts) => {
                let context = ProofContext::client(&token.client_id);
                let mut verified = Vec::with_capacity(jwts.len());
                for jwt in jwts {
                    verified.push(
                        self.proofs
                            .verify(configuration_id, jwt, &context, now)
                            .map_err(|e| error(e.error_code()))?,
                    );
                }
                verified
            }
            Proofs::Attestation(jwt) => {
                if !configuration.key_attestation {
                    return Err(error("invalid_credential_request"));
                }
                vec![
                    self.proofs
                        .verify_attestation(configuration_id, jwt, now)
                        .map_err(|e| error(e.error_code()))?,
                ]
            }
        };
        let thumbprints: Vec<_> = verified
            .iter()
            .flat_map(VerifiedProof::keys)
            .map(VerifyingKey::jwk_thumbprint)
            .collect();
        if thumbprints.len() > self.batch_size
            || thumbprints
                .iter()
                .enumerate()
                .any(|(i, t)| thumbprints[..i].contains(t))
        {
            return Err(error("invalid_proof"));
        }
        for attestation in verified.iter().filter_map(VerifiedProof::key_attestation) {
            if let Some(status) = attestation.status() {
                self.check_attestation_status(status, now).await?;
            }
        }
        Ok(verified)
    }

    /// The `status` of a Key Attestation: VALID passes, any other value is an `invalid_proof`,
    /// and a list that cannot be fetched or verified is a 503.
    #[cfg(feature = "status-list")]
    async fn check_attestation_status(
        &self,
        status: &crate::key_attestation::AttestationStatus,
        now: OffsetDateTime,
    ) -> Result<(), Response> {
        use komainu_status_list::{CheckError, Status, StatusListRef};

        let (Some(checker), Some(anchors)) = (
            &self.key_attestation_status,
            self.proofs.key_attestation_anchors(),
        ) else {
            tracing::warn!(
                reason = "key_attestation_status_unchecked",
                "key attestation rejected"
            );
            return Err(error("invalid_proof"));
        };
        let reference =
            StatusListRef::new(status.idx(), status.uri()).ok_or_else(|| error("invalid_proof"))?;
        match checker
            .check("key_attestation", &reference, anchors, now)
            .await
        {
            Ok(Status::VALID) => Ok(()),
            Ok(_) | Err(CheckError::IndexOutOfRange) => Err(error("invalid_proof")),
            Err(e) => {
                tracing::warn!(uri = status.uri(), reason = %e, "key attestation status list unavailable");
                Err(StatusCode::SERVICE_UNAVAILABLE.into_response())
            }
        }
    }

    /// Without the `status-list` feature there is no checker, so a `status` cannot be checked.
    #[cfg(not(feature = "status-list"))]
    #[expect(clippy::unused_async)]
    async fn check_attestation_status(
        &self,
        _status: &crate::key_attestation::AttestationStatus,
        _now: OffsetDateTime,
    ) -> Result<(), Response> {
        tracing::warn!(
            reason = "key_attestation_status_unchecked",
            "key attestation rejected"
        );
        Err(error("invalid_proof"))
    }

    /// The `status` check and the Status List context shared by the Credential and the Deferred
    /// Credential Endpoint. `None` without a status list.
    ///
    /// `issued_at` is the time of the request. The times in the Credential can be earlier
    /// ([`IssuanceTime`]).
    #[cfg(feature = "status-list")]
    pub(super) fn status_context(
        &self,
        data: &CredentialData,
        subject: Option<&str>,
        client_id: &str,
        configuration_id: &str,
        identifier: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<Option<StatusContext>, Response> {
        match &self.status_list {
            Some(_) if data.status.is_some() => Err(internal(
                &"CredentialData::status conflicts with the status list",
            )),
            Some(_) => Ok(Some(komainu_status_list::EntryContext {
                subject: subject.map(str::to_owned),
                client_id: client_id.to_owned(),
                credential_configuration_id: configuration_id.to_owned(),
                credential_identifier: identifier.map(str::to_owned),
                issued_at: now,
            })),
            None => Ok(None),
        }
    }

    /// Without the `status-list` feature there is no context.
    #[cfg(not(feature = "status-list"))]
    #[allow(clippy::unused_self)]
    pub(super) fn status_context(
        &self,
        _data: &CredentialData,
        _subject: Option<&str>,
        _client_id: &str,
        _configuration_id: &str,
        _identifier: Option<&str>,
        _now: OffsetDateTime,
    ) -> Result<Option<StatusContext>, Response> {
        Ok(None)
    }

    /// Step 9: one Credential per key (one without key binding).
    pub(super) async fn issue_all(
        &self,
        configuration: &Configuration,
        data: &CredentialData,
        keys: &[&VerifyingKey],
        now: OffsetDateTime,
        context: Option<&StatusContext>,
    ) -> Result<Vec<Issued>, Response> {
        // Draw every offset before anything is signed or a status index is allocated.
        let mut offsets = (0..keys.len().max(1))
            .map(|_| self.issuance_time.offset(now))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| internal(&"the OS random number generator failed"))?;
        if matches!(configuration.kind, Kind::SdJwtVc { .. })
            && let Some(not_before) = self.signer.not_before().await.map_err(|e| internal(&e))?
        {
            let room = (now - not_before).max(time::Duration::ZERO);
            for offset in &mut offsets {
                *offset = (*offset).min(room);
            }
        }
        let mut credentials = Vec::new();
        if keys.is_empty() {
            credentials.push(
                self.issue(configuration, data, None, now, offsets[0], context)
                    .await?,
            );
        } else {
            for (key, offset) in keys.iter().zip(offsets) {
                credentials.push(
                    self.issue(configuration, data, Some(key), now, offset, context)
                        .await?,
                );
            }
        }
        Ok(credentials)
    }

    /// Step 9 for one key: builds, signs and returns the compact SD-JWT VC, or the base64url
    /// IssuerSigned of an mdoc.
    async fn issue(
        &self,
        configuration: &Configuration,
        data: &CredentialData,
        key: Option<&VerifyingKey>,
        now: OffsetDateTime,
        offset: time::Duration,
        context: Option<&StatusContext>,
    ) -> Result<Issued, Response> {
        let vct = match &configuration.kind {
            Kind::SdJwtVc { vct } => vct,
            #[cfg(feature = "mso-mdoc")]
            Kind::MsoMdoc { doctype } => {
                return self
                    .issue_mdoc(doctype, data, key, now, offset, context)
                    .await;
            }
        };
        let mut builder = SdJwtVcBuilder::new(vct.as_str(), Value::Object(data.claims.clone()))
            .issuer(self.credential_issuer.as_str())
            .issued_at(now - offset);
        if let Some(key) = key {
            builder = builder.holder_key(key);
        }
        if let Some(sub) = &data.subject {
            builder = builder.subject(sub.as_str());
        }
        if let Some(at) = data.expires_at {
            builder = builder.expires_at(at - offset);
        }
        if let Some(at) = data.not_before {
            builder = builder.not_before(at - offset);
        }
        #[cfg_attr(not(feature = "status-list"), allow(unused_mut))]
        let mut status = data.status.clone();
        if let Some(status) = &status {
            builder = builder.status(status.clone());
        }
        #[cfg(feature = "status-list")]
        if let (Some(manager), Some(context)) = (&self.status_list, context) {
            let reference = manager
                .allocate(context.clone())
                .await
                .map_err(|e| internal(&e))?;
            let reference = reference.to_json();
            builder = builder.status(reference.clone());
            status = Some(reference);
        }
        #[cfg(not(feature = "status-list"))]
        let _ = context;
        for pointer in &data.disclosable {
            builder = builder.disclosable(pointer.as_str());
        }
        let unsigned = builder.build().map_err(|e| internal(&e))?;
        let jws = self
            .signer
            .sign(unsigned.payload())
            .await
            .map_err(|e| internal(&e))?;
        let sd_jwt = unsigned.attach(jws).map_err(|e| internal(&e))?;
        Ok(Issued {
            credential: sd_jwt.to_compact_string(),
            status,
        })
    }
}

#[cfg(feature = "mso-mdoc")]
impl Inner {
    /// Step 9 for one key of an `mso_mdoc` configuration. `Issued::status` is the JSON form of
    /// the Status List reference put into the MSO, as for SD-JWT VC.
    async fn issue_mdoc(
        &self,
        doctype: &str,
        data: &CredentialData,
        key: Option<&VerifyingKey>,
        now: OffsetDateTime,
        offset: time::Duration,
        context: Option<&StatusContext>,
    ) -> Result<Issued, Response> {
        let (Some(signer), Some(key)) = (&self.mdoc_signer, key) else {
            return Err(internal(&"mso_mdoc needs a signer and a proof key"));
        };
        #[cfg_attr(not(feature = "status-list"), allow(unused_mut))]
        let mut issued_status: Option<Map<String, Value>> = None;
        #[cfg(feature = "status-list")]
        let status = async {
            match (&self.status_list, context) {
                (Some(manager), Some(context)) => {
                    let reference = manager.allocate(context.clone()).await?;
                    issued_status = Some(reference.to_json());
                    Ok(Some(reference.to_cbor()))
                }
                _ => Ok(None),
            }
        };
        #[cfg(not(feature = "status-list"))]
        let status = {
            let _ = context;
            async { Ok(None) }
        };
        let credential = super::mdoc::issue(
            signer.as_ref(),
            doctype,
            data,
            key,
            now,
            offset,
            self.mdoc_validity,
            status,
        )
        .await
        .map_err(|e| internal(&e))?;
        Ok(Issued {
            credential,
            status: issued_status,
        })
    }
}

/// Checks that the data fits the format of the configuration (a mismatch is a 500).
pub(super) fn check_data(
    configuration: &Configuration,
    data: &CredentialData,
) -> Result<(), Response> {
    #[cfg(feature = "mso-mdoc")]
    match &configuration.kind {
        Kind::SdJwtVc { .. } if !data.mdoc.is_empty() => Err(internal(
            &"CredentialData has mdoc elements for a dc+sd-jwt configuration",
        )),
        Kind::MsoMdoc { .. } => {
            let claims = !data.claims.is_empty()
                || !data.disclosable.is_empty()
                || data.subject.is_some()
                || data.status.is_some();
            if claims {
                Err(internal(
                    &"CredentialData has SD-JWT VC fields for an mso_mdoc configuration",
                ))
            } else if data.mdoc.is_empty() {
                Err(internal(&"CredentialData has no mdoc elements"))
            } else {
                Ok(())
            }
        }
        Kind::SdJwtVc { .. } => Ok(()),
    }
    #[cfg(not(feature = "mso-mdoc"))]
    {
        let _ = (configuration, data);
        Ok(())
    }
}

/// Why `select` found nothing to issue.
pub(super) enum Rejected {
    /// A 400 with this `error`.
    Code(ErrorCode),
    /// The 403 of `require_scopes`.
    Scope(BearerRejection),
}

impl IntoResponse for Rejected {
    fn into_response(self) -> Response {
        match self {
            Self::Code(code) => error(code),
            Self::Scope(rejection) => rejection.into_response(),
        }
    }
}

/// Adds `Cache-Control: no-store` to the answer.
pub(super) fn no_store(result: Result<Response, Response>) -> Response {
    let (Ok(mut response) | Err(mut response)) = result;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The body of a 200: `{"credentials":[{"credential":"..."}]}`, with the `notification_id` when
/// there is one.
pub(super) fn credentials_body(credentials: Vec<String>, notification_id: Option<&str>) -> String {
    let mut body = serde_json::json!({
        "credentials": credentials
            .into_iter()
            .map(|c| serde_json::json!({ "credential": c }))
            .collect::<Vec<_>>(),
    });
    if let Some(id) = notification_id {
        body["notification_id"] = Value::from(id);
    }
    body.to_string()
}

/// The 202 of a transaction that is not ready.
pub(super) fn pending_response(
    transaction_id: &str,
    interval: u64,
    encryption: Option<&ResponseEncryptionParams>,
) -> Result<Response, Response> {
    answer(
        StatusCode::ACCEPTED,
        serde_json::json!({ "transaction_id": transaction_id, "interval": interval }).to_string(),
        encryption,
    )
}

/// A successful answer: the JSON `body`, or a JWE of it (`application/jwt`) when the Wallet asked
/// for encryption. The key and `enc` were checked, so a failure is a 500.
pub(super) fn answer(
    status: StatusCode,
    body: String,
    encryption: Option<&ResponseEncryptionParams>,
) -> Result<Response, Response> {
    let Some(params) = encryption else {
        return Ok(json(status, body));
    };
    let jwe = jwe::encrypt(
        body.as_bytes(),
        &params.key,
        params.enc,
        &EncryptOptions {
            zip: params.zip,
            ..EncryptOptions::default()
        },
    )
    .map_err(|e| internal(&e))?;
    let mut response = Response::new(Body::from(jwe));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(JWT_CONTENT_TYPE),
    );
    Ok(response)
}

/// A 400 with `{"error":"<code>"}`.
pub(super) fn error(code: ErrorCode) -> Response {
    json(
        StatusCode::BAD_REQUEST,
        serde_json::json!({ "error": code }).to_string(),
    )
}

pub(super) fn json(status: StatusCode, body: String) -> Response {
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(JSON_CONTENT_TYPE),
    );
    response
}

/// A 500 with no body. Only the `Display` of `cause` is logged (never claims or tokens).
pub(super) fn internal(cause: &dyn std::fmt::Display) -> Response {
    tracing::error!(%cause, "credential issuance failed");
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}
