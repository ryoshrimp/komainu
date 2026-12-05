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
use komainu_resource_server::{Authenticated, BearerLayer, Clock, SystemClock, VerifiedToken};
use komainu_sd_jwt::vc::SdJwtVcBuilder;
use serde_json::Value;
use time::OffsetDateTime;

use super::data::CredentialDataSource;
use super::data::{CredentialData, CredentialDataError, CredentialDataRequest, CredentialIssuance};
use super::request::{self, ErrorCode, MAX_BODY_BYTES, Selector};
use super::signer::CredentialSigner;
use crate::configuration::CredentialSigningAlg;
use crate::error::CredentialEndpointError;
use crate::metadata::CredentialIssuerMetadata;
use crate::nonce::NonceIssuer;
use crate::proof::{ProofContext, ProofVerifier, VerifiedProof};

#[cfg(feature = "status-list")]
type StatusContext = komainu_status_list::EntryContext;
#[cfg(not(feature = "status-list"))]
type StatusContext = std::convert::Infallible;

const JSON_CONTENT_TYPE: &str = "application/json;charset=UTF-8";

/// What the endpoint copies from a credential configuration.
struct Configuration {
    vct: String,
    scope: Option<String>,
    key_binding: bool,
}

struct Inner {
    path: String,
    credential_issuer: String,
    batch_size: usize,
    configurations: HashMap<String, Configuration>,
    proofs: ProofVerifier,
    signer: Arc<dyn CredentialSigner>,
    data: Arc<dyn CredentialDataSource>,
    clock: Arc<dyn Clock>,
    #[cfg(feature = "status-list")]
    status_list: Option<komainu_status_list::StatusListManager>,
}

/// The Credential Endpoint (OID4VCI 1.0 section 8), immediate issuance of `dc+sd-jwt` only.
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
            data,
            clock: Arc::new(SystemClock),
            leeway: None,
            #[cfg(feature = "status-list")]
            status_list: None,
        }
    }

    /// A router answering `POST` at the path of `metadata.credential_endpoint()`, behind
    /// `bearer` (which checks the access token). Other methods get 405.
    pub fn router<S>(&self, bearer: BearerLayer) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        let inner = Arc::clone(&self.inner);
        Router::new()
            .route(
                &self.inner.path,
                post(move |auth: Authenticated, headers: HeaderMap, body: Body| {
                    let inner = Arc::clone(&inner);
                    async move { inner.handle(auth, headers, body).await }
                }),
            )
            .route_layer(bearer)
    }
}

/// A builder of [`CredentialEndpoint`].
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
#[must_use]
pub struct CredentialEndpointBuilder {
    metadata: CredentialIssuerMetadata,
    proofs: ProofVerifier,
    signer: Arc<dyn CredentialSigner>,
    data: Arc<dyn CredentialDataSource>,
    clock: Arc<dyn Clock>,
    leeway: Option<Duration>,
    #[cfg(feature = "status-list")]
    status_list: Option<komainu_status_list::StatusListManager>,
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

    /// Checks every configuration and builds the endpoint.
    ///
    /// # Errors
    ///
    /// The first error in the order of the configurations:
    /// [`CredentialEndpointError::UnsupportedFormat`] for an `mso_mdoc` configuration, and
    /// [`CredentialEndpointError::SigningAlgorithmNotSupported`] when a configuration lists
    /// `credential_signing_alg_values_supported` without the signer's algorithm.
    pub fn build(self) -> Result<CredentialEndpoint, CredentialEndpointError> {
        let algorithm = CredentialSigningAlg::jose(self.signer.algorithm());
        let mut configurations = HashMap::new();
        for (id, configuration) in self.metadata.configurations() {
            let Some(vct) = configuration.vct() else {
                return Err(CredentialEndpointError::UnsupportedFormat(id.to_owned()));
            };
            if configuration
                .signing_algs()
                .is_some_and(|algs| !algs.contains(&algorithm))
            {
                return Err(CredentialEndpointError::SigningAlgorithmNotSupported(
                    id.to_owned(),
                ));
            }
            configurations.insert(
                id.to_owned(),
                Configuration {
                    vct: vct.to_owned(),
                    scope: configuration.scope_value().map(str::to_owned),
                    key_binding: configuration.proof_signing_algs().is_some(),
                },
            );
        }
        let proofs = match self.leeway {
            Some(leeway) => self.proofs.iat_leeway(leeway),
            None => self.proofs,
        };
        let batch_size = self.metadata.batch_size().map_or(1, |n| n as usize);
        Ok(CredentialEndpoint {
            inner: Arc::new(Inner {
                path: self.metadata.credential_endpoint().path().to_owned(),
                credential_issuer: self.metadata.credential_issuer().to_owned(),
                batch_size,
                configurations,
                proofs,
                signer: self.signer,
                data: self.data,
                clock: self.clock,
                #[cfg(feature = "status-list")]
                status_list: self.status_list,
            }),
        })
    }
}

impl Inner {
    async fn handle(&self, auth: Authenticated, headers: HeaderMap, body: Body) -> Response {
        let mut response = match self.serve(&auth, &headers, body).await {
            Ok(response) | Err(response) => response,
        };
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    }

    async fn serve(
        &self,
        auth: &Authenticated,
        headers: &HeaderMap,
        body: Body,
    ) -> Result<Response, Response> {
        if !request::is_json(headers) {
            return Err(error("invalid_credential_request"));
        }
        let bytes = axum::body::to_bytes(body, MAX_BODY_BYTES)
            .await
            .map_err(|_| error("invalid_credential_request"))?;
        let request = request::parse(&bytes).map_err(error)?;
        let token = auth.token();

        let (configuration_id, identifier) = self.select(auth, &request.selector)?;
        let configuration = &self.configurations[configuration_id];

        let now = self.clock.now();
        let now = now.replace_nanosecond(0).unwrap_or(now);
        let keys =
            self.verify_proofs(configuration, configuration_id, &request.proofs, token, now)?;

        let data_request = CredentialDataRequest::new(configuration_id, identifier, token);
        let data = match self.data.credential_data(&data_request).await {
            Ok(CredentialIssuance::Ready(data)) => data,
            Ok(_) => {
                return Err(internal(
                    &"CredentialDataSource returned Pending without the Deferred Credential Endpoint",
                ));
            }
            Err(CredentialDataError::Denied) => return Err(error("credential_request_denied")),
            Err(e @ CredentialDataError::Unavailable(_)) => return Err(internal(&e)),
        };

        #[cfg(feature = "status-list")]
        let context = match &self.status_list {
            Some(_) if data.status.is_some() => {
                return Err(internal(
                    &"CredentialData::status conflicts with the status list",
                ));
            }
            Some(_) => Some(komainu_status_list::EntryContext {
                subject: token.subject.clone(),
                client_id: token.client_id.clone(),
                credential_configuration_id: configuration_id.to_owned(),
                credential_identifier: identifier.map(str::to_owned),
                issued_at: now,
            }),
            None => None,
        };
        #[cfg(not(feature = "status-list"))]
        let context = None;

        let mut credentials = Vec::new();
        if keys.is_empty() {
            credentials.push(
                self.issue(configuration, &data, None, now, context.as_ref())
                    .await?,
            );
        } else {
            for proof in &keys {
                credentials.push(
                    self.issue(configuration, &data, Some(proof), now, context.as_ref())
                        .await?,
                );
            }
        }
        let body = serde_json::json!({
            "credentials": credentials
                .into_iter()
                .map(|c| serde_json::json!({ "credential": c }))
                .collect::<Vec<_>>(),
        });
        Ok(json(StatusCode::OK, body.to_string()))
    }

    /// Step 6: the configuration id (and the identifier, if the request used one).
    fn select<'a>(
        &'a self,
        auth: &'a Authenticated,
        selector: &'a Selector,
    ) -> Result<(&'a str, Option<&'a str>), Response> {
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
                    .ok_or_else(|| error("unknown_credential_identifier"))?
                    .0;
                Ok((id.as_str(), Some(identifier.as_str())))
            }
            Selector::Configuration(id) => {
                let Some((key, configuration)) = self.configurations.get_key_value(id.as_str())
                else {
                    return Err(error("unknown_credential_configuration"));
                };
                let allowed_by_details = token.authorization_details.iter().any(|d| {
                    d.get("type").and_then(Value::as_str) == Some("openid_credential")
                        && d.get("credential_configuration_id").and_then(Value::as_str)
                            == Some(id.as_str())
                });
                if allowed_by_details {
                    return Err(error("invalid_credential_request"));
                }
                let Some(scope) = &configuration.scope else {
                    return Err(error("invalid_credential_request"));
                };
                auth.require_scopes(&[scope])
                    .map_err(IntoResponse::into_response)?;
                Ok((key.as_str(), None))
            }
        }
    }

    /// Step 7: the keys to bind the Credentials to, one per proof. Empty without key binding.
    fn verify_proofs(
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
        let jwts = request::jwt_proofs(proofs, self.batch_size).map_err(error)?;
        let context = ProofContext::client(&token.client_id);
        let mut verified: Vec<VerifiedProof> = Vec::with_capacity(jwts.len());
        for jwt in jwts {
            let proof = self
                .proofs
                .verify(configuration_id, jwt, &context, now)
                .map_err(|e| error(e.error_code()))?;
            verified.push(proof);
        }
        let thumbprints: Vec<_> = verified.iter().map(|p| p.key().jwk_thumbprint()).collect();
        if thumbprints
            .iter()
            .enumerate()
            .any(|(i, t)| thumbprints[..i].contains(t))
        {
            return Err(error("invalid_proof"));
        }
        Ok(verified)
    }

    /// Step 9 for one key: builds, signs and returns the compact SD-JWT VC.
    async fn issue(
        &self,
        configuration: &Configuration,
        data: &CredentialData,
        proof: Option<&VerifiedProof>,
        now: OffsetDateTime,
        context: Option<&StatusContext>,
    ) -> Result<String, Response> {
        let mut builder = SdJwtVcBuilder::new(
            configuration.vct.as_str(),
            Value::Object(data.claims.clone()),
        )
        .issuer(self.credential_issuer.as_str())
        .issued_at(now);
        if let Some(proof) = proof {
            builder = builder.holder_key(proof.key());
        }
        if let Some(sub) = &data.subject {
            builder = builder.subject(sub.as_str());
        }
        if let Some(at) = data.expires_at {
            builder = builder.expires_at(at);
        }
        if let Some(at) = data.not_before {
            builder = builder.not_before(at);
        }
        if let Some(status) = &data.status {
            builder = builder.status(status.clone());
        }
        #[cfg(feature = "status-list")]
        if let (Some(manager), Some(context)) = (&self.status_list, context) {
            let reference = manager
                .allocate(context.clone())
                .await
                .map_err(|e| internal(&e))?;
            builder = builder.status(reference.to_json());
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
        Ok(sd_jwt.to_compact_string())
    }
}

/// A 400 with `{"error":"<code>"}`.
fn error(code: ErrorCode) -> Response {
    json(
        StatusCode::BAD_REQUEST,
        serde_json::json!({ "error": code }).to_string(),
    )
}

fn json(status: StatusCode, body: String) -> Response {
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(JSON_CONTENT_TYPE),
    );
    response
}

/// A 500 with no body. Only the `Display` of `cause` is logged (never claims or tokens).
fn internal(cause: &dyn std::fmt::Display) -> Response {
    tracing::error!(%cause, "credential issuance failed");
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}
