//! The token endpoint use cases and access token verification.

mod access_jwt;
mod auth;
mod error;
mod extension;
mod grant;
mod mtls;
mod request;
mod target;

use komainu_domain::{
    AccessToken, AccessTokenFormat, AuthorizationDetail, AuthorizationDetails, Client, ClientId,
    ClientKeys, ClientOrigin, CodeVerifier, ExternalSubject, Grant, GrantId, GrantOrigin,
    GrantType, IssuerId, IssuerState, Jkt, JweSettings, OpaqueToken, Origin, PollOutcome,
    RedeemCodeError, RedeemOutcome, RedirectUri, RefreshToken, ResourceUri, RevocationReason,
    RotateRefreshTokenError, ScopeSet, Secret, SecurityProfile, Subject, TokenEndpointAuthMethod,
    UserId,
};
use komainu_jose::dpop::{DpopError, DpopValidation, normalize_htu, verify_proof};
use komainu_jose::jwe::{self, EncryptOptions};
use komainu_jose::jwt;
use komainu_jose::jwt::{Audience, Claims, RegisteredClaims};

pub use error::{
    IntrospectionError, InvalidDetailsReason, InvalidTargetReason, RevocationError, TokenError,
};
pub(crate) use extension::ExtensionAuth;
pub use extension::{
    ClientAuthEndpoint, ClientAuthRejection, ClientAuthRequest, ClientAuthVerified,
    CredentialNames, ExtensionClientAuth, ExtensionGrant, ExtensionGrantRequest, GrantDecision,
    GrantRejection, InvalidExtension, PresentedClientCredentials, validate_extensions,
};
pub use request::{
    AccessTokenInfo, ClientAuthentication, IntrospectedToken, Introspection, IntrospectionRequest,
    RevocationRequest, SignedIntrospection, TokenRequest, TokenResponse, TokenTypeHint,
};

use crate::assertion::jwks::{KeyResolveError, KeyedVerifyError};
use crate::assertion::verify::{AssertionError, Expected, VerifiedAssertion, verify_assertion};
use crate::assertion::{ASSERTION_LEEWAY, ASSERTION_MAX_LEN};
use crate::audit::{AuditActor, AuditEvent, AuditKind, AuditOutcome};
use crate::authorization_details::{narrow, validate_new};
use crate::client_certificate::ClientCertificate;
use crate::client_metadata::{ResolveEndpoint, ResolveError};
use crate::context::RequestContext;
use crate::deps::Dependencies;
use crate::encryption::{EncryptionKeyError, jose_enc};
use crate::ids::{new_opaque_token, new_uuid_v7};
use crate::port::{
    AssertionKind, AuthorizationDetailEnrichContext, AuthorizationDetailEnrichError,
    AuthorizationDetailStage, AuthorizationDetailsPolicy, RecordOutcome, StoreError, UnitOfWork,
    UsedAssertion,
};
use crate::signing::{PreparedSigners, SigningKeyError, SigningKeyService};
use crate::support::{
    AuditEventExt, append_all, audit_event, code_events, details_types, device_events,
    grant_events, pre_authorized_code_events, refresh_events, truncate_chars,
};
use komainu_domain::{ClientType, TokenHash};
use std::sync::Arc;
use time::OffsetDateTime;

use access_jwt::{
    ACCESS_TOKEN_TYP, AccessTokenClaims, IssueAt, MAX_ISSUED_ACCESS_TOKEN_LEN, SenderBinding,
    signer_message, within_issue_limit,
};
use auth::presented_method;
pub(crate) use auth::{AuthMethodRegistry, AuthenticatedClient};
pub(crate) use grant::GrantRegistry;
use target::{audit_value, resolve_audiences};

/// The `typ` header of a JWT introspection response (RFC 9701 §5).
pub const TOKEN_INTROSPECTION_JWT_TYP: &str = "token-introspection+jwt";

/// The `token_introspection` claim of a JWT introspection response.
#[derive(serde::Serialize)]
struct IntrospectionResponseClaims<'a> {
    token_introspection: &'a Introspection,
}

/// The grant type a grant came from, for `AuthorizationDetailEnrichContext::grant_type`.
fn origin_grant_type(origin: &GrantOrigin) -> GrantType {
    match origin {
        GrantOrigin::AuthorizationCode { .. } => GrantType::AuthorizationCode,
        GrantOrigin::ClientCredentials => GrantType::ClientCredentials,
        GrantOrigin::JwtBearer => GrantType::JwtBearer,
        GrantOrigin::PreAuthorizedCode { .. } => GrantType::PreAuthorizedCode,
        GrantOrigin::Extension { grant_type } => GrantType::Extension(grant_type.clone()),
        GrantOrigin::DeviceCode { .. } => GrantType::DeviceCode,
    }
}

#[derive(Clone)]
pub struct TokenService {
    pub(crate) deps: Dependencies,
    grants: Arc<GrantRegistry>,
    auth_methods: Arc<AuthMethodRegistry>,
}

/// The endpoint that a client authenticates at. A client assertion may name it as `aud`.
#[derive(Clone, Copy)]
pub(crate) enum Endpoint {
    Token,
    Revocation,
    Introspection,
    /// `POST /par` (RFC 9126).
    PushedAuthorization,
    /// `POST /device_authorization` (RFC 8628).
    DeviceAuthorization,
}

impl Endpoint {
    /// The endpoint's URL under `base` (no trailing `/`): the issuer, or the `mtls_base_url` for
    /// the alias. Used for the `aud` of a client assertion and handed to extension client
    /// authentication.
    pub(crate) fn url(self, base: &str) -> String {
        let path = match self {
            Self::Token => "token",
            Self::Revocation => "revoke",
            Self::Introspection => "introspect",
            Self::PushedAuthorization => "par",
            Self::DeviceAuthorization => "device_authorization",
        };
        format!("{base}/{path}")
    }

    /// `/par` registers a metadata document client that is not stored yet, as `/authorize`
    /// does; the other endpoints never do.
    fn resolve_endpoint(self) -> ResolveEndpoint {
        match self {
            Self::PushedAuthorization => ResolveEndpoint::Authorize,
            Self::Token | Self::Revocation | Self::Introspection | Self::DeviceAuthorization => {
                ResolveEndpoint::Token
            }
        }
    }
}

/// Why `authenticate_assertion` did not accept.
enum AssertionRejected {
    /// `client_id` and the assertion's `iss` differ (400, not audited).
    Request,
    /// 401 `invalid_client`, audited with this reason.
    Reason(&'static str),
    /// The client's metadata document is temporarily unavailable (503, not audited).
    Unavailable,
    Store(StoreError),
}

impl From<&'static str> for AssertionRejected {
    fn from(reason: &'static str) -> Self {
        Self::Reason(reason)
    }
}

impl From<StoreError> for AssertionRejected {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// The audit reason name of a failed `jwks_uri` resolution.
fn key_failure_reason(error: &KeyResolveError) -> &'static str {
    match error {
        KeyResolveError::InvalidJwks => "invalid_jwks",
        KeyResolveError::Fetch(_) | KeyResolveError::RefetchTooSoon => "key_fetch_failed",
    }
}

/// The audit reason name of a failed verification of an assertion with a registered key set.
fn keyed_failure_reason(error: &KeyedVerifyError<AssertionError>) -> &'static str {
    match error {
        KeyedVerifyError::Keys(e) => key_failure_reason(e),
        KeyedVerifyError::Verify(e) => e.reason(),
    }
}

/// The assertion of a jwt-bearer request, verified ahead of the grant with keys that had to be
/// fetched from the issuer's `jwks_uri`.
pub(crate) struct ExternalAssertion {
    issuer: IssuerId,
    /// The keys it was verified with.
    keys: ClientKeys,
    /// `Err` is the audit reason.
    result: Result<VerifiedAssertion, &'static str>,
}

/// Steps 4 and 8 of the client assertion check: the client exists, is active and uses
/// `private_key_jwt`.
///
/// A stored metadata document client is unknown while metadata documents are not served.
fn check_assertion_client(
    client: Option<Client>,
    serves_documents: bool,
) -> Result<Client, AssertionRejected> {
    let Some(client) =
        client.filter(|c| serves_documents || c.origin() != ClientOrigin::MetadataDocument)
    else {
        return Err("unknown_client".into());
    };
    if !client.is_active() {
        return Err("client_disabled".into());
    }
    if client.auth_method() != TokenEndpointAuthMethod::PrivateKeyJwt {
        return Err("method_not_allowed".into());
    }
    Ok(client)
}

/// Completes the elements to issue with [`AuthorizationDetailsPolicy::enrich`], keeping their
/// order. The returned elements go to the tokens, never to the grant.
async fn enrich_details(
    details: AuthorizationDetails,
    policy: &dyn AuthorizationDetailsPolicy,
    ctx: AuthorizationDetailEnrichContext<'_>,
) -> Result<AuthorizationDetails, TokenError> {
    if details.is_empty() {
        return Ok(details);
    }
    let mut enriched = Vec::new();
    for detail in details.iter() {
        let element = match policy.enrich(detail, ctx).await {
            Ok(element) => element,
            Err(AuthorizationDetailEnrichError::Rejected) => {
                return Err(TokenError::InvalidAuthorizationDetails(
                    InvalidDetailsReason::Rejected,
                ));
            }
            Err(AuthorizationDetailEnrichError::Failed(e)) => {
                return Err(TokenError::Server(StoreError::Other(e.to_string())));
            }
        };
        if element.detail_type() != detail.detail_type() {
            return Err(TokenError::Server(StoreError::Other(
                "authorization details policy changed the type of an element".to_owned(),
            )));
        }
        enriched.push(element);
    }
    Ok(AuthorizationDetails::from_details(enriched))
}

fn domain_failure(error: komainu_domain::DomainError) -> TokenError {
    TokenError::Server(StoreError::Other(error.to_string()))
}

/// Parses a presented token string. `None` when it cannot be a token.
fn parse_token(raw: &str) -> Option<OpaqueToken> {
    OpaqueToken::try_new(Secret::new(raw.to_owned())).ok()
}

/// The access token that `token` names, with its client, if it is valid at `now`: stored,
/// not expired, its grant active and its client active. Shared by `verify_access_token` and
/// `introspect`.
async fn find_active_access(
    uow: &mut dyn UnitOfWork,
    token: &OpaqueToken,
    now: OffsetDateTime,
) -> Result<Option<(AccessToken, Client)>, StoreError> {
    let Some(access) = uow.access_tokens().find(&token.hash()).await? else {
        return Ok(None);
    };
    if !access.is_valid_at(now) {
        return Ok(None);
    }
    let grant = uow.grants().find(access.grant_id()).await?;
    if !grant.is_some_and(|g| g.is_active()) {
        return Ok(None);
    }
    let Some(client) = uow.clients().find(access.client_id()).await? else {
        return Ok(None);
    };
    if !client.is_active() {
        return Ok(None);
    }
    Ok(Some((access, client)))
}

/// A DPoP proof that passed the checks done before client authentication.
pub(crate) struct CheckedDpopProof {
    pub(crate) jkt: Jkt,
    /// The `alg` of the proof's key.
    pub(crate) alg: komainu_jose::Algorithm,
    pub(crate) issued_at: OffsetDateTime,
    /// The time the proof was checked at (the `now` of step 1).
    pub(crate) checked_at: OffsetDateTime,
}

/// `configured` kept within the 10 to 60 seconds a FAPI client may have.
fn fapi2_dpop_leeway(configured: std::time::Duration) -> std::time::Duration {
    configured.clamp(
        std::time::Duration::from_secs(SecurityProfile::FAPI2_MIN_DPOP_IAT_LEEWAY_SECS),
        std::time::Duration::from_secs(SecurityProfile::FAPI2_MAX_DPOP_IAT_LEEWAY_SECS),
    )
}

impl TokenService {
    pub fn new(mut deps: Dependencies) -> Self {
        deps.mark_credential_datasets();
        let grants =
            Arc::new(GrantRegistry::builtin(&deps.config).with_extensions(&deps.extension_grants));
        let auth_methods = Arc::new(
            AuthMethodRegistry::builtin(&deps.config).with_extensions(&deps.extension_client_auths),
        );
        Self {
            deps,
            grants,
            auth_methods,
        }
    }

    /// What this server supports. Equivalent to `ServerCapabilities::new` of the configuration
    /// and the `authorization_details` policy this service was built with.
    pub fn server_capabilities(&self) -> crate::ServerCapabilities {
        crate::ServerCapabilities::new(&self.deps.config, self.deps.authorization_details.as_ref())
            .with_extensions(
                self.grants.extension_grant_types(),
                self.auth_methods.extensions(),
            )
    }

    /// The metadata members of the registered extensions, in registration order.
    pub fn extension_metadata(&self, issuer: &str) -> serde_json::Map<String, serde_json::Value> {
        let mut all = serde_json::Map::new();
        for ext in self.auth_methods.extensions() {
            all.extend(ext.inner.metadata(issuer));
        }
        all
    }

    /// The server-provided nonce to send as `DPoP-Nonce`, or `None` when nonces are not used.
    pub fn dpop_nonce(&self) -> Option<String> {
        let cfg = self.deps.config.dpop.nonce()?;
        Some(crate::dpop::issue_nonce(cfg, self.deps.clock.now()))
    }

    /// Verifies a `DPoP` proof sent to `POST` `endpoint` and records its `jti` (own unit of
    /// work, committed before client authentication: a replayed proof stays rejected even if
    /// the request fails later). `Ok(None)` when `proof` is `None`.
    ///
    /// Errors: `InvalidDpopProof` (malformed, wrong `htm`/`htu`, `iat` out of the leeway,
    /// `jti` longer than 255 bytes, replayed), `UseDpopNonce` (a nonce is configured and the
    /// proof has none or a bad one), `Server` (the store failed).
    pub(crate) async fn check_dpop_proof(
        &self,
        proof: Option<&str>,
        endpoint: Endpoint,
    ) -> Result<Option<CheckedDpopProof>, TokenError> {
        let Some(raw) = proof else {
            return Ok(None);
        };
        let deps = &self.deps;
        let now = deps.clock.now();
        let uri =
            normalize_htu(&endpoint.url(self.own_issuer())).ok_or(TokenError::InvalidDpopProof)?;
        // The `mtls_base_url` alias of the endpoint (RFC 8705 §5), tried only when the proof
        // names another URL than the endpoint's own.
        let alias = deps
            .config
            .effective_mtls_base_url()
            .and_then(|base| normalize_htu(&endpoint.url(base)));
        // The client is not known yet: the widest leeway any client can have. The client's own
        // leeway is checked by `check_dpop_for_client`.
        let pre_leeway =
            fapi2_dpop_leeway(std::time::Duration::ZERO).max(deps.config.dpop.iat_leeway());
        let validation = |uri| DpopValidation {
            method: "POST",
            uri,
            now,
            iat_leeway: pre_leeway,
            access_token: None,
        };
        let proof = match (verify_proof(raw, &validation(&uri)), &alias) {
            (Err(DpopError::UriMismatch), Some(alias)) => verify_proof(raw, &validation(alias)),
            (result, _) => result,
        }
        .map_err(|_| TokenError::InvalidDpopProof)?;
        if let Some(cfg) = deps.config.dpop.nonce() {
            match proof.nonce() {
                Some(nonce) if crate::dpop::verify_nonce(cfg, nonce, now) => {}
                _ => return Err(TokenError::UseDpopNonce),
            }
        }
        if proof.jti().len() > 255 {
            return Err(TokenError::InvalidDpopProof);
        }
        let jkt = Jkt::parse(proof.jkt().as_inner()).map_err(|_| TokenError::InvalidDpopProof)?;
        let used = UsedAssertion {
            kind: AssertionKind::DpopProof,
            issuer: jkt.as_str().to_owned(),
            jti: proof.jti().to_owned(),
            expires_at: proof.issued_at() + pre_leeway,
        };
        let mut uow = deps.store.begin().await?;
        if uow.used_assertions().record(&used).await? == RecordOutcome::Replayed {
            return Err(TokenError::InvalidDpopProof);
        }
        uow.commit().await?;
        Ok(Some(CheckedDpopProof {
            jkt,
            alg: proof.key().algorithm(),
            issued_at: proof.issued_at(),
            checked_at: now,
        }))
    }

    /// Step 2 of the DPoP check, after client authentication: the `iat` of `proof` must be within
    /// the leeway of `client` (`dpop.iat_leeway`, kept within 10 to 60 seconds for a FAPI
    /// client). A FAPI client's proof must also be signed with ES256. `Ok(())` when `proof` is
    /// `None`.
    pub(crate) fn check_dpop_for_client(
        &self,
        proof: Option<&CheckedDpopProof>,
        client: &Client,
    ) -> Result<(), TokenError> {
        let Some(proof) = proof else {
            return Ok(());
        };
        let configured = self.deps.config.dpop.iat_leeway();
        let leeway = if client.security_profile() == Some(SecurityProfile::Fapi2) {
            if proof.alg != crate::assertion::fapi2_jws_alg() {
                return Err(TokenError::InvalidDpopProof);
            }
            fapi2_dpop_leeway(configured)
        } else {
            configured
        };
        let leeway = time::Duration::try_from(leeway).unwrap_or(time::Duration::MAX);
        if (proof.issued_at - proof.checked_at).abs() > leeway {
            return Err(TokenError::InvalidDpopProof);
        }
        Ok(())
    }

    /// Handles `POST /token`.
    pub async fn exchange(
        &self,
        ctx: &RequestContext,
        auth: ClientAuthentication,
        request: TokenRequest,
    ) -> Result<TokenResponse, TokenError> {
        if !request.duplicated.is_empty() {
            return Err(TokenError::InvalidRequest);
        }
        let Some(grant_type) = request.grant_type.as_deref() else {
            return Err(TokenError::InvalidRequest);
        };
        let Some(handler) = self.grants.find(grant_type, &self.deps.config) else {
            return Err(TokenError::UnsupportedGrantType);
        };
        let grant_type = handler.grant_type();
        let dpop = self
            .check_dpop_proof(request.dpop_proof.as_deref(), Endpoint::Token)
            .await?;
        // Keys are taken out before the unit of work opens: `SigningKeyService` may need its own
        // connection to reload them.
        let signers = PreparedSigners::prepare(self.deps.signing_keys.as_deref()).await;
        let AuthenticatedClient {
            uow,
            client,
            instance_key,
        } = self
            .authenticate_client(ctx, &auth, Endpoint::Token, dpop.as_ref().map(|p| &p.jkt))
            .await?;
        self.check_dpop_for_client(dpop.as_ref(), &client)?;
        if !client.supports_grant(&grant_type) {
            return Err(TokenError::UnauthorizedClient);
        }
        if client.dpop_bound_access_tokens() && dpop.is_none() {
            return Err(TokenError::InvalidDpopProof);
        }
        let certificate = ctx
            .client_certificate
            .as_deref()
            .map(ClientCertificate::thumbprint);
        // Decided before the handler runs, so a failure consumes no code or refresh token.
        let binding = match (&dpop, &certificate) {
            (Some(proof), _) => SenderBinding::Dpop(&proof.jkt),
            (None, Some(x5t))
                if client.tls_client_certificate_bound_access_tokens()
                    || matches!(
                        client.auth_method(),
                        TokenEndpointAuthMethod::TlsClientAuth
                            | TokenEndpointAuthMethod::SelfSignedTlsClientAuth
                    ) =>
            {
                SenderBinding::Certificate(x5t)
            }
            (None, None) if client.tls_client_certificate_bound_access_tokens() => {
                tracing::debug!(
                    request_id = %ctx.request_id,
                    "a certificate-bound client sent neither a certificate nor a DPoP proof"
                );
                return Err(TokenError::InvalidRequest);
            }
            _ => SenderBinding::None,
        };
        // Last, so that only a request that passed the checks above makes the server fetch.
        let (mut uow, client, external) = if grant_type == GrantType::JwtBearer {
            self.verify_ahead(ctx, &auth, &request, uow, client).await?
        } else {
            (uow, client, None)
        };
        let step = handler
            .handle(
                self,
                ctx,
                uow.as_mut(),
                &client,
                &request,
                &signers,
                binding,
                instance_key.as_ref(),
                external.as_ref(),
            )
            .await?;
        let (response, grant_id, audit) = match step {
            Step::Issued {
                response,
                grant_id,
                audit,
            } => (response, grant_id, *audit),
            Step::Replay {
                events,
                grant_id,
                reason,
            } => return Err(self.finish_replay(ctx, uow, events, grant_id, reason).await),
            Step::Rejected { audit } => {
                return Err(self
                    .finish_rejected(ctx, uow, *audit, TokenError::InvalidGrant)
                    .await);
            }
            Step::Refused { audit, error } => {
                return Err(self.finish_rejected(ctx, uow, *audit, error).await);
            }
            Step::RejectedCommitted { audit, error } => {
                append_all(uow.as_mut(), audit).await?;
                uow.commit().await?;
                return Err(error);
            }
        };
        let mut event = audit
            .detail("grant_type", grant_type.as_str())
            .detail("grant_id", grant_id.as_inner().to_string())
            .detail("scope", response.scope.to_string())
            .detail("audience", audit_value(&response.audiences))
            .detail(
                "refresh_token_issued",
                response.refresh_token.is_some().to_string(),
            );
        if let Some(proof) = &dpop {
            event = event.detail("dpop_jkt", proof.jkt.as_str());
        }
        if !response.authorization_details.is_empty() {
            event = event.detail(
                "authorization_details_types",
                details_types(&response.authorization_details),
            );
        }
        append_all(uow.as_mut(), vec![event]).await?;
        uow.commit().await?;
        Ok(response)
    }

    /// For a jwt-bearer request whose issuer has a `jwks_uri`: ends `uow` (nothing was written
    /// in it), fetches the keys and verifies the assertion, then loads the client again in a new
    /// unit of work. Otherwise returns `uow` and `client` as they are; the grant makes every
    /// decision and audits it.
    async fn verify_ahead(
        &self,
        ctx: &RequestContext,
        auth: &ClientAuthentication,
        request: &TokenRequest,
        mut uow: Box<dyn UnitOfWork>,
        client: Client,
    ) -> Result<(Box<dyn UnitOfWork>, Client, Option<ExternalAssertion>), TokenError> {
        let Some(assertion) = request.assertion.as_deref() else {
            return Ok((uow, client, None));
        };
        let Some(iss) = jwt::peek_unverified(assertion, ASSERTION_MAX_LEN)
            .ok()
            .and_then(|claims| claims.iss)
        else {
            return Ok((uow, client, None));
        };
        let Ok(issuer_id) = IssuerId::try_new(iss.clone()) else {
            return Ok((uow, client, None));
        };
        let fapi_alg_refused = client.security_profile() == Some(SecurityProfile::Fapi2)
            && crate::assertion::check_fapi2_assertion_alg(assertion).is_err();
        let keys = match uow.trusted_issuers().find(&issuer_id).await? {
            Some(issuer)
                if issuer.is_active()
                    && issuer.allows_client(client.id())
                    && !fapi_alg_refused
                    && matches!(issuer.keys(), ClientKeys::JwksUri(_)) =>
            {
                issuer.keys().clone()
            }
            _ => return Ok((uow, client, None)),
        };
        // No unit of work is open while the keys are fetched.
        drop(uow);
        let result = self.verify_external_signature(&keys, &iss, assertion).await;
        let external = ExternalAssertion {
            issuer: issuer_id,
            keys,
            result,
        };
        let mut uow = self.deps.store.begin().await?;
        let current = uow.clients().find(client.id()).await?;
        match current.filter(|c| c.is_active() && c.updated_at() == client.updated_at()) {
            Some(current) => Ok((uow, current, Some(external))),
            None => {
                drop(uow);
                self.fail_authentication(
                    ctx,
                    client.auth_method().as_str(),
                    Some(client.id().as_inner().as_str()),
                    Some("client_changed"),
                )
                .await?;
                Err(TokenError::InvalidClient {
                    basic_attempted: matches!(auth, ClientAuthentication::Basic { .. }),
                })
            }
        }
    }

    /// Verifies the signature and claims of a jwt-bearer assertion of the issuer `iss` with
    /// `keys`. `Err` is the audit reason.
    async fn verify_external_signature(
        &self,
        keys: &ClientKeys,
        iss: &str,
        assertion: &str,
    ) -> Result<VerifiedAssertion, &'static str> {
        let deps = &self.deps;
        let own_issuer = self.own_issuer();
        let token_endpoint = format!("{own_issuer}/token");
        let mtls_token = deps
            .config
            .effective_mtls_base_url()
            .map(|base| Endpoint::Token.url(base));
        let mut audiences = vec![own_issuer, token_endpoint.as_str()];
        audiences.extend(mtls_token.as_deref());
        let expected = Expected {
            issuer: iss,
            subject: None,
            audiences: &audiences,
            single_audience: false,
        };
        deps.jwks
            .verify_with(
                keys,
                |keys| verify_assertion(assertion, keys.keys(), &expected, deps.clock.now()),
                |e| matches!(e, AssertionError::KeyNotFound),
            )
            .await
            .map_err(|e| keyed_failure_reason(&e))
    }

    /// Handles `POST /revoke` (RFC 7009). Revoking either token revokes its whole grant.
    /// `Ok(())` means revoked, not found, or already revoked.
    pub async fn revoke(
        &self,
        ctx: &RequestContext,
        auth: ClientAuthentication,
        request: RevocationRequest,
    ) -> Result<(), RevocationError> {
        let deps = &self.deps;
        if !request.duplicated.is_empty() {
            return Err(RevocationError::InvalidRequest);
        }
        let raw = request.token.ok_or(RevocationError::InvalidRequest)?;
        let (mut uow, client) = match self
            .authenticate_client(ctx, &auth, Endpoint::Revocation, None)
            .await
        {
            Ok(authenticated) => (authenticated.uow, authenticated.client),
            Err(TokenError::InvalidClient { basic_attempted }) => {
                return Err(RevocationError::InvalidClient { basic_attempted });
            }
            Err(TokenError::InvalidRequest) => return Err(RevocationError::InvalidRequest),
            Err(TokenError::TemporarilyUnavailable) => {
                return Err(RevocationError::TemporarilyUnavailable);
            }
            Err(TokenError::UseAttestationChallenge { challenge }) => {
                return Err(RevocationError::UseAttestationChallenge { challenge });
            }
            Err(TokenError::UseFreshAttestation) => {
                return Err(RevocationError::UseFreshAttestation);
            }
            Err(TokenError::Server(e)) => return Err(RevocationError::Server(e)),
            Err(_) => {
                return Err(RevocationError::Server(StoreError::Other(
                    "unexpected client authentication error".to_owned(),
                )));
            }
        };
        let Some(token) = parse_token(&raw) else {
            return Ok(());
        };
        let hash = token.hash();
        let refresh_first = request
            .token_type_hint
            .as_deref()
            .and_then(TokenTypeHint::parse)
            == Some(TokenTypeHint::RefreshToken);
        let found = if refresh_first {
            match find_refresh_token(uow.as_mut(), &hash).await? {
                Some(found) => Some(found),
                None => find_access_token(uow.as_mut(), &hash).await?,
            }
        } else {
            match find_access_token(uow.as_mut(), &hash).await? {
                Some(found) => Some(found),
                None => find_refresh_token(uow.as_mut(), &hash).await?,
            }
        };
        let Some((token_type, token_client, grant_id)) = found else {
            return Ok(());
        };
        if &token_client != client.id() {
            let event = audit_event(
                deps,
                ctx,
                AuditKind::TokenRevocationClientMismatch,
                AuditOutcome::Failure,
                AuditActor::Client,
            )
            .client(client.id())
            .detail("token_type", token_type)
            .detail("grant_id", grant_id.as_inner().to_string());
            append_all(uow.as_mut(), vec![event]).await?;
            uow.commit().await?;
            return Err(RevocationError::InvalidGrant);
        }
        let mut grant = uow
            .grants()
            .find_for_update(grant_id)
            .await?
            .ok_or_else(|| {
                RevocationError::Server(StoreError::Other("grant not found for token".to_owned()))
            })?;
        if !grant.is_active() {
            return Ok(());
        }
        grant.revoke(RevocationReason::ClientRequest, deps.clock.now());
        uow.grants().update(&grant).await?;
        let events = grant_events(deps, ctx, &mut grant, AuditActor::Client);
        append_all(uow.as_mut(), events).await?;
        uow.commit().await?;
        Ok(())
    }

    /// Handles `POST /introspect` (RFC 7662). Only access tokens can be active.
    /// Writes nothing on success (N-2); only the not-allowed audit is committed.
    pub async fn introspect(
        &self,
        ctx: &RequestContext,
        auth: ClientAuthentication,
        request: IntrospectionRequest,
    ) -> Result<Introspection, IntrospectionError> {
        Ok(self.introspect_for(ctx, auth, request).await?.0)
    }

    /// Handles `POST /introspect` with `Accept: application/token-introspection+jwt` (RFC 9701).
    /// Same checks and errors as `introspect`; the answer is signed with the calling client's
    /// `introspection_signed_response_alg`.
    pub async fn introspect_jwt(
        &self,
        ctx: &RequestContext,
        auth: ClientAuthentication,
        request: IntrospectionRequest,
    ) -> Result<SignedIntrospection, IntrospectionError> {
        let (introspection, client, now) = self.introspect_for(ctx, auth, request).await?;
        // The unit of work is gone by now (N-1): signing may open its own connection.
        let Some(service) = self.deps.signing_keys.as_deref() else {
            return Err(IntrospectionError::Server(StoreError::Other(
                "introspection response signing is not configured".to_owned(),
            )));
        };
        let algorithm = client.introspection_signed_response_alg();
        let claims = Claims {
            registered: RegisteredClaims {
                iss: Some(self.own_issuer().to_owned()),
                aud: Some(Audience::One(client.id().as_inner().to_string())),
                iat: Some(now),
                ..Default::default()
            },
            custom: IntrospectionResponseClaims {
                token_introspection: &introspection,
            },
        };
        let jwt = service
            .sign_jwt(algorithm, &claims, Some(TOKEN_INTROSPECTION_JWT_TYP))
            .await
            .map_err(|error| {
                IntrospectionError::Server(StoreError::Other(match error {
                    SigningKeyError::AlgorithmNotEnabled(_) => format!(
                        "introspection response signing algorithm is not enabled: {}",
                        algorithm.as_str()
                    ),
                    error => format!("introspection response signing failed: {error}"),
                }))
            })?;
        let jwt = match client.introspection_encryption() {
            None => jwt,
            Some(settings) => self
                .encrypt_introspection(&client, settings, &jwt)
                .await
                .map_err(|reason| {
                    tracing::error!(
                        client_id = %client.id().as_inner(),
                        %reason,
                        "introspection response encryption failed"
                    );
                    IntrospectionError::Server(StoreError::Other(format!(
                        "introspection response encryption failed: {reason}"
                    )))
                })?,
        };
        Ok(SignedIntrospection { introspection, jwt })
    }

    /// Encrypts the signed introspection response `jwt` to the client's keys (RFC 9701 §5).
    /// The error is the reason, for the log only (no audit event, README §4.3).
    async fn encrypt_introspection(
        &self,
        client: &Client,
        settings: JweSettings,
        jwt: &str,
    ) -> Result<String, String> {
        let keys = client
            .keys()
            .ok_or_else(|| "the client has no keys".to_owned())?;
        let key = self
            .deps
            .encryption_keys
            .key_for(keys, settings.alg)
            .await
            .map_err(|e| e.to_string())?;
        jwe::encrypt(
            jwt.as_bytes(),
            &key,
            jose_enc(settings.enc),
            &EncryptOptions {
                typ: None,
                cty: Some("JWT".to_owned()),
                zip: None,
            },
        )
        .map_err(|e| e.to_string())
    }

    /// The checks and the decision of `introspect`. Returns the authenticated caller and the
    /// time the decision used. The unit of work is dropped before returning.
    async fn introspect_for(
        &self,
        ctx: &RequestContext,
        auth: ClientAuthentication,
        request: IntrospectionRequest,
    ) -> Result<(Introspection, Client, OffsetDateTime), IntrospectionError> {
        let deps = &self.deps;
        if !request.duplicated.is_empty() {
            return Err(IntrospectionError::InvalidRequest);
        }
        let raw = request.token.ok_or(IntrospectionError::InvalidRequest)?;
        // No credentials at all is a malformed request, not a failed login (RFC 9701 §5): no audit.
        if matches!(auth, ClientAuthentication::None) {
            return Err(IntrospectionError::InvalidRequest);
        }
        let now = deps.clock.now();
        let (mut uow, client) = match self
            .authenticate_client(ctx, &auth, Endpoint::Introspection, None)
            .await
        {
            Ok(authenticated) => (authenticated.uow, authenticated.client),
            Err(TokenError::InvalidClient { basic_attempted }) => {
                return Err(IntrospectionError::InvalidClient { basic_attempted });
            }
            Err(TokenError::InvalidRequest) => return Err(IntrospectionError::InvalidRequest),
            Err(TokenError::TemporarilyUnavailable) => {
                return Err(IntrospectionError::TemporarilyUnavailable);
            }
            Err(TokenError::UseAttestationChallenge { challenge }) => {
                return Err(IntrospectionError::UseAttestationChallenge { challenge });
            }
            Err(TokenError::UseFreshAttestation) => {
                return Err(IntrospectionError::UseFreshAttestation);
            }
            Err(TokenError::Server(e)) => return Err(IntrospectionError::Server(e)),
            Err(_) => {
                return Err(IntrospectionError::Server(StoreError::Other(
                    "unexpected client authentication error".to_owned(),
                )));
            }
        };
        if !client.introspection_allowed() {
            let event = audit_event(
                deps,
                ctx,
                AuditKind::TokenIntrospectionNotAllowed,
                AuditOutcome::Failure,
                AuditActor::Client,
            )
            .client(client.id());
            append_all(uow.as_mut(), vec![event]).await?;
            uow.commit().await?;
            return Err(IntrospectionError::InvalidClient {
                basic_attempted: matches!(auth, ClientAuthentication::Basic { .. }),
            });
        }
        let Some(token) = parse_token(&raw) else {
            return Ok((Introspection::Inactive, client, now));
        };
        let Some((access, _)) = find_active_access(uow.as_mut(), &token, now).await? else {
            return Ok((Introspection::Inactive, client, now));
        };
        // Only a token meant for one of the caller's resource identifiers is active for it
        // (RFC 9701 §5). A token with no audience, or a caller with no identifiers, never matches.
        if !access
            .audiences()
            .iter()
            .any(|a| client.introspection_resources().contains(a))
        {
            return Ok((Introspection::Inactive, client, now));
        }
        let subject = match access.subject() {
            Some(subject) => subject.as_inner().to_string(),
            None => access.client_id().as_inner().clone(),
        };
        let audiences = access
            .audiences()
            .iter()
            .map(|a| a.as_str().to_owned())
            .collect();
        let introspection = Introspection::Active(IntrospectedToken {
            dpop_jkt: access.dpop_jkt().cloned(),
            x5t_s256: access.x5t_s256().cloned(),
            scope: access.scope().clone(),
            client_id: access.client_id().clone(),
            subject,
            issued_at: access.issued_at(),
            expires_at: access.expires_at(),
            issuer: self.own_issuer().to_owned(),
            audiences,
            authorization_details: access.authorization_details().clone(),
            jti: access.jti().map(str::to_owned),
        });
        Ok((introspection, client, now))
    }

    /// Whether the token and revocation endpoints may send CORS headers for `origin`
    /// to a request that names `client_id` (RFC 10017 §6.3.3.4).
    /// `Ok(false)` for an unknown client id, a malformed client id, a disabled or
    /// confidential client, or an origin it has not registered.
    pub async fn cors_allowed(&self, client_id: &str, origin: &Origin) -> Result<bool, StoreError> {
        let Ok(id) = ClientId::try_new(client_id.to_owned()) else {
            return Ok(false);
        };
        let mut uow = self.deps.store.begin().await?;
        let client = uow.clients().find(&id).await?;
        Ok(client.is_some_and(|c| c.allows_origin(origin)))
    }

    /// Returns what the token stands for, or `None` for unknown, malformed, expired or
    /// revoked tokens and for disabled clients. Reads only.
    pub async fn verify_access_token(
        &self,
        token: &str,
    ) -> Result<Option<AccessTokenInfo>, StoreError> {
        let Some(token) = parse_token(token) else {
            return Ok(None);
        };
        let now = self.deps.clock.now();
        let mut uow = self.deps.store.begin().await?;
        let Some((access, _)) = find_active_access(uow.as_mut(), &token, now).await? else {
            return Ok(None);
        };
        Ok(Some(AccessTokenInfo {
            dpop_jkt: access.dpop_jkt().cloned(),
            x5t_s256: access.x5t_s256().cloned(),
            grant_id: access.grant_id(),
            client_id: access.client_id().clone(),
            subject: access.subject().cloned(),
            scope: access.scope().clone(),
            audiences: access.audiences().to_vec(),
            authorization_details: access.authorization_details().clone(),
            issued_at: access.issued_at(),
            expires_at: access.expires_at(),
        }))
    }

    /// Step 3. Returns the request's unit of work with the authenticated client. On failure
    /// the unit of work is dropped and the failure is audited in a new one.
    pub(crate) async fn authenticate_client(
        &self,
        ctx: &RequestContext,
        auth: &ClientAuthentication,
        endpoint: Endpoint,
        dpop_jkt: Option<&Jkt>,
    ) -> Result<AuthenticatedClient, TokenError> {
        if let ClientAuthentication::Extension(presented) = auth {
            return self
                .authenticate_extension(ctx, presented, endpoint, dpop_jkt)
                .await;
        }
        let Some(mut method) = presented_method(auth) else {
            self.fail_authentication(ctx, "missing", None, None).await?;
            return Err(TokenError::InvalidClient {
                basic_attempted: false,
            });
        };
        if let ClientAuthentication::PublicId { client_id } = auth {
            // A client id alone is also how a mutual TLS client presents itself: its
            // registered method decides.
            method = self.registered_certificate_method(client_id).await?;
        }
        let Some(handler) = self.auth_methods.find(&method) else {
            let presented = match auth {
                ClientAuthentication::Basic { client_id, .. }
                | ClientAuthentication::Post { client_id, .. }
                | ClientAuthentication::PublicId { client_id } => Some(client_id.as_str()),
                ClientAuthentication::Assertion { client_id, .. } => client_id.as_deref(),
                ClientAuthentication::Extension(_) | ClientAuthentication::None => None,
            };
            self.fail_authentication(ctx, method.as_str(), presented, Some("method_disabled"))
                .await?;
            return Err(TokenError::InvalidClient {
                basic_attempted: method == TokenEndpointAuthMethod::ClientSecretBasic,
            });
        };
        let (uow, client) = handler.authenticate(self, ctx, auth, endpoint).await?;
        Ok(AuthenticatedClient {
            uow,
            client,
            instance_key: None,
        })
    }

    /// `none`, unless the client is registered with a mutual TLS method (RFC 8705 §2).
    async fn registered_certificate_method(
        &self,
        client_id: &str,
    ) -> Result<TokenEndpointAuthMethod, StoreError> {
        let Ok(id) = ClientId::try_new(client_id.to_owned()) else {
            return Ok(TokenEndpointAuthMethod::None);
        };
        if id.is_metadata_document_url() {
            return Ok(TokenEndpointAuthMethod::None);
        }
        // Read only: dropped (rolled back) right away.
        let mut uow = self.deps.store.begin().await?;
        Ok(match uow.clients().find(&id).await? {
            Some(client)
                if matches!(
                    client.auth_method(),
                    TokenEndpointAuthMethod::TlsClientAuth
                        | TokenEndpointAuthMethod::SelfSignedTlsClientAuth
                ) =>
            {
                client.auth_method()
            }
            _ => TokenEndpointAuthMethod::None,
        })
    }

    /// The secret and public-client checks of `client_secret_basic`, `client_secret_post`
    /// and `none`. Not called for an assertion or for no credentials (`authenticate_client`
    /// handles those first).
    async fn authenticate_presented(
        &self,
        ctx: &RequestContext,
        auth: &ClientAuthentication,
        endpoint: Endpoint,
    ) -> Result<(Box<dyn UnitOfWork>, Client), TokenError> {
        let deps = &self.deps;
        let (method, presented, secret, basic) = match auth {
            ClientAuthentication::Assertion { .. }
            | ClientAuthentication::Extension(_)
            | ClientAuthentication::None => {
                unreachable!("not a secret or public client authentication")
            }
            ClientAuthentication::Basic { client_id, secret } => {
                ("client_secret_basic", Some(client_id), Some(secret), true)
            }
            ClientAuthentication::Post { client_id, secret } => {
                ("client_secret_post", Some(client_id), Some(secret), false)
            }
            ClientAuthentication::PublicId { client_id } => ("none", Some(client_id), None, false),
        };
        let id = presented.and_then(|raw| ClientId::try_new(raw.clone()).ok());
        let mut rejected = false;
        if let Some(id) = &id {
            match deps
                .client_metadata_documents
                .prepare(deps, ctx, id, endpoint.resolve_endpoint())
                .await
            {
                Ok(()) => {}
                Err(ResolveError::Transient) => return Err(TokenError::TemporarilyUnavailable),
                Err(ResolveError::Terminal(_)) => rejected = true,
                Err(ResolveError::Store(e)) => return Err(TokenError::Server(e)),
            }
        }
        let serves_documents = deps.client_metadata_documents.serves(deps);
        let mut uow = deps.store.begin().await?;
        let client = match &id {
            Some(id) if !rejected => uow.clients().find(id).await?,
            _ => None,
        };
        let verified = client.filter(|client| {
            if !client.is_active() {
                return false;
            }
            if client.origin() == ClientOrigin::MetadataDocument && !serves_documents {
                return false;
            }
            match (auth, secret) {
                (ClientAuthentication::PublicId { .. }, _) => {
                    client.client_type() == ClientType::Public && deps.config.allow_public_clients
                }
                (_, Some(secret)) => {
                    let wanted = if basic {
                        TokenEndpointAuthMethod::ClientSecretBasic
                    } else {
                        TokenEndpointAuthMethod::ClientSecretPost
                    };
                    client.auth_method() == wanted
                        && parse_token(secret.expose_secret_ref())
                            .is_some_and(|presented| client.verify_secret(&presented))
                }
                _ => false,
            }
        });
        if let Some(client) = verified {
            return Ok((uow, client));
        }
        drop(uow);
        self.fail_authentication(ctx, method, presented.map(String::as_str), None)
            .await?;
        Err(TokenError::InvalidClient {
            basic_attempted: basic,
        })
    }

    /// Audits a failed client authentication in a new unit of work.
    async fn fail_authentication(
        &self,
        ctx: &RequestContext,
        method: &str,
        presented: Option<&str>,
        reason: Option<&'static str>,
    ) -> Result<(), StoreError> {
        let deps = &self.deps;
        let mut event = audit_event(
            deps,
            ctx,
            AuditKind::ClientAuthenticationFailed,
            AuditOutcome::Failure,
            AuditActor::Client,
        )
        .detail("method", method)
        .detail(
            "client_id_presented",
            presented.map_or_else(|| "null".to_owned(), |id| truncate_chars(id, 64)),
        );
        if let Some(reason) = reason {
            event = event.detail("reason", reason);
        }
        let mut audit_uow = deps.store.begin().await?;
        append_all(audit_uow.as_mut(), vec![event]).await?;
        audit_uow.commit().await
    }

    /// The configured issuer without a trailing `/`, so that `"{issuer}/token"` is the
    /// token endpoint that the metadata advertises.
    pub(crate) fn own_issuer(&self) -> &str {
        self.deps.config.issuer.trim_end_matches('/')
    }

    /// `private_key_jwt` (RFC 7523 §2.2). On rejection the failure is audited in a new unit
    /// of work.
    async fn authenticate_assertion(
        &self,
        ctx: &RequestContext,
        client_id: Option<&str>,
        assertion: &Secret<String>,
        endpoint: Endpoint,
    ) -> Result<(Box<dyn UnitOfWork>, Client), TokenError> {
        let mut presented = client_id.map(str::to_owned);
        match self
            .verify_client_assertion(
                ctx,
                client_id,
                assertion.expose_secret_ref(),
                endpoint,
                &mut presented,
            )
            .await
        {
            Ok(authenticated) => Ok(authenticated),
            Err(AssertionRejected::Request) => Err(TokenError::InvalidRequest),
            Err(AssertionRejected::Unavailable) => Err(TokenError::TemporarilyUnavailable),
            Err(AssertionRejected::Store(e)) => Err(TokenError::Server(e)),
            Err(AssertionRejected::Reason(reason)) => {
                self.fail_authentication(
                    ctx,
                    "private_key_jwt",
                    presented.as_deref(),
                    Some(reason),
                )
                .await?;
                Err(TokenError::InvalidClient {
                    basic_attempted: false,
                })
            }
        }
    }

    /// Steps 1 to 8 of the client assertion check. `presented` is updated with the `iss`
    /// once it has been read.
    ///
    /// No transaction is open while the keys are fetched (D-5). The `jti` is recorded and
    /// committed in a unit of work of its own, so a later failure of the request does not
    /// make the assertion usable again (D-3). The client is then loaded again in the
    /// request's unit of work, which is returned.
    async fn verify_client_assertion(
        &self,
        ctx: &RequestContext,
        client_id: Option<&str>,
        assertion: &str,
        endpoint: Endpoint,
        presented: &mut Option<String>,
    ) -> Result<(Box<dyn UnitOfWork>, Client), AssertionRejected> {
        let deps = &self.deps;
        let issuer = self.own_issuer();
        let claims = jwt::peek_unverified(assertion, ASSERTION_MAX_LEN)
            .map_err(|_| AssertionRejected::from("malformed"))?;
        let (Some(iss), Some(sub)) = (claims.iss, claims.sub) else {
            return Err("malformed".into());
        };
        *presented = Some(iss.clone());
        if iss != sub {
            return Err("subject_mismatch".into());
        }
        if client_id.is_some_and(|given| given != iss) {
            return Err(AssertionRejected::Request);
        }
        let Ok(id) = ClientId::try_new(iss.clone()) else {
            return Err("unknown_client".into());
        };
        match deps
            .client_metadata_documents
            .prepare(deps, ctx, &id, endpoint.resolve_endpoint())
            .await
        {
            Ok(()) => {}
            Err(ResolveError::Transient) => return Err(AssertionRejected::Unavailable),
            Err(ResolveError::Terminal(_)) => {
                return Err("metadata_document_rejected".into());
            }
            Err(ResolveError::Store(e)) => return Err(AssertionRejected::Store(e)),
        }
        let serves_documents = deps.client_metadata_documents.serves(deps);
        let client = {
            // Read only: dropped (rolled back) before the keys are fetched.
            let mut uow = deps.store.begin().await?;
            uow.clients().find(&id).await?
        };
        let client = check_assertion_client(client, serves_documents)?;
        let fapi = client.security_profile() == Some(SecurityProfile::Fapi2);
        if fapi {
            crate::assertion::check_fapi2_assertion_alg(assertion)
                .map_err(|e| AssertionRejected::from(e.reason()))?;
        }
        let Some(keys) = client.keys() else {
            return Err("invalid_jwks".into());
        };
        // A FAPI client names the issuer string only. Others may also name the token endpoint
        // and this endpoint, and (RFC 8705 §5) their aliases.
        let mut audiences = vec![issuer.to_owned()];
        if !fapi {
            let mut endpoints = vec![Endpoint::Token];
            if !matches!(endpoint, Endpoint::Token) {
                endpoints.push(endpoint);
            }
            let bases = [Some(issuer), deps.config.effective_mtls_base_url()];
            for base in bases.into_iter().flatten() {
                audiences.extend(endpoints.iter().map(|e| e.url(base)));
            }
        }
        let audiences: Vec<&str> = audiences.iter().map(String::as_str).collect();
        let expected = Expected {
            issuer: &iss,
            subject: Some(&iss),
            audiences: &audiences,
            single_audience: fapi,
        };
        let verified = deps
            .jwks
            .verify_with(
                keys,
                |keys| verify_assertion(assertion, keys.keys(), &expected, deps.clock.now()),
                |e| matches!(e, AssertionError::KeyNotFound),
            )
            .await
            .map_err(|e| AssertionRejected::from(keyed_failure_reason(&e)))?;
        let used = UsedAssertion {
            kind: AssertionKind::ClientAuthentication,
            issuer: iss,
            jti: verified.jti,
            expires_at: verified.exp + ASSERTION_LEEWAY,
        };
        let mut record_uow = deps.store.begin().await?;
        if record_uow.used_assertions().record(&used).await? == RecordOutcome::Replayed {
            return Err("replay".into());
        }
        record_uow.commit().await?;
        let mut uow = deps.store.begin().await?;
        let current = check_assertion_client(uow.clients().find(&id).await?, serves_documents)?;
        if current.keys() != client.keys() {
            return Err("client_changed".into());
        }
        Ok((uow, current))
    }

    fn expires_in(&self) -> u64 {
        u64::try_from(self.deps.config.access_token_ttl.whole_seconds()).unwrap_or(0)
    }

    /// A `token.issued` event without the grant-specific details.
    /// `access` is what the access token was bound to, which can differ from the request's binding
    /// (a refresh of a certificate-bound token).
    fn issued_event(
        &self,
        ctx: &RequestContext,
        client: &Client,
        grant: &Grant,
        access: SenderBinding<'_>,
    ) -> AuditEvent {
        let mut event = audit_event(
            &self.deps,
            ctx,
            AuditKind::TokenIssued,
            AuditOutcome::Success,
            AuditActor::Client,
        )
        .client(client.id());
        if let Some(subject) = grant.subject() {
            event = event.subject(subject);
        }
        if let SenderBinding::Certificate(x5t) = access {
            event = event.detail("x5t_s256", x5t.as_str());
        }
        event
    }

    /// Commits the replay audit and the revocation of the grant, then returns the error.
    async fn finish_replay(
        &self,
        ctx: &RequestContext,
        mut uow: Box<dyn UnitOfWork>,
        replay: Vec<AuditEvent>,
        grant_id: GrantId,
        reason: RevocationReason,
    ) -> TokenError {
        let result: Result<(), StoreError> = async {
            let deps = &self.deps;
            let mut events = replay;
            if let Some(mut grant) = uow.grants().find_for_update(grant_id).await? {
                grant.revoke(reason, deps.clock.now());
                let revoked = grant_events(deps, ctx, &mut grant, AuditActor::Client);
                if !revoked.is_empty() {
                    uow.grants().update(&grant).await?;
                    events.extend(revoked);
                }
            }
            append_all(uow.as_mut(), events).await?;
            uow.commit().await
        }
        .await;
        match result {
            Ok(()) => TokenError::InvalidGrant,
            Err(e) => TokenError::Server(e),
        }
    }

    /// Commits only the audit of a rejected assertion, dropping `uow`. A client
    /// authentication `jti` was committed already and stays recorded.
    async fn finish_rejected(
        &self,
        _ctx: &RequestContext,
        uow: Box<dyn UnitOfWork>,
        audit: AuditEvent,
        error: TokenError,
    ) -> TokenError {
        drop(uow);
        let result: Result<(), StoreError> = async {
            let mut audit_uow = self.deps.store.begin().await?;
            append_all(audit_uow.as_mut(), vec![audit]).await?;
            audit_uow.commit().await
        }
        .await;
        match result {
            Ok(()) => error,
            Err(e) => TokenError::Server(e),
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the arguments mirror GrantHandler::handle"
    )]
    async fn authorization_code(
        &self,
        ctx: &RequestContext,
        uow: &mut dyn UnitOfWork,
        client: &Client,
        request: &TokenRequest,
        signers: &PreparedSigners,
        binding: SenderBinding<'_>,
        instance_key: Option<&Jkt>,
    ) -> Result<Step, TokenError> {
        let deps = &self.deps;
        let now = deps.clock.now();
        let raw = request.code.as_deref().ok_or(TokenError::InvalidRequest)?;
        let raw_verifier = request
            .code_verifier
            .as_deref()
            .ok_or(TokenError::InvalidGrant)?;
        let code_token = parse_token(raw).ok_or(TokenError::InvalidGrant)?;
        let code_verifier = CodeVerifier::try_new(Secret::new(raw_verifier.to_owned()))
            .map_err(|_| TokenError::InvalidGrant)?;
        let mut code = uow
            .authorization_codes()
            .find_for_update(&code_token.hash())
            .await?
            .ok_or(TokenError::InvalidGrant)?;
        let redirect_uri = match request.redirect_uri.as_deref() {
            Some(raw) => {
                Some(RedirectUri::try_new(raw.to_owned()).map_err(|_| TokenError::InvalidGrant)?)
            }
            None => None,
        };
        // Checked before redeem: a wrong key must not consume the code (design 5.4, code key binding).
        if !dpop_matches(code.dpop_jkt(), binding.dpop()) {
            return Err(TokenError::InvalidGrant);
        }
        let grant_id = GrantId::new(new_uuid_v7(deps.clock.as_ref(), deps.random.as_ref()));
        match code.redeem(
            client.id(),
            redirect_uri.as_ref(),
            &code_verifier,
            grant_id,
            now,
        ) {
            Ok(()) => {}
            Err(RedeemCodeError::Replayed { grant_id }) => {
                return Ok(Step::Replay {
                    events: code_events(deps, ctx, &mut code),
                    grant_id,
                    reason: RevocationReason::CodeReplay,
                });
            }
            Err(_) => return Err(TokenError::InvalidGrant),
        }
        // Failing here returns without commit, so the code stays unused.
        let details = narrow(
            request.authorization_details.as_deref(),
            code.authorization_details(),
            client,
            deps.authorization_details.as_ref(),
        )
        .map_err(TokenError::InvalidAuthorizationDetails)?;
        // The grant keeps the elements of the code; the tokens get the completed ones.
        let issued_details = enrich_details(
            details,
            deps.authorization_details.as_ref(),
            AuthorizationDetailEnrichContext::new(client.id(), Some(code.subject()))
                .with_issuer_state(code.issuer_state().map(IssuerState::as_str))
                .with_grant_type(&GrantType::AuthorizationCode),
        )
        .await?;
        let audiences = resolve_audiences(
            &request.resources,
            &issued_details.locations(),
            code.resources(),
            client.access_token_audiences(),
            client.access_token_format() == AccessTokenFormat::Jwt,
        )?;
        // The grant keeps all the elements of the code, not only the ones issued now.
        let grant = Grant::from_authorization_code(grant_id, &code, now);
        // The grant goes first: tokens and the code reference it.
        uow.grants().insert(&grant).await?;
        uow.authorization_codes().update(&code).await?;
        let response = match self
            .issue_tokens(
                ctx,
                uow,
                client,
                &grant,
                (grant.scope().clone(), audiences, issued_details),
                true,
                IssueAt {
                    grant_type: &GrantType::AuthorizationCode,
                    now,
                    signers,
                    access: binding,
                    refresh: refresh_binding(client, binding),
                    instance_jkt: instance_key,
                },
            )
            .await
        {
            Ok(response) => response,
            Err(error) => return error.into_step(),
        };
        Ok(self.issued(ctx, client, &grant, response, binding))
    }

    /// Device Authorization Grant (RFC 8628 §3.4 and §3.5).
    #[expect(
        clippy::too_many_arguments,
        reason = "the arguments mirror GrantHandler::handle"
    )]
    async fn device_code(
        &self,
        ctx: &RequestContext,
        uow: &mut dyn UnitOfWork,
        client: &Client,
        request: &TokenRequest,
        signers: &PreparedSigners,
        binding: SenderBinding<'_>,
        instance_key: Option<&Jkt>,
    ) -> Result<Step, TokenError> {
        let deps = &self.deps;
        let now = deps.clock.now();
        let raw = request
            .device_code
            .as_deref()
            .ok_or(TokenError::InvalidRequest)?;
        let code_token = parse_token(raw).ok_or(TokenError::InvalidGrant)?;
        let mut authorization = uow
            .device_authorizations()
            .find_for_update(&code_token.hash())
            .await?
            .ok_or(TokenError::InvalidGrant)?;
        let grant_id = GrantId::new(new_uuid_v7(deps.clock.as_ref(), deps.random.as_ref()));
        // The errors returned below commit nothing: the code stays as it was.
        let subject = match authorization.poll(client.id(), grant_id, now) {
            PollOutcome::Redeemed { subject } => subject,
            PollOutcome::Rejected => return Err(TokenError::InvalidGrant),
            // The issued grant is left alone: only the audit is committed.
            PollOutcome::Replayed { .. } => {
                let audit = device_events(deps, ctx, &mut authorization, None).pop();
                return match audit {
                    Some(audit) => Ok(Step::Refused {
                        audit: Box::new(audit),
                        error: TokenError::InvalidGrant,
                    }),
                    None => Err(TokenError::InvalidGrant),
                };
            }
            PollOutcome::Expired => return Err(TokenError::ExpiredToken),
            PollOutcome::Denied => return Err(TokenError::AccessDenied),
            outcome @ (PollOutcome::SlowDown | PollOutcome::Pending) => {
                uow.device_authorizations().update(&authorization).await?;
                return Ok(Step::RejectedCommitted {
                    audit: Vec::new(),
                    error: if outcome == PollOutcome::SlowDown {
                        TokenError::SlowDown
                    } else {
                        TokenError::AuthorizationPending
                    },
                });
            }
        };
        if !deps.authenticator.is_active(uow, &subject).await? {
            return Err(TokenError::InvalidGrant);
        }
        // Failing here returns without commit, so the code stays unused.
        let details = narrow(
            request.authorization_details.as_deref(),
            authorization.authorization_details(),
            client,
            deps.authorization_details.as_ref(),
        )
        .map_err(TokenError::InvalidAuthorizationDetails)?;
        let issued_details = enrich_details(
            details,
            deps.authorization_details.as_ref(),
            AuthorizationDetailEnrichContext::new(client.id(), Some(&subject))
                .with_grant_type(&GrantType::DeviceCode),
        )
        .await?;
        let audiences = resolve_audiences(
            &request.resources,
            &issued_details.locations(),
            &authorization.target_resources(),
            client.access_token_audiences(),
            client.access_token_format() == AccessTokenFormat::Jwt,
        )?;
        let grant = Grant::from_device_authorization(grant_id, &authorization, subject, now);
        // The grant goes first: tokens and the code reference it.
        uow.grants().insert(&grant).await?;
        uow.device_authorizations().update(&authorization).await?;
        let response = match self
            .issue_tokens(
                ctx,
                uow,
                client,
                &grant,
                (grant.scope().clone(), audiences, issued_details),
                true,
                IssueAt {
                    grant_type: &GrantType::DeviceCode,
                    now,
                    signers,
                    access: binding,
                    refresh: refresh_binding(client, binding),
                    instance_jkt: instance_key,
                },
            )
            .await
        {
            Ok(response) => response,
            Err(error) => return error.into_step(),
        };
        Ok(self.issued(ctx, client, &grant, response, binding))
    }

    /// Pre-Authorized Code grant (OID4VCI 1.0 §3.5).
    #[expect(
        clippy::too_many_arguments,
        reason = "the arguments mirror GrantHandler::handle"
    )]
    async fn pre_authorized_code(
        &self,
        ctx: &RequestContext,
        uow: &mut dyn UnitOfWork,
        client: &Client,
        request: &TokenRequest,
        signers: &PreparedSigners,
        binding: SenderBinding<'_>,
        instance_key: Option<&Jkt>,
    ) -> Result<Step, TokenError> {
        let deps = &self.deps;
        let now = deps.clock.now();
        let raw = request
            .pre_authorized_code
            .as_deref()
            .ok_or(TokenError::InvalidRequest)?;
        // These belong to other grants; `scope` and `authorization_details` are fixed by the offer.
        if request.code.is_some()
            || request.redirect_uri.is_some()
            || request.code_verifier.is_some()
            || request.refresh_token.is_some()
            || request.assertion.is_some()
            || request.scope.is_some()
            || request.authorization_details.is_some()
        {
            return Err(TokenError::InvalidRequest);
        }
        let credential = client
            .authorization_details_types()
            .iter()
            .any(|t| t.as_str() == "openid_credential");
        if !credential {
            return Err(TokenError::UnauthorizedClient);
        }
        let code_token = parse_token(raw).ok_or(TokenError::InvalidGrant)?;
        let code_hash = code_token.hash();
        let mut code = uow
            .pre_authorized_codes()
            .find_for_update(&code_hash)
            .await?
            .ok_or(TokenError::InvalidGrant)?;
        let grant_id = GrantId::new(new_uuid_v7(deps.clock.as_ref(), deps.random.as_ref()));
        match code.redeem(client.id(), request.tx_code.as_deref(), grant_id, now) {
            RedeemOutcome::Redeemed => {}
            RedeemOutcome::Replayed { grant_id } => {
                return Ok(Step::Replay {
                    events: pre_authorized_code_events(deps, ctx, &mut code),
                    grant_id,
                    reason: RevocationReason::CodeReplay,
                });
            }
            RedeemOutcome::TxCodeMismatch { .. } => {
                // The count must survive the rejection, so it is committed with the audit.
                uow.pre_authorized_codes().update(&code).await?;
                let mut audit = pre_authorized_code_events(deps, ctx, &mut code);
                audit.push(
                    audit_event(
                        deps,
                        ctx,
                        AuditKind::TokenRejected,
                        AuditOutcome::Failure,
                        AuditActor::Client,
                    )
                    .client(client.id())
                    .detail("grant_type", GrantType::PreAuthorizedCode.as_str())
                    .detail("reason", "tx_code_mismatch"),
                );
                return Ok(Step::RejectedCommitted {
                    audit,
                    error: TokenError::InvalidGrant,
                });
            }
            RedeemOutcome::TxCodePresence => return Err(TokenError::InvalidRequest),
            RedeemOutcome::Rejected => return Err(TokenError::InvalidGrant),
        }
        let subject = code.subject().clone();
        let elements = code
            .credential_configuration_ids()
            .iter()
            .map(|id| {
                let mut object = serde_json::Map::new();
                object.insert("type".to_owned(), "openid_credential".into());
                object.insert("credential_configuration_id".to_owned(), id.clone().into());
                AuthorizationDetail::from_object(object)
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| TokenError::Server(StoreError::Other("invalid offered element".into())))?;
        let details = AuthorizationDetails::from_details(elements);
        let issued_details = enrich_details(
            details.clone(),
            deps.authorization_details.as_ref(),
            AuthorizationDetailEnrichContext::new(client.id(), Some(&subject))
                .with_grant_type(&GrantType::PreAuthorizedCode),
        )
        .await?;
        let audiences = resolve_audiences(
            &request.resources,
            &issued_details.locations(),
            client.access_token_audiences(),
            client.access_token_audiences(),
            client.access_token_format() == AccessTokenFormat::Jwt,
        )?;
        let grant = Grant::from_pre_authorized_code(
            grant_id,
            code_hash,
            client.id().clone(),
            subject,
            audiences.clone(),
            details,
            now,
        );
        // The grant goes first: the code references it.
        uow.grants().insert(&grant).await?;
        uow.pre_authorized_codes().update(&code).await?;
        let response = match self
            .issue_tokens(
                ctx,
                uow,
                client,
                &grant,
                (ScopeSet::empty(), audiences, issued_details),
                true,
                IssueAt {
                    grant_type: &GrantType::PreAuthorizedCode,
                    now,
                    signers,
                    access: binding,
                    refresh: refresh_binding(client, binding),
                    instance_jkt: instance_key,
                },
            )
            .await
        {
            Ok(response) => response,
            Err(error) => return error.into_step(),
        };
        Ok(self.issued(ctx, client, &grant, response, binding))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the arguments mirror GrantHandler::handle"
    )]
    async fn client_credentials(
        &self,
        ctx: &RequestContext,
        uow: &mut dyn UnitOfWork,
        client: &Client,
        request: &TokenRequest,
        signers: &PreparedSigners,
        binding: SenderBinding<'_>,
        instance_key: Option<&Jkt>,
    ) -> Result<Step, TokenError> {
        let deps = &self.deps;
        let now = deps.clock.now();
        let requested = match request.scope.as_deref() {
            Some(raw) => Some(ScopeSet::parse(raw).map_err(|_| TokenError::InvalidScope)?),
            None => None,
        };
        let scope = client
            .resolve_scope(requested.as_ref())
            .map_err(|_| TokenError::InvalidScope)?;
        let details = self.new_details(client, request, GrantType::ClientCredentials)?;
        let audiences = self.client_audiences(client, request, &details)?;
        let grant_id = GrantId::new(new_uuid_v7(deps.clock.as_ref(), deps.random.as_ref()));
        let grant = Grant::for_client_credentials(
            grant_id,
            client.id().clone(),
            scope.clone(),
            audiences.clone(),
            details.clone(),
            now,
        );
        uow.grants().insert(&grant).await?;
        uow.clients().mark_used(client.id(), now).await?;
        let issued_details = enrich_details(
            details,
            deps.authorization_details.as_ref(),
            AuthorizationDetailEnrichContext::new(client.id(), None)
                .with_grant_type(&GrantType::ClientCredentials),
        )
        .await?;
        let response = match self
            .issue_tokens(
                ctx,
                uow,
                client,
                &grant,
                (scope, audiences, issued_details),
                false,
                IssueAt {
                    grant_type: &GrantType::ClientCredentials,
                    now,
                    signers,
                    access: binding,
                    refresh: SenderBinding::None,
                    instance_jkt: instance_key,
                },
            )
            .await
        {
            Ok(response) => response,
            Err(error) => return error.into_step(),
        };
        Ok(self.issued(ctx, client, &grant, response, binding))
    }

    /// RFC 7523 jwt-bearer grant: an assertion from a trusted external issuer.
    #[expect(
        clippy::too_many_arguments,
        reason = "the arguments mirror GrantHandler::handle"
    )]
    async fn jwt_bearer(
        &self,
        ctx: &RequestContext,
        uow: &mut dyn UnitOfWork,
        client: &Client,
        request: &TokenRequest,
        signers: &PreparedSigners,
        binding: SenderBinding<'_>,
        instance_key: Option<&Jkt>,
        external: Option<&ExternalAssertion>,
    ) -> Result<Step, TokenError> {
        let deps = &self.deps;
        let assertion = request
            .assertion
            .as_deref()
            .ok_or(TokenError::InvalidRequest)?;
        // Scope, audience and elements are resolved before the assertion is checked: once its
        // `jti` is recorded, only a server error may fail the request (D-3).
        let requested = match request.scope.as_deref() {
            Some(raw) => Some(ScopeSet::parse(raw).map_err(|_| TokenError::InvalidScope)?),
            None => None,
        };
        let scope = client
            .resolve_scope(requested.as_ref())
            .map_err(|_| TokenError::InvalidScope)?;
        let details = self.new_details(client, request, GrantType::JwtBearer)?;
        let audiences = self.client_audiences(client, request, &details)?;
        let mut presented: Option<String> = None;
        let verified = match self
            .verify_external_assertion(uow, client, assertion, external, &mut presented)
            .await
        {
            Ok(verified) => verified,
            Err(AssertionRejected::Reason(reason)) => {
                let audit = audit_event(
                    deps,
                    ctx,
                    AuditKind::AssertionRejected,
                    AuditOutcome::Failure,
                    AuditActor::Client,
                )
                .client(client.id())
                .detail(
                    "issuer_presented",
                    presented.map_or_else(|| "null".to_owned(), |iss| truncate_chars(&iss, 64)),
                )
                .detail("reason", reason);
                return Ok(Step::Rejected {
                    audit: Box::new(audit),
                });
            }
            Err(AssertionRejected::Request) => return Err(TokenError::InvalidRequest),
            Err(AssertionRejected::Unavailable) => return Err(TokenError::TemporarilyUnavailable),
            Err(AssertionRejected::Store(e)) => return Err(e.into()),
        };
        let now = deps.clock.now();
        let grant_id = GrantId::new(new_uuid_v7(deps.clock.as_ref(), deps.random.as_ref()));
        let subject = Subject::from(verified.user_id);
        let grant = Grant::for_jwt_bearer(
            grant_id,
            client.id().clone(),
            subject.clone(),
            scope.clone(),
            audiences.clone(),
            details.clone(),
            now,
        );
        uow.grants().insert(&grant).await?;
        uow.clients().mark_used(client.id(), now).await?;
        let issued_details = enrich_details(
            details,
            deps.authorization_details.as_ref(),
            AuthorizationDetailEnrichContext::new(client.id(), Some(&subject))
                .with_grant_type(&GrantType::JwtBearer),
        )
        .await?;
        let response = match self
            .issue_tokens(
                ctx,
                uow,
                client,
                &grant,
                (scope, audiences, issued_details),
                false,
                IssueAt {
                    grant_type: &GrantType::JwtBearer,
                    now,
                    signers,
                    access: binding,
                    refresh: SenderBinding::None,
                    instance_jkt: instance_key,
                },
            )
            .await
        {
            Ok(response) => response,
            Err(error) => return error.into_step(),
        };
        let audit = self
            .issued_event(ctx, client, &grant, binding)
            .detail("issuer", verified.issuer);
        Ok(Step::Issued {
            audit: Box::new(audit),
            grant_id: *grant.id(),
            response,
        })
    }

    /// Verifies the assertion and maps its subject to an active user.
    async fn verify_external_assertion(
        &self,
        uow: &mut dyn UnitOfWork,
        client: &Client,
        assertion: &str,
        external: Option<&ExternalAssertion>,
        presented: &mut Option<String>,
    ) -> Result<ExternalIdentity, AssertionRejected> {
        let deps = &self.deps;
        let claims = jwt::peek_unverified(assertion, ASSERTION_MAX_LEN)
            .map_err(|_| AssertionRejected::from("malformed"))?;
        let Some(iss) = claims.iss else {
            return Err("malformed".into());
        };
        *presented = Some(iss.clone());
        let Ok(issuer_id) = IssuerId::try_new(iss.clone()) else {
            return Err("malformed".into());
        };
        let Some(issuer) = uow.trusted_issuers().find(&issuer_id).await? else {
            return Err("unknown_issuer".into());
        };
        if !issuer.is_active() {
            return Err("issuer_disabled".into());
        }
        if !issuer.allows_client(client.id()) {
            return Err("client_not_allowed".into());
        }
        if client.security_profile() == Some(SecurityProfile::Fapi2) {
            crate::assertion::check_fapi2_assertion_alg(assertion)
                .map_err(|e| AssertionRejected::from(e.reason()))?;
        }
        let verified = match issuer.keys() {
            ClientKeys::Jwks(_) => {
                self.verify_external_signature(issuer.keys(), &iss, assertion)
                    .await?
            }
            // Verified before this unit of work: only if the issuer's keys are still those.
            keys @ ClientKeys::JwksUri(_) => external
                .filter(|e| e.issuer == issuer_id && e.keys == *keys)
                .ok_or(AssertionRejected::Reason("issuer_changed"))?
                .result
                .clone()?,
        };
        let Ok(subject) = ExternalSubject::try_new(verified.subject.clone()) else {
            return Err("malformed".into());
        };
        let Some(user_id) = deps
            .subject_resolver
            .resolve(uow, &issuer, &subject)
            .await?
        else {
            return Err("unknown_subject".into());
        };
        match uow.users().find(user_id).await? {
            Some(user) if user.is_active() => {}
            _ => return Err("user_disabled".into()),
        }
        let used = UsedAssertion {
            kind: AssertionKind::AuthorizationGrant,
            issuer: verified.issuer.clone(),
            jti: verified.jti,
            expires_at: verified.exp + ASSERTION_LEEWAY,
        };
        match uow.used_assertions().record(&used).await? {
            RecordOutcome::Recorded => Ok(ExternalIdentity {
                issuer: verified.issuer,
                user_id,
            }),
            RecordOutcome::Replayed => Err("replay".into()),
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the arguments mirror GrantHandler::handle"
    )]
    async fn refresh_token(
        &self,
        ctx: &RequestContext,
        uow: &mut dyn UnitOfWork,
        client: &Client,
        request: &TokenRequest,
        signers: &PreparedSigners,
        binding: SenderBinding<'_>,
        instance_key: Option<&Jkt>,
    ) -> Result<Step, TokenError> {
        let deps = &self.deps;
        let now = deps.clock.now();
        let raw = request
            .refresh_token
            .as_deref()
            .ok_or(TokenError::InvalidRequest)?;
        let presented = parse_token(raw).ok_or(TokenError::InvalidGrant)?;
        let mut old = uow
            .refresh_tokens()
            .find_for_update(&presented.hash())
            .await?
            .ok_or(TokenError::InvalidGrant)?;
        if !dpop_matches(old.dpop_jkt(), binding.dpop()) {
            return Err(TokenError::InvalidGrant);
        }
        // The certificate itself, not `binding`: a proof does not stand in for it (RFC 8705 §3).
        let certificate = ctx
            .client_certificate
            .as_deref()
            .map(ClientCertificate::thumbprint);
        if old
            .x5t_s256()
            .is_some_and(|bound| certificate.as_ref() != Some(bound))
        {
            return Err(TokenError::InvalidGrant);
        }
        // A token bound to a client instance key (extension client authentication) is refreshed
        // only by the same key.
        if old.instance_jkt().is_some() && old.instance_jkt() != instance_key {
            let audit = audit_event(
                deps,
                ctx,
                AuditKind::TokenRejected,
                AuditOutcome::Failure,
                AuditActor::Client,
            )
            .client(client.id())
            .detail("grant_type", GrantType::RefreshToken.as_str())
            .detail("reason", "instance_key_mismatch");
            return Ok(Step::Rejected {
                audit: Box::new(audit),
            });
        }
        let rotate = !is_sender_constrained(&old, client);
        let used = if rotate {
            old.rotate(client.id(), now)
        } else {
            old.use_in_place(client.id(), now)
        };
        match used {
            Ok(()) => {}
            Err(RotateRefreshTokenError::Replayed { grant_id }) => {
                return Ok(Step::Replay {
                    events: refresh_events(deps, ctx, &mut old),
                    grant_id,
                    reason: RevocationReason::RefreshTokenReplay,
                });
            }
            Err(_) => return Err(TokenError::InvalidGrant),
        }
        let grant = uow
            .grants()
            .find_for_update(old.grant_id())
            .await?
            .filter(Grant::is_active)
            .ok_or(TokenError::InvalidGrant)?;
        // Returned as an error, so nothing is committed (F-9).
        if let Some(limit) = deps
            .config
            .refresh_token_max_lifetime
            .and_then(|max| grant.created_at().checked_add(max))
            && now >= limit
        {
            return Err(TokenError::InvalidGrant);
        }
        let scope = match request.scope.as_deref() {
            None => grant.scope().clone(),
            Some(raw) => {
                let scope = ScopeSet::parse(raw).map_err(|_| TokenError::InvalidScope)?;
                if !scope.is_subset(grant.scope()) {
                    return Err(TokenError::InvalidScope);
                }
                scope
            }
        };
        // Narrowing here does not change the grant.
        let details = narrow(
            request.authorization_details.as_deref(),
            grant.authorization_details(),
            client,
            deps.authorization_details.as_ref(),
        )
        .map_err(TokenError::InvalidAuthorizationDetails)?;
        // The grant is not updated: the elements are completed again on every issuance.
        let issued_details = enrich_details(
            details,
            deps.authorization_details.as_ref(),
            AuthorizationDetailEnrichContext::new(client.id(), grant.subject())
                .with_issuer_state(grant.issuer_state().map(IssuerState::as_str))
                .with_grant_type(&origin_grant_type(grant.origin())),
        )
        .await?;
        let audiences = resolve_audiences(
            &request.resources,
            &issued_details.locations(),
            grant.resources(),
            client.access_token_audiences(),
            client.access_token_format() == AccessTokenFormat::Jwt,
        )?;
        // A token bound to a certificate stays bound when the client no longer asks for it.
        let access = match (binding, old.x5t_s256()) {
            (SenderBinding::None, Some(x5t)) => SenderBinding::Certificate(x5t),
            _ => binding,
        };
        let response = match self
            .issue_tokens(
                ctx,
                uow,
                client,
                &grant,
                (scope, audiences, issued_details),
                rotate,
                IssueAt {
                    grant_type: &GrantType::RefreshToken,
                    now,
                    signers,
                    access,
                    refresh: match (old.dpop_jkt(), old.x5t_s256()) {
                        (Some(jkt), _) => SenderBinding::Dpop(jkt),
                        (None, Some(x5t)) => SenderBinding::Certificate(x5t),
                        (None, None) => refresh_binding(client, binding),
                    },
                    instance_jkt: old.instance_jkt(),
                },
            )
            .await
        {
            Ok(response) => response,
            Err(error) => return error.into_step(),
        };
        if rotate {
            uow.refresh_tokens().update(&old).await?;
        }
        Ok(self.issued(ctx, client, &grant, response, access))
    }

    /// Creates and stores the access token for `(scope, audiences, details)` (and the refresh token
    /// when `refresh` and the client may use it).
    // the context, the unit of work, the client, the grant and its three outputs are all needed
    // together; grouping them would only add a type used here
    #[allow(clippy::too_many_arguments)]
    async fn issue_tokens(
        &self,
        ctx: &RequestContext,
        uow: &mut dyn UnitOfWork,
        client: &Client,
        grant: &Grant,
        (scope, audiences, details): (ScopeSet, Vec<ResourceUri>, AuthorizationDetails),
        refresh: bool,
        at: IssueAt<'_>,
    ) -> Result<TokenResponse, IssueError> {
        let deps = &self.deps;
        let now = at.now;
        let mut jti = None;
        let access = match client.access_token_format() {
            AccessTokenFormat::Opaque => new_opaque_token(deps.random.as_ref()),
            AccessTokenFormat::Jwt => {
                let issued = self
                    .issue_access_jwt(ctx, uow, client, grant, (&scope, &audiences, &details), at)
                    .await?;
                jti = Some(issued.jti);
                issued.token
            }
        };
        let mut record = AccessToken::issue(
            access.hash(),
            grant,
            scope.clone(),
            audiences.clone(),
            details.clone(),
            at.access.dpop().cloned(),
            now,
            deps.config.access_token_ttl,
        )
        .map_err(domain_failure)?;
        if let SenderBinding::Certificate(x5t) = at.access {
            record = record
                .with_certificate(x5t.clone())
                .map_err(domain_failure)?;
        }
        if let Some(jti) = jti {
            record = record.with_jti(jti).map_err(domain_failure)?;
        }
        uow.access_tokens().insert(&record).await?;
        let mut refresh_token = None;
        if refresh
            && client.supports_grant(&GrantType::RefreshToken)
            && self.grants.is_registered(GrantType::RefreshToken)
        {
            let token = new_opaque_token(deps.random.as_ref());
            let mut record = RefreshToken::issue(
                token.hash(),
                grant,
                now,
                deps.config.refresh_token_ttl,
                deps.config.refresh_token_max_lifetime,
                at.refresh.dpop().cloned(),
                at.instance_jkt.cloned(),
            )
            .map_err(domain_failure)?;
            if let SenderBinding::Certificate(x5t) = at.refresh {
                record = record
                    .with_certificate(x5t.clone())
                    .map_err(domain_failure)?;
            }
            uow.refresh_tokens().insert(&record).await?;
            refresh_token = Some(token);
        }
        Ok(TokenResponse {
            access_token: access,
            token_type: if at.access.dpop().is_some() {
                "DPoP"
            } else {
                "Bearer"
            },
            expires_in: self.expires_in(),
            refresh_token,
            scope,
            audiences,
            authorization_details: details,
        })
    }

    /// The elements of a token request that grants them by itself (client_credentials and
    /// jwt-bearer). No element when the parameter is omitted.
    fn new_details(
        &self,
        client: &Client,
        request: &TokenRequest,
        grant_type: GrantType,
    ) -> Result<AuthorizationDetails, TokenError> {
        let Some(raw) = request.authorization_details.as_deref() else {
            return Ok(AuthorizationDetails::none());
        };
        validate_new(
            raw,
            client,
            self.deps.authorization_details.as_ref(),
            AuthorizationDetailStage::TokenRequest { grant_type },
        )
        .map_err(TokenError::InvalidAuthorizationDetails)
    }

    /// The audience for a grant that has no stored target resources (client_credentials and
    /// jwt-bearer): the `resource` values must be in the client's allow list.
    fn client_audiences(
        &self,
        client: &Client,
        request: &TokenRequest,
        details: &AuthorizationDetails,
    ) -> Result<Vec<ResourceUri>, TokenError> {
        let allowed = client.access_token_audiences();
        resolve_audiences(
            &request.resources,
            &details.locations(),
            allowed,
            allowed,
            client.access_token_format() == AccessTokenFormat::Jwt,
        )
    }

    /// An RFC 9068 JWT access token. Signs with a key taken out beforehand (never touches the
    /// store).
    async fn issue_access_jwt(
        &self,
        ctx: &RequestContext,
        uow: &mut dyn UnitOfWork,
        client: &Client,
        grant: &Grant,
        (scope, audiences, details): (&ScopeSet, &[ResourceUri], &AuthorizationDetails),
        at: IssueAt<'_>,
    ) -> Result<IssuedAccessJwt, IssueError> {
        let deps = &self.deps;
        let aud = match audiences {
            [] => {
                return Err(TokenError::Server(StoreError::Other(
                    "jwt access token client has no audience".to_owned(),
                ))
                .into());
            }
            [one] => Audience::One(one.as_str().to_owned()),
            many => Audience::Many(many.iter().map(|a| a.as_str().to_owned()).collect()),
        };
        let mut bytes = [0u8; 16];
        deps.random.fill_bytes(&mut bytes);
        let jti = uuid::Builder::from_random_bytes(bytes)
            .into_uuid()
            .to_string();
        let scope = scope.to_string();
        let claims = Claims {
            registered: RegisteredClaims {
                iss: Some(self.own_issuer().to_owned()),
                sub: Some(match grant.subject() {
                    Some(subject) => subject.as_inner().to_string(),
                    None => client.id().as_inner().clone(),
                }),
                aud: Some(aud),
                exp: Some(at.now.saturating_add(deps.config.access_token_ttl)),
                nbf: None,
                iat: Some(at.now),
                jti: Some(jti.clone()),
            },
            custom: AccessTokenClaims {
                client_id: client.id().as_inner().clone(),
                scope: (!scope.is_empty()).then_some(scope),
                authorization_details: (!details.is_empty()).then(|| details.to_json()),
                cnf: at.access.confirmation(),
            },
        };
        let key = at
            .signers
            .get(client.access_token_signing_alg())
            .map_err(|u| TokenError::Server(StoreError::Other(signer_message(u))))?;
        let jwt =
            SigningKeyService::encode_jwt(key, &claims, Some(ACCESS_TOKEN_TYP)).map_err(|e| {
                TokenError::Server(StoreError::Other(format!(
                    "access token signing failed: {e}"
                )))
            })?;
        let mut servers = uow.resource_servers().find_many(audiences).await?;
        let token = match servers.pop() {
            None => {
                if !within_issue_limit(jwt.len()) {
                    return Err(too_long().into());
                }
                jwt
            }
            Some(_) if audiences.len() > 1 => {
                return Err(TokenError::InvalidTarget(
                    InvalidTargetReason::EncryptionRequiresSingleAudience,
                )
                .into());
            }
            Some(rs) => {
                let settings = rs.encryption();
                let refuse = |reason: &'static str, detail: &dyn std::fmt::Display| {
                    tracing::error!(
                        resource_server = rs.uri().as_str(),
                        reason,
                        "access token encryption failed: {detail}"
                    );
                    let audit = audit_event(
                        &self.deps,
                        ctx,
                        AuditKind::TokenEncryptionFailed,
                        AuditOutcome::Failure,
                        AuditActor::Client,
                    )
                    .client(client.id())
                    .detail("grant_type", at.grant_type.as_str())
                    .detail("resource_server", rs.uri().as_str())
                    .detail("alg", settings.alg.as_str())
                    .detail("enc", settings.enc.as_str())
                    .detail("reason", reason);
                    IssueError::Refused {
                        audit: Box::new(audit),
                        error: TokenError::Server(StoreError::Other(format!(
                            "access token encryption failed: {reason}"
                        ))),
                    }
                };
                let key = deps
                    .encryption_keys
                    .key_for(rs.keys(), settings.alg)
                    .await
                    .map_err(|e| {
                        let reason = match &e {
                            EncryptionKeyError::NoFetcher => "no_fetcher",
                            EncryptionKeyError::Fetch(_) => "fetch_failed",
                            EncryptionKeyError::InvalidJwks => "invalid_jwks",
                            EncryptionKeyError::NoKey(_) => "no_key",
                        };
                        refuse(reason, &e)
                    })?;
                let jwe = jwe::encrypt(
                    jwt.as_bytes(),
                    &key,
                    jose_enc(settings.enc),
                    &EncryptOptions {
                        typ: None,
                        cty: Some("JWT".to_owned()),
                        zip: None,
                    },
                )
                .map_err(|e| refuse("encryption_failed", &e))?;
                if !within_issue_limit(jwe.len()) {
                    return Err(refuse("too_long", &"the token is too long"));
                }
                jwe
            }
        };
        let token = OpaqueToken::try_new(Secret::new(token)).map_err(domain_failure)?;
        Ok(IssuedAccessJwt { token, jti })
    }

    fn issued(
        &self,
        ctx: &RequestContext,
        client: &Client,
        grant: &Grant,
        response: TokenResponse,
        access: SenderBinding<'_>,
    ) -> Step {
        Step::Issued {
            audit: Box::new(self.issued_event(ctx, client, grant, access)),
            grant_id: *grant.id(),
            response,
        }
    }
}

/// Why `issue_tokens` failed. `Refused` commits only the audit (in another unit of work).
pub(crate) enum IssueError {
    Token(TokenError),
    Refused {
        audit: Box<AuditEvent>,
        error: TokenError,
    },
}

impl From<TokenError> for IssueError {
    fn from(error: TokenError) -> Self {
        Self::Token(error)
    }
}

impl From<StoreError> for IssueError {
    fn from(error: StoreError) -> Self {
        Self::Token(TokenError::Server(error))
    }
}

/// The access token string (a JWE when encrypted) and the `jti` of the JWT.
pub(crate) struct IssuedAccessJwt {
    pub(crate) token: OpaqueToken,
    pub(crate) jti: String,
}

impl IssueError {
    /// `Token` is an error of the request; `Refused` commits only the audit.
    fn into_step(self) -> Result<Step, TokenError> {
        match self {
            Self::Token(error) => Err(error),
            Self::Refused { audit, error } => Ok(Step::Refused { audit, error }),
        }
    }
}

fn too_long() -> TokenError {
    TokenError::Server(StoreError::Other(format!(
        "access token exceeds {MAX_ISSUED_ACCESS_TOKEN_LEN} bytes"
    )))
}

/// The verified external issuer and the local user its subject maps to.
struct ExternalIdentity {
    issuer: String,
    user_id: UserId,
}

/// Result of a per-grant step.
pub(crate) enum Step {
    Issued {
        response: TokenResponse,
        grant_id: GrantId,
        audit: Box<AuditEvent>,
    },
    /// A jwt-bearer assertion was rejected: commit only the audit, then fail.
    Rejected { audit: Box<AuditEvent> },
    /// An extension grant refused the request, or a used `device_code` was presented again:
    /// commit only the audit, then fail with `error`.
    Refused {
        audit: Box<AuditEvent>,
        error: TokenError,
    },
    /// The request failed but the handler already updated its state (a wrong `tx_code`, an early
    /// or pending device poll): commit that together with `audit`, then fail with `error`.
    RejectedCommitted {
        audit: Vec<AuditEvent>,
        error: TokenError,
    },
    /// Replay detected: revoke the grant and commit `events`, then fail.
    Replay {
        events: Vec<AuditEvent>,
        grant_id: GrantId,
        reason: RevocationReason,
    },
}

/// `(token_type, client_id, grant_id)` of a token presented to the revocation endpoint.
type FoundToken = (&'static str, ClientId, GrantId);

async fn find_refresh_token(
    uow: &mut dyn UnitOfWork,
    hash: &TokenHash,
) -> Result<Option<FoundToken>, StoreError> {
    Ok(uow
        .refresh_tokens()
        .find_for_update(hash)
        .await?
        .map(|t| ("refresh_token", t.client_id().clone(), t.grant_id())))
}

async fn find_access_token(
    uow: &mut dyn UnitOfWork,
    hash: &TokenHash,
) -> Result<Option<FoundToken>, StoreError> {
    Ok(uow
        .access_tokens()
        .find(hash)
        .await?
        .map(|t| ("access_token", t.client_id().clone(), t.grant_id())))
}

/// Whether the key a token is bound to (if any) is the one that signed the proof.
fn dpop_matches(bound: Option<&Jkt>, presented: Option<&Jkt>) -> bool {
    bound.is_none_or(|bound| presented == Some(bound))
}

/// What the refresh token of a request is bound to: the request's binding for a public client
/// (which has no secret to protect the token), nothing otherwise.
fn refresh_binding<'a>(client: &Client, binding: SenderBinding<'a>) -> SenderBinding<'a> {
    if is_public(client) {
        binding
    } else {
        SenderBinding::None
    }
}

/// A refresh token is sender-constrained when it is bound to a key or a certificate, or its client
/// authenticates; such a token is used in place, not rotated (FAPI 2.0 Security Profile 5.3.2.1).
fn is_sender_constrained(token: &RefreshToken, client: &Client) -> bool {
    token.dpop_jkt().is_some()
        || token.x5t_s256().is_some()
        || token.instance_jkt().is_some()
        || !is_public(client)
}

/// A public client has no secret to protect its refresh token, so the token is bound to the key.
fn is_public(client: &Client) -> bool {
    client.auth_method() == TokenEndpointAuthMethod::None
}
