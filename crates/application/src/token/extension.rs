//! Extension points of the token endpoint that the library user registers: grant types
//! (`ExtensionGrant`) and client authentication methods (`ExtensionClientAuth`).
//!
//! The traits return decisions only. Issuing and storing tokens, DPoP, refresh tokens,
//! `authorization_details` enrichment and auditing stay with the server. Each registered
//! extension is wrapped in an adapter that implements the internal `GrantHandler` /
//! `ClientAuthMethod`, so built-in and extension handlers share one registry.

use std::error::Error;
use std::fmt;
use std::sync::Arc;

use komainu_domain::{
    AuthorizationDetails, Client, ExtensionName, Grant, GrantId, GrantType, Jkt, ResourceUri,
    ScopeSet, Subject, TokenEndpointAuthMethod,
};
use time::OffsetDateTime;

use super::access_jwt::{AccessTokenSigners, IssueAt};
use super::grant::GrantHandler;
use super::{Endpoint, Step, TokenError, TokenRequest, TokenService, enrich_details};
use crate::audit::{AuditActor, AuditKind, AuditOutcome};
use crate::authorization_details::validate_new;
use crate::config::ApplicationConfig;
use crate::context::RequestContext;
use crate::ids::new_uuid_v7;
use crate::port::{
    AuthorizationDetailEnrichContext, AuthorizationDetailStage, BoxFuture, StoreError, UnitOfWork,
};
use crate::support::{AuditEventExt, audit_event, truncate_chars};

/// The names of the credentials every built-in client authentication method owns. An extension
/// cannot claim them.
const RESERVED_CREDENTIALS: [&str; 4] = [
    "authorization",
    "client_secret",
    "client_assertion",
    "client_assertion_type",
];

/// A grant type added by the library user (RFC 6749 §4.5). Registered with
/// `KomainuBuilder::grant_handler`.
pub trait ExtensionGrant: Send + Sync + 'static {
    /// The `grant_type` value: an absolute URI.
    fn grant_type(&self) -> &str;

    /// Decides a token request of an authenticated client. The server has already checked that
    /// the client may use this grant, the DPoP proof, and that `grant_type` is not repeated.
    fn handle<'a>(
        &'a self,
        request: ExtensionGrantRequest<'a>,
    ) -> BoxFuture<'a, Result<GrantDecision, GrantRejection>>;
}

/// What an `ExtensionGrant` is asked to decide.
#[derive(Debug)]
#[non_exhaustive]
pub struct ExtensionGrantRequest<'a> {
    pub client: &'a Client,
    /// `TokenRequest::extension_parameters`: the form parameters the server does not read
    /// itself, in order. A repeated name appears repeatedly.
    pub parameters: &'a [(String, String)],
    pub now: OffsetDateTime,
    pub request_id: &'a str,
}

/// The content of the tokens to issue.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct GrantDecision {
    /// `None` means no resource owner (as `client_credentials`).
    pub subject: Option<Subject>,
    pub scope: ScopeSet,
    /// When empty, the server decides from the `resource` parameter and the client defaults.
    pub resources: Vec<ResourceUri>,
    pub authorization_details: AuthorizationDetails,
    /// When false, no refresh token is issued even if the client may use `refresh_token`.
    pub refresh_token: bool,
}

impl GrantDecision {
    /// No resources, no `authorization_details`, no refresh token.
    pub fn new(subject: Option<Subject>, scope: ScopeSet) -> Self {
        Self {
            subject,
            scope,
            resources: Vec::new(),
            authorization_details: AuthorizationDetails::none(),
            refresh_token: false,
        }
    }

    #[must_use]
    pub fn with_resources(mut self, resources: Vec<ResourceUri>) -> Self {
        self.resources = resources;
        self
    }

    #[must_use]
    pub fn with_authorization_details(mut self, details: AuthorizationDetails) -> Self {
        self.authorization_details = details;
        self
    }

    #[must_use]
    pub fn with_refresh_token(mut self, issue: bool) -> Self {
        self.refresh_token = issue;
        self
    }
}

/// Why an `ExtensionGrant` refused (RFC 6749 §5.2).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum GrantRejection {
    #[error("invalid_request")]
    InvalidRequest,
    #[error("invalid_grant")]
    InvalidGrant,
    #[error("invalid_scope")]
    InvalidScope,
    /// An internal failure. The response is `server_error`.
    ///
    /// The message is logged and audited: do not put secrets in it.
    #[error("extension grant failed: {0}")]
    Failed(#[source] Box<dyn Error + Send + Sync>),
}

/// A client authentication method added by the library user. Registered with
/// `KomainuBuilder::client_auth_method`. A client using it is confidential, has no secret, and
/// may have keys.
pub trait ExtensionClientAuth: Send + Sync + 'static {
    /// The `token_endpoint_auth_method` value.
    fn method(&self) -> &str;

    /// The headers and form parameters carrying this method's credentials. They must not
    /// collide with a built-in method or another extension.
    fn credential_names(&self) -> CredentialNames;

    /// Values advertised in `*_auth_signing_alg_values_supported`.
    fn signing_alg_values(&self) -> Vec<String> {
        Vec::new()
    }

    /// Reads the `client_id` out of the presented credentials. `None` when this method's
    /// credentials are absent. The first extension (in registration order) that returns
    /// `Some` is the one that verifies.
    ///
    /// The form's `client_id` parameter is not matched against the returned id: a method that
    /// wants the two to agree must compare `PresentedClientCredentials::client_id` itself.
    ///
    /// When no extension identifies a client, the request fails as `invalid_client` and the
    /// audit event records `method` as `"extension"` with `reason` `"missing"`.
    fn identify(&self, presented: &PresentedClientCredentials) -> Option<String>;

    /// Verifies the credentials of the identified client, which uses this method.
    fn verify<'a>(
        &'a self,
        request: ClientAuthRequest<'a>,
    ) -> BoxFuture<'a, Result<(), ClientAuthRejection>>;
}

/// Header names (matched without regard to case) and form parameter names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CredentialNames {
    pub headers: Vec<String>,
    pub parameters: Vec<String>,
}

impl CredentialNames {
    pub fn new(headers: Vec<String>, parameters: Vec<String>) -> Self {
        Self {
            headers,
            parameters,
        }
    }
}

/// The credentials found in a request, picked by `CredentialNames`.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct PresentedClientCredentials {
    /// The body's `client_id`, if any.
    pub client_id: Option<String>,
    /// `(lowercase name, value)` of the registered headers present.
    pub headers: Vec<(String, String)>,
    /// `(name, value)` of the registered form parameters present.
    pub parameters: Vec<(String, String)>,
}

impl PresentedClientCredentials {
    pub fn new(
        client_id: Option<String>,
        headers: Vec<(String, String)>,
        parameters: Vec<(String, String)>,
    ) -> Self {
        Self {
            client_id,
            headers,
            parameters,
        }
    }

    /// The first value of the header `name`.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The first value of the form parameter `name`.
    pub fn parameter(&self, name: &str) -> Option<&str> {
        self.parameters
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Prints names only: the values are credentials.
impl fmt::Debug for PresentedClientCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresentedClientCredentials")
            .field("client_id", &self.client_id)
            .field(
                "headers",
                &self.headers.iter().map(|(n, _)| n).collect::<Vec<_>>(),
            )
            .field(
                "parameters",
                &self.parameters.iter().map(|(n, _)| n).collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// What `ExtensionClientAuth::verify` is asked to check.
#[derive(Debug)]
#[non_exhaustive]
pub struct ClientAuthRequest<'a> {
    /// The client named by `identify`, already checked to be active and to use this method.
    pub client: &'a Client,
    pub presented: &'a PresentedClientCredentials,
    pub endpoint: ClientAuthEndpoint,
    /// The issuer without a trailing `/`.
    pub issuer: &'a str,
    /// The URL of the endpoint being called, for audience checks.
    pub endpoint_url: &'a str,
    pub now: OffsetDateTime,
}

/// The endpoint a client authenticates at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientAuthEndpoint {
    Token,
    Revocation,
    Introspection,
    PushedAuthorization,
}

/// Why `ExtensionClientAuth::verify` refused.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClientAuthRejection {
    /// The credentials are wrong. The response is `invalid_client`; `reason` is audited.
    #[error("invalid client: {reason}")]
    Invalid { reason: &'static str },
    /// An internal failure. The response is `server_error`.
    ///
    /// The message is logged and audited: do not put secrets in it.
    #[error("extension client authentication failed: {0}")]
    Failed(#[source] Box<dyn Error + Send + Sync>),
}

/// An extension that cannot be registered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidExtension {
    pub name: String,
    pub reason: &'static str,
}

/// Whether `name` is an absolute URI (RFC 3986 `scheme ":" ...`) without spaces or control
/// characters.
fn is_absolute_uri(name: &str) -> bool {
    let Some((scheme, rest)) = name.split_once(':') else {
        return false;
    };
    let mut chars = scheme.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        && !rest.is_empty()
        && name.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Checks the extensions before they are registered: name format, no clash with a built-in
/// or another extension, and no clash between credential names. Header names are compared
/// without regard to case; form parameter names are compared case-sensitively.
pub fn validate_extensions(
    grants: &[Arc<dyn ExtensionGrant>],
    auths: &[Arc<dyn ExtensionClientAuth>],
) -> Result<(), InvalidExtension> {
    let bad = |name: &str, reason| InvalidExtension {
        name: name.to_owned(),
        reason,
    };
    let mut seen: Vec<&str> = Vec::new();
    for grant in grants {
        let name = grant.grant_type();
        // Built-in names, including the one that is not registrable yet.
        if name
            .parse::<GrantType>()
            .is_ok_and(|t| !matches!(t, GrantType::Extension(_)))
        {
            return Err(bad(name, "clashes with a built-in grant type"));
        }
        if !is_absolute_uri(name) {
            return Err(bad(name, "must be an absolute URI"));
        }
        if seen.contains(&name) {
            return Err(bad(name, "registered twice"));
        }
        seen.push(name);
    }
    let mut seen: Vec<&str> = Vec::new();
    let mut headers: Vec<String> = Vec::new();
    let mut parameters: Vec<String> = Vec::new();
    for auth in auths {
        let name = auth.method();
        if name
            .parse::<TokenEndpointAuthMethod>()
            .is_ok_and(|m| !matches!(m, TokenEndpointAuthMethod::Extension(_)))
        {
            return Err(bad(name, "clashes with a built-in authentication method"));
        }
        if ExtensionName::new(name).is_err() {
            return Err(bad(name, "must be 1 to 255 printable ASCII characters"));
        }
        if seen.contains(&name) {
            return Err(bad(name, "registered twice"));
        }
        seen.push(name);
        let names = auth.credential_names();
        for header in names.headers.iter().map(|h| h.to_ascii_lowercase()) {
            if RESERVED_CREDENTIALS.contains(&header.as_str()) || headers.contains(&header) {
                return Err(bad(name, "credential name already in use"));
            }
            headers.push(header);
        }
        for parameter in names.parameters {
            if RESERVED_CREDENTIALS.contains(&parameter.as_str()) || parameters.contains(&parameter)
            {
                return Err(bad(name, "credential name already in use"));
            }
            parameters.push(parameter);
        }
    }
    Ok(())
}

/// A registered `ExtensionGrant` as a `GrantHandler`.
pub(crate) struct ExtensionGrantAdapter {
    inner: Arc<dyn ExtensionGrant>,
    name: ExtensionName,
}

impl ExtensionGrantAdapter {
    /// `None` when the name is not valid (`validate_extensions` rejects those first).
    pub(crate) fn new(inner: Arc<dyn ExtensionGrant>) -> Option<Self> {
        let name = ExtensionName::new(inner.grant_type()).ok()?;
        Some(Self { inner, name })
    }
}

impl GrantHandler for ExtensionGrantAdapter {
    fn grant_type(&self) -> GrantType {
        GrantType::Extension(self.name.clone())
    }
    fn is_available(&self, _config: &ApplicationConfig) -> bool {
        true
    }
    fn handle<'a>(
        &'a self,
        service: &'a TokenService,
        ctx: &'a RequestContext,
        uow: &'a mut dyn UnitOfWork,
        client: &'a Client,
        request: &'a TokenRequest,
        signers: &'a AccessTokenSigners,
        dpop: Option<&'a Jkt>,
    ) -> BoxFuture<'a, Result<Step, TokenError>> {
        Box::pin(service.extension_grant(
            ctx,
            uow,
            client,
            request,
            signers,
            dpop,
            (self.inner.as_ref(), &self.name),
        ))
    }
}

/// A registered `ExtensionClientAuth` with the name it is stored under.
#[derive(Clone)]
pub(crate) struct ExtensionAuth {
    pub(crate) inner: Arc<dyn ExtensionClientAuth>,
    pub(crate) name: ExtensionName,
}

impl ExtensionAuth {
    /// `None` when the name is not valid (`validate_extensions` rejects those first).
    pub(crate) fn new(inner: Arc<dyn ExtensionClientAuth>) -> Option<Self> {
        let name = ExtensionName::new(inner.method()).ok()?;
        Some(Self { inner, name })
    }

    pub(crate) fn method(&self) -> TokenEndpointAuthMethod {
        TokenEndpointAuthMethod::Extension(self.name.clone())
    }
}

impl TokenService {
    /// The headers and form parameters of every registered extension client authentication,
    /// for the HTTP layer to pick credentials out of a request.
    pub fn extension_credential_names(&self) -> CredentialNames {
        let mut all = CredentialNames::default();
        for ext in self.auth_methods.extensions() {
            let names = ext.inner.credential_names();
            all.headers
                .extend(names.headers.into_iter().map(|h| h.to_ascii_lowercase()));
            all.parameters.extend(names.parameters);
        }
        all
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "one argument per input of a grant"
    )]
    async fn extension_grant(
        &self,
        ctx: &RequestContext,
        uow: &mut dyn UnitOfWork,
        client: &Client,
        request: &TokenRequest,
        signers: &AccessTokenSigners,
        dpop: Option<&Jkt>,
        (extension, name): (&dyn ExtensionGrant, &ExtensionName),
    ) -> Result<Step, TokenError> {
        let deps = &self.deps;
        let now = deps.clock.now();
        let decision = extension
            .handle(ExtensionGrantRequest {
                client,
                parameters: &request.extension_parameters,
                now,
                request_id: &ctx.request_id,
            })
            .await;
        let decision = match decision {
            Ok(decision) => decision,
            Err(GrantRejection::InvalidRequest) => {
                return Ok(self.refused(
                    ctx,
                    client,
                    name,
                    "invalid_request",
                    TokenError::InvalidRequest,
                ));
            }
            Err(GrantRejection::InvalidGrant) => {
                return Ok(self.refused(
                    ctx,
                    client,
                    name,
                    "invalid_grant",
                    TokenError::InvalidGrant,
                ));
            }
            Err(GrantRejection::InvalidScope) => {
                return Ok(self.refused(
                    ctx,
                    client,
                    name,
                    "invalid_scope",
                    TokenError::InvalidScope,
                ));
            }
            Err(GrantRejection::Failed(e)) => {
                return Err(TokenError::Server(StoreError::Other(e.to_string())));
            }
        };
        let scope = client
            .resolve_scope(Some(&decision.scope))
            .map_err(|_| TokenError::InvalidScope)?;
        let grant_type = GrantType::Extension(name.clone());
        let details = if decision.authorization_details.is_empty() {
            AuthorizationDetails::none()
        } else {
            validate_new(
                &decision.authorization_details.to_json().to_string(),
                client,
                deps.authorization_details.as_ref(),
                AuthorizationDetailStage::TokenRequest { grant_type },
            )
            .map_err(TokenError::InvalidAuthorizationDetails)?
        };
        let audiences = if decision.resources.is_empty() {
            self.client_audiences(client, request, &details)?
        } else {
            let mut by_decision = request.clone();
            by_decision.resources = decision.resources.iter().map(ToString::to_string).collect();
            self.client_audiences(client, &by_decision, &details)?
        };
        let grant_id = GrantId::new(new_uuid_v7(deps.clock.as_ref(), deps.random.as_ref()));
        let grant = Grant::for_extension(
            grant_id,
            client.id().clone(),
            name.clone(),
            decision.subject.clone(),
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
            AuthorizationDetailEnrichContext::new(client.id(), decision.subject.as_ref())
                .with_grant_type(&GrantType::Extension(name.clone())),
        )
        .await?;
        let response = self
            .issue_tokens(
                uow,
                client,
                &grant,
                (scope, audiences, issued_details),
                decision.refresh_token,
                IssueAt {
                    now,
                    signers,
                    access_jkt: dpop,
                    refresh_jkt: None,
                },
            )
            .await?;
        Ok(self.issued(ctx, client, &grant, response))
    }

    /// A refusal by the extension: only the audit is committed.
    fn refused(
        &self,
        ctx: &RequestContext,
        client: &Client,
        name: &ExtensionName,
        reason: &'static str,
        error: TokenError,
    ) -> Step {
        let audit = audit_event(
            &self.deps,
            ctx,
            AuditKind::TokenRejected,
            AuditOutcome::Failure,
            AuditActor::Client,
        )
        .client(client.id())
        .detail("grant_type", name.as_str())
        .detail("reason", reason);
        Step::Refused {
            audit: Box::new(audit),
            error,
        }
    }

    /// Step 3 for an extension method: finds the extension whose credentials are present,
    /// then checks the client and asks the extension to verify.
    pub(super) async fn authenticate_extension(
        &self,
        ctx: &RequestContext,
        presented: &PresentedClientCredentials,
        endpoint: Endpoint,
    ) -> Result<(Box<dyn UnitOfWork>, Client), TokenError> {
        let identified = self
            .auth_methods
            .extensions()
            .iter()
            .find_map(|ext| ext.inner.identify(presented).map(|id| (ext, id)));
        let Some((ext, client_id)) = identified else {
            self.fail_authentication(ctx, "extension", None, Some("missing"))
                .await?;
            return Err(TokenError::InvalidClient {
                basic_attempted: false,
            });
        };
        let method = ext.name.as_str();
        let client_id = truncate_chars(&client_id, 256);
        let presented_id = client_id.as_str();
        let reject = |reason: &'static str| async move {
            self.fail_authentication(ctx, method, Some(presented_id), Some(reason))
                .await?;
            Err(TokenError::InvalidClient {
                basic_attempted: false,
            })
        };
        let Ok(id) = komainu_domain::ClientId::try_new(client_id.clone()) else {
            return reject("unknown_client").await;
        };
        let mut uow = self.deps.store.begin().await?;
        let Some(client) = uow.clients().find(&id).await? else {
            drop(uow);
            return reject("unknown_client").await;
        };
        if !client.is_active() {
            drop(uow);
            return reject("disabled").await;
        }
        if client.auth_method() != ext.method() {
            drop(uow);
            return reject("method_mismatch").await;
        }
        let issuer = self.own_issuer();
        let kind = match endpoint {
            Endpoint::Token => ClientAuthEndpoint::Token,
            Endpoint::Revocation => ClientAuthEndpoint::Revocation,
            Endpoint::Introspection => ClientAuthEndpoint::Introspection,
            Endpoint::PushedAuthorization => ClientAuthEndpoint::PushedAuthorization,
        };
        let endpoint_url = endpoint.url(issuer);
        let verified = ext
            .inner
            .verify(ClientAuthRequest {
                client: &client,
                presented,
                endpoint: kind,
                issuer,
                endpoint_url: &endpoint_url,
                now: self.deps.clock.now(),
            })
            .await;
        match verified {
            Ok(()) => Ok((uow, client)),
            Err(ClientAuthRejection::Invalid { reason }) => {
                drop(uow);
                reject(reason).await
            }
            Err(ClientAuthRejection::Failed(e)) => {
                Err(TokenError::Server(StoreError::Other(e.to_string())))
            }
        }
    }
}
