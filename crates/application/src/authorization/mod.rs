//! The authorization endpoint use cases: start, login, consent and logout.

mod error;
mod params;

use komainu_domain::{
    AuthorizationCode, AuthorizationDetails, AuthorizationRequest, AuthorizationRequestId,
    AuthorizationRequestStatus, Client, ClientId, ClientOrigin, CodeChallenge, CodeChallengeMethod,
    Consent, DeferredAuthorizationError, GrantType, Jkt, LoginSession, NewAuthorizationRequest,
    NewDeferredAuthorizationError, OpaqueToken, Origin, PkceChallenge, RedirectUri, ResourceUri,
    ScopeSet, State, Subject,
};
use time::OffsetDateTime;

pub use error::{AuthorizeError, AuthorizeErrorCode, LoginError, NonRedirectableError};
pub use params::AuthorizeParams;

use crate::audit::{AuditActor, AuditKind, AuditOutcome};
use crate::authorization_details::validate_new;
use crate::client_metadata::{ResolveEndpoint, ResolveError};
use crate::context::RequestContext;
use crate::deps::Dependencies;
use crate::ids::{new_opaque_token, new_uuid_v7};
use crate::port::{
    AuthenticationOutcome, AuthorizationDetailStage, LoginCredentials, StoreError, UnitOfWork,
};
use crate::support::{
    AuditEventExt, append_all, audit_event, code_events, consent_events, request_events,
    truncate_chars,
};
use komainu_domain::ClientType;

/// A scope shown on the consent screen.
#[derive(Debug, Clone)]
pub struct ScopeView {
    pub name: String,
    pub description: String,
}

/// An `authorization_details` element (RFC 9396) shown on the consent screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationDetailView {
    pub detail_type: String,
    /// From `AuthorizationDetailsPolicy::describe`.
    pub description: Option<String>,
    /// The element, formatted with `serde_json::to_string_pretty`.
    pub json: String,
}

#[derive(Debug, Clone)]
pub struct ConsentPrompt {
    pub client_name: String,
    /// True for a dynamically registered or metadata document client, whose name is
    /// self-asserted.
    pub unverified: bool,
    /// The host of the client ID URL; `Some` only for metadata document clients.
    pub client_id_host: Option<String>,
    /// Where the user agent is sent afterwards; see [`redirect_host`].
    pub redirect_host: String,
    /// True when the client is unverified (see `unverified`) and the redirect URI of this
    /// request is a loopback URI (`RedirectUri::is_loopback`), so any program on the user's
    /// device could receive the response. Always false when `unverified` is false.
    pub loopback_redirect: bool,
    /// Requested scopes, sorted by name. `description` is "" for scopes not in config.
    pub scopes: Vec<ScopeView>,
    /// Target resources (RFC 8707) in this order: the request order, or the
    /// allow list order when omitted. Empty when there are none.
    ///
    /// With `authorization_details`, the `locations` of the elements follow
    /// (`AuthorizationRequest::target_resources`).
    pub resources: Vec<String>,
    /// The requested `authorization_details` elements, in order. Empty when there are none.
    pub authorization_details: Vec<AuthorizationDetailView>,
    /// Origins that may frame this screen; see `Client::frame_ancestors`. Empty: the screen
    /// cannot be framed.
    pub frame_ancestors: Vec<Origin>,
}

/// The data of the confirmation screen shown before an error is redirected.
#[derive(Debug, Clone)]
pub struct ErrorRedirectPrompt {
    pub client_name: String,
    /// Where the error would be sent; see [`redirect_host`].
    pub redirect_host: String,
    /// The `error` code, e.g. "invalid_scope".
    pub error: String,
}

#[derive(Debug, Clone)]
pub enum AuthorizeOutcome {
    /// Show the login form for this request.
    LoginRequired { request_id: AuthorizationRequestId },
    /// Show the consent screen.
    ConsentRequired {
        request_id: AuthorizationRequestId,
        prompt: ConsentPrompt,
    },
    /// Ask the user before an error is redirected to a dynamic client's redirect URI. The
    /// user continues with [`AuthorizationService::confirm_error_redirect`].
    ErrorRedirectConfirmation {
        request_id: AuthorizationRequestId,
        prompt: ErrorRedirectPrompt,
    },
    /// Redirect (302 after a GET, 303 after a POST) to this absolute URI (code or error response to the client).
    Redirect { location: String },
}

#[derive(Debug)]
pub struct StartResult {
    pub outcome: AuthorizeOutcome,
    /// Set when a new pending request was created and the outcome is not a redirect.
    pub csrf_token: Option<OpaqueToken>,
}

#[derive(Debug, Clone)]
pub struct LoginFormView {
    pub client_name: String,
    /// True for a dynamically registered or metadata document client, whose name is
    /// self-asserted.
    pub unverified: bool,
    /// The host of the client ID URL; `Some` only for metadata document clients.
    pub client_id_host: Option<String>,
    /// Where the user agent is sent afterwards; see [`redirect_host`].
    pub redirect_host: String,
    /// Same as `ConsentPrompt::loopback_redirect`, for the redirect URI of the pending
    /// request. Always false for a deferred error, which sends only an error.
    pub loopback_redirect: bool,
    /// Origins that may frame this screen; see `Client::frame_ancestors`. Empty: the screen
    /// cannot be framed.
    pub frame_ancestors: Vec<Origin>,
}

#[derive(Debug)]
pub struct LoggedIn {
    pub session_token: OpaqueToken,
    pub expires_at: OffsetDateTime,
    /// Equals `ApplicationConfig::login_session_ttl`; used for the cookie Max-Age.
    pub max_age: time::Duration,
}

#[derive(Clone)]
pub struct AuthorizationService {
    deps: Dependencies,
}

/// A redirectable error found by `start`, before it is either redirected or deferred.
struct Rejection {
    code: AuthorizeErrorCode,
    description: String,
}

fn non_redirectable(error: NonRedirectableError) -> AuthorizeError {
    AuthorizeError::NonRedirectable(error)
}

/// Builds the error redirect location. `state` is echoed only when valid.
fn error_location(
    redirect_uri: &RedirectUri,
    code: &str,
    description: &str,
    state: Option<&State>,
    issuer: &str,
) -> String {
    let mut params = vec![("error", code), ("error_description", description)];
    if let Some(state) = state {
        params.push(("state", state.as_inner()));
    }
    params.push(("iss", issuer));
    redirect_uri.with_query_params(&params)
}

/// The host shown to the user for `uri`: the host, with `:port` when the port is not the
/// default of the scheme (IDN stays punycode, IPv6 stays in brackets), or the scheme name for a
/// private-use scheme such as `com.example.app`.
fn redirect_host(uri: &RedirectUri) -> String {
    // The scheme decides which app receives a private-use redirect, so any authority the client
    // put in such a URI must never be shown instead of the scheme.
    if !matches!(uri.scheme(), "http" | "https") {
        return uri.scheme().to_owned();
    }
    match (uri.host(), uri.port()) {
        (Some(host), Some(port)) => format!("{host}:{port}"),
        (Some(host), None) => host.to_owned(),
        (None, _) => uri.scheme().to_owned(),
    }
}

/// Dynamic and metadata document clients describe themselves, so their name and redirect URIs
/// are self-asserted.
fn is_unverified(client: &Client) -> bool {
    matches!(
        client.origin(),
        ClientOrigin::Dynamic | ClientOrigin::MetadataDocument
    )
}

/// True when the client is unverified and `uri` is a loopback URI; see
/// `ConsentPrompt::loopback_redirect`.
fn is_loopback_redirect(client: &Client, uri: &RedirectUri) -> bool {
    is_unverified(client) && uri.is_loopback()
}

/// The host of the client ID URL, for metadata document clients only.
fn client_id_host(client: &Client) -> Option<String> {
    if client.origin() == ClientOrigin::MetadataDocument {
        client.id().metadata_document_host()
    } else {
        None
    }
}

fn is_request_not_found(error: &AuthorizeError) -> bool {
    matches!(
        error,
        AuthorizeError::NonRedirectable(NonRedirectableError::RequestNotFound)
    )
}

/// Builds an error redirect to the client.
fn redirect_error(
    redirect_uri: &RedirectUri,
    code: AuthorizeErrorCode,
    description: &str,
    state: Option<&State>,
    issuer: &str,
) -> AuthorizeError {
    AuthorizeError::Redirect {
        location: error_location(redirect_uri, code.as_str(), description, state, issuer),
        error: code,
    }
}

impl AuthorizationService {
    pub fn new(deps: Dependencies) -> Self {
        Self { deps }
    }

    /// The issuer sent as `iss` in authorization responses (`ApplicationConfig::issuer`).
    pub fn issuer(&self) -> &str {
        &self.deps.config.issuer
    }

    /// Handles `GET /authorize`.
    pub async fn start(
        &self,
        ctx: &RequestContext,
        params: AuthorizeParams,
        session: Option<&OpaqueToken>,
    ) -> Result<StartResult, AuthorizeError> {
        let deps = &self.deps;
        let now = deps.clock.now();
        let has = |name: &str| params.duplicated.contains(&name);

        // 1-3: errors that must not redirect.
        if has("client_id") || has("redirect_uri") {
            return Err(non_redirectable(NonRedirectableError::DuplicateParameter));
        }
        let Some(raw_client_id) = params.client_id.as_deref() else {
            return Err(non_redirectable(NonRedirectableError::MissingClientId));
        };
        let unknown = || non_redirectable(NonRedirectableError::UnknownClient);
        let client_id = ClientId::try_new(raw_client_id.to_owned()).map_err(|_| unknown())?;
        match deps
            .client_metadata_documents
            .prepare(deps, ctx, &client_id, ResolveEndpoint::Authorize)
            .await
        {
            Ok(()) => {}
            Err(ResolveError::Transient) => return Err(AuthorizeError::ClientMetadataUnavailable),
            Err(ResolveError::Terminal(_)) => {
                return Err(non_redirectable(
                    NonRedirectableError::InvalidClientMetadataDocument,
                ));
            }
            Err(ResolveError::Store(e)) => return Err(AuthorizeError::Store(e)),
        }
        let serves_documents = deps.client_metadata_documents.serves(deps);
        let mut uow = deps.store.begin().await?;
        let client = uow
            .clients()
            .find(&client_id)
            .await?
            .filter(Client::is_active)
            .filter(|client| serves_documents || client.origin() != ClientOrigin::MetadataDocument)
            .ok_or_else(unknown)?;
        let presented = match params.redirect_uri.as_deref() {
            Some(raw) => Some(
                RedirectUri::try_new(raw.to_owned())
                    .map_err(|_| non_redirectable(NonRedirectableError::InvalidRedirectUri))?,
            ),
            None => None,
        };
        let redirect_uri =
            client
                .resolve_redirect_uri(presented.as_ref())
                .map_err(|e| match e {
                    komainu_domain::RedirectUriError::NotRegistered => {
                        non_redirectable(NonRedirectableError::RedirectUriMismatch)
                    }
                    komainu_domain::RedirectUriError::Missing => {
                        non_redirectable(NonRedirectableError::MissingRedirectUri)
                    }
                })?;
        if redirect_uri.is_private_use() && !deps.config.allow_private_use_redirect_schemes {
            return Err(non_redirectable(
                NonRedirectableError::RedirectUriSchemeNotAllowed,
            ));
        }

        // 4: state must be valid before it can be echoed.
        let fail = |code, description: &str| Rejection {
            code,
            description: description.to_owned(),
        };
        let state = match params.state.as_deref() {
            Some(raw) => match State::try_new(raw.to_owned()) {
                Ok(state) => Some(state),
                Err(_) => {
                    return self
                        .reject(
                            uow,
                            client,
                            redirect_uri,
                            None,
                            fail(AuthorizeErrorCode::InvalidRequest, "state is malformed"),
                            session,
                        )
                        .await;
                }
            },
            None => None,
        };
        let echo = if has("state") { None } else { state.clone() };
        let validated = (|| -> Result<_, Rejection> {
            // 5-9: errors reported to the client.
            if !params.duplicated.is_empty() {
                return Err(fail(
                    AuthorizeErrorCode::InvalidRequest,
                    "a parameter appears more than once",
                ));
            }
            match params.response_type.as_deref() {
                None => {
                    return Err(fail(
                        AuthorizeErrorCode::InvalidRequest,
                        "response_type is missing",
                    ));
                }
                Some("code") => {}
                Some(_) => {
                    return Err(fail(
                        AuthorizeErrorCode::UnsupportedResponseType,
                        "response_type must be code",
                    ));
                }
            }
            if !client.supports_grant(GrantType::AuthorizationCode)
                || (client.client_type() == ClientType::Public && !deps.config.allow_public_clients)
            {
                return Err(fail(
                    AuthorizeErrorCode::UnauthorizedClient,
                    "the client is not allowed to use this flow",
                ));
            }
            if state.is_none() && deps.config.require_state {
                return Err(fail(AuthorizeErrorCode::InvalidRequest, "state is missing"));
            }
            let requested =
                match params.scope.as_deref() {
                    Some(raw) => Some(ScopeSet::parse(raw).map_err(|_| {
                        fail(AuthorizeErrorCode::InvalidScope, "scope is malformed")
                    })?),
                    None => None,
                };
            let scope = client
                .resolve_scope(requested.as_ref())
                .map_err(|_| fail(AuthorizeErrorCode::InvalidScope, "scope is not allowed"))?;

            // Target resources (RFC 8707): the allow list when omitted, else a subset of it.
            let resources = if params.resources.is_empty() {
                client.access_token_audiences().to_vec()
            } else {
                // §5.1 on every value first, then the allow list.
                let mut resources: Vec<ResourceUri> = Vec::new();
                for raw in &params.resources {
                    let uri = ResourceUri::try_new(raw.as_str()).map_err(|_| {
                        fail(
                            AuthorizeErrorCode::InvalidTarget,
                            "resource is not a valid resource uri",
                        )
                    })?;
                    if !resources.contains(&uri) {
                        resources.push(uri);
                    }
                }
                if resources
                    .iter()
                    .any(|uri| !client.access_token_audiences().contains(uri))
                {
                    return Err(fail(
                        AuthorizeErrorCode::InvalidTarget,
                        "resource is not allowed for this client",
                    ));
                }
                resources
            };

            // authorization_details (RFC 9396). Empty values count as absent.
            let authorization_details = match params.authorization_details.as_deref() {
                Some(raw) => validate_new(
                    raw,
                    &client,
                    deps.authorization_details.as_ref(),
                    AuthorizationDetailStage::AuthorizationRequest,
                )
                .map_err(|reason| {
                    fail(
                        AuthorizeErrorCode::InvalidAuthorizationDetails,
                        reason.description(),
                    )
                })?,
                None => AuthorizationDetails::none(),
            };

            // dpop_jkt (RFC 9449 §10).
            let dpop_jkt = match params.dpop_jkt.as_deref() {
                Some(raw) => Some(Jkt::parse(raw).map_err(|_| {
                    fail(AuthorizeErrorCode::InvalidRequest, "dpop_jkt is malformed")
                })?),
                None => None,
            };

            // 10: PKCE (RFC 7636); S256 only.
            let Some(challenge) = params.code_challenge.as_deref() else {
                return Err(fail(
                    AuthorizeErrorCode::InvalidRequest,
                    "code_challenge is required",
                ));
            };
            let Ok(method) = params
                .code_challenge_method
                .as_deref()
                .unwrap_or_default()
                .parse::<CodeChallengeMethod>()
            else {
                return Err(fail(
                    AuthorizeErrorCode::InvalidRequest,
                    "code_challenge_method must be S256",
                ));
            };
            let challenge = CodeChallenge::try_new(challenge.to_owned()).map_err(|_| {
                fail(
                    AuthorizeErrorCode::InvalidRequest,
                    "code_challenge is malformed",
                )
            })?;
            Ok((
                scope,
                resources,
                authorization_details,
                dpop_jkt,
                challenge,
                method,
            ))
        })();
        let (scope, resources, authorization_details, dpop_jkt, challenge, method) = match validated
        {
            Ok(validated) => validated,
            Err(rejection) => {
                return self
                    .reject(uow, client, redirect_uri, echo, rejection, session)
                    .await;
            }
        };

        // 10b: a challenge of an issued code must not be reused (RFC 9700 §2.1.1).
        if uow
            .authorization_codes()
            .exists_with_challenge(client.id(), &challenge)
            .await?
        {
            let event = audit_event(
                deps,
                ctx,
                AuditKind::AuthorizationPkceChallengeReused,
                AuditOutcome::Failure,
                AuditActor::Client,
            )
            .client(client.id());
            uow.audit_log().append(&event).await?;
            let rejection = Rejection {
                code: AuthorizeErrorCode::InvalidRequest,
                description: "code_challenge was already used".to_owned(),
            };
            return self
                .reject(uow, client, redirect_uri, echo, rejection, session)
                .await;
        }

        // 11: the pending request.
        let csrf = new_opaque_token(deps.random.as_ref());
        let request = AuthorizationRequest::create(
            NewAuthorizationRequest {
                id: AuthorizationRequestId::new(new_uuid_v7(
                    deps.clock.as_ref(),
                    deps.random.as_ref(),
                )),
                client_id,
                redirect_uri,
                redirect_uri_provided: presented.is_some(),
                scope,
                resources,
                authorization_details,
                dpop_jkt,
                state,
                csrf_token_hash: csrf.hash(),
                pkce: PkceChallenge::new(challenge, method),
            },
            now,
            deps.config.authorization_request_ttl,
        );

        // 12
        let subject = self.session_subject(uow.as_mut(), session, now).await?;
        let outcome = self
            .proceed(ctx, uow, &client, request, subject, true)
            .await?;
        let csrf_token = (!matches!(outcome, AuthorizeOutcome::Redirect { .. })).then_some(csrf);
        Ok(StartResult {
            outcome,
            csrf_token,
        })
    }

    /// Reports a redirectable error found by `start` (RFC 9700 §4.11.2).
    ///
    /// With a valid login session the error is redirected to the client at once. Without one,
    /// the error is stored and the user is sent to the login screen first, so that an
    /// unauthenticated request cannot bounce the user agent to an arbitrary registered URI.
    async fn reject(
        &self,
        mut uow: Box<dyn UnitOfWork>,
        client: Client,
        redirect_uri: RedirectUri,
        state: Option<State>,
        rejection: Rejection,
        session: Option<&OpaqueToken>,
    ) -> Result<StartResult, AuthorizeError> {
        let deps = &self.deps;
        let now = deps.clock.now();
        let signed_in = self
            .session_subject(uow.as_mut(), session, now)
            .await?
            .is_some();
        // A dynamic or metadata document client's redirect URI is self-asserted, so even a
        // signed-in user is asked first.
        if signed_in && !is_unverified(&client) {
            // Persists audit events appended by the caller.
            uow.commit().await?;
            return Err(redirect_error(
                &redirect_uri,
                rejection.code,
                &rejection.description,
                state.as_ref(),
                &deps.config.issuer,
            ));
        }
        let csrf = new_opaque_token(deps.random.as_ref());
        let id =
            AuthorizationRequestId::new(new_uuid_v7(deps.clock.as_ref(), deps.random.as_ref()));
        let outcome = if signed_in {
            AuthorizeOutcome::ErrorRedirectConfirmation {
                request_id: id,
                prompt: ErrorRedirectPrompt {
                    client_name: client.name().as_inner().to_string(),
                    redirect_host: redirect_host(&redirect_uri),
                    error: rejection.code.as_str().to_owned(),
                },
            }
        } else {
            AuthorizeOutcome::LoginRequired { request_id: id }
        };
        let deferred = DeferredAuthorizationError::create(
            NewDeferredAuthorizationError {
                id,
                client_id: client.id().clone(),
                redirect_uri,
                state,
                error: rejection.code.as_str().to_owned(),
                error_description: rejection.description,
                csrf_token_hash: csrf.hash(),
            },
            now,
            deps.config.authorization_request_ttl,
        );
        uow.deferred_authorization_errors()
            .insert(&deferred)
            .await?;
        uow.commit().await?;
        Ok(StartResult {
            outcome,
            csrf_token: Some(csrf),
        })
    }

    /// Returns the data for the login form of a pending request.
    pub async fn login_form(
        &self,
        _ctx: &RequestContext,
        request_id: AuthorizationRequestId,
    ) -> Result<LoginFormView, AuthorizeError> {
        let now = self.deps.clock.now();
        let mut uow = self.deps.store.begin().await?;
        let (client, redirect_uri, loopback_redirect) =
            match self.load_pending(uow.as_mut(), request_id, now).await {
                Ok((request, client)) => {
                    let loopback = is_loopback_redirect(&client, request.redirect_uri());
                    (client, request.redirect_uri().clone(), loopback)
                }
                Err(e) if is_request_not_found(&e) => {
                    let (deferred, client) =
                        self.load_deferred(uow.as_mut(), request_id, now).await?;
                    (client, deferred.redirect_uri().clone(), false)
                }
                Err(e) => return Err(e),
            };
        Ok(LoginFormView {
            client_name: client.name().as_inner().to_string(),
            unverified: is_unverified(&client),
            client_id_host: client_id_host(&client),
            redirect_host: redirect_host(&redirect_uri),
            loopback_redirect,
            frame_ancestors: client.frame_ancestors().to_vec(),
        })
    }

    /// Authenticates the user and starts a login session.
    pub async fn login(
        &self,
        ctx: &RequestContext,
        request_id: AuthorizationRequestId,
        csrf: &OpaqueToken,
        credentials: LoginCredentials,
    ) -> Result<LoggedIn, LoginError> {
        let deps = &self.deps;
        let now = deps.clock.now();
        let mut uow = deps.store.begin().await?;
        let request = uow
            .authorization_requests()
            .find_for_update(request_id)
            .await?
            .filter(|r| r.status() == AuthorizationRequestStatus::Pending && !r.is_expired(now));
        // A deferred error (RFC 9700 §4.11.2) shares the ID space and the login screen.
        let (client_id, csrf_ok) = match &request {
            Some(request) => (request.client_id().clone(), request.verify_csrf(csrf)),
            None => {
                let (deferred, _) = self.load_deferred(uow.as_mut(), request_id, now).await?;
                (deferred.client_id().clone(), deferred.verify_csrf(csrf))
            }
        };
        if !csrf_ok {
            return Err(non_redirectable(NonRedirectableError::CsrfMismatch).into());
        }
        let outcome = deps
            .authenticator
            .authenticate(uow.as_mut(), &credentials)
            .await?;
        let subject = match outcome {
            AuthenticationOutcome::Authenticated(subject) => subject,
            failed => {
                drop(uow);
                let reason = match failed {
                    AuthenticationOutcome::Disabled => "disabled",
                    _ => "invalid_credentials",
                };
                let event = audit_event(
                    deps,
                    ctx,
                    AuditKind::LoginFailed,
                    AuditOutcome::Failure,
                    AuditActor::User,
                )
                .client(&client_id)
                .detail("reason", reason)
                .detail("username", truncate_chars(&credentials.username, 64));
                let mut audit_uow = deps.store.begin().await?;
                append_all(audit_uow.as_mut(), vec![event]).await?;
                audit_uow.commit().await?;
                return Err(LoginError::InvalidCredentials);
            }
        };
        let token = new_opaque_token(deps.random.as_ref());
        let session = LoginSession::start(
            token.hash(),
            subject.clone(),
            now,
            deps.config.login_session_ttl,
        );
        uow.login_sessions().insert(&session).await?;
        let event = audit_event(
            deps,
            ctx,
            AuditKind::LoginSucceeded,
            AuditOutcome::Success,
            AuditActor::User,
        )
        .client(&client_id)
        .subject(&subject);
        append_all(uow.as_mut(), vec![event]).await?;
        uow.commit().await?;
        Ok(LoggedIn {
            session_token: token,
            expires_at: now.saturating_add(deps.config.login_session_ttl),
            max_age: deps.config.login_session_ttl,
        })
    }

    /// Continues a stored request after login (same decision as the end of `start`).
    pub async fn resume(
        &self,
        ctx: &RequestContext,
        request_id: AuthorizationRequestId,
        session: Option<&OpaqueToken>,
    ) -> Result<AuthorizeOutcome, AuthorizeError> {
        let now = self.deps.clock.now();
        let mut uow = self.deps.store.begin().await?;
        let (request, client) = match self.load_pending(uow.as_mut(), request_id, now).await {
            Ok(found) => found,
            Err(e) if is_request_not_found(&e) => {
                let (deferred, client) = self.load_deferred(uow.as_mut(), request_id, now).await?;
                if self
                    .session_subject(uow.as_mut(), session, now)
                    .await?
                    .is_none()
                {
                    return Ok(AuthorizeOutcome::LoginRequired { request_id });
                }
                // The CSRF token is the one of the login screen; the HTTP layer reads it from
                // its cookie.
                if is_unverified(&client) {
                    return Ok(AuthorizeOutcome::ErrorRedirectConfirmation {
                        request_id,
                        prompt: ErrorRedirectPrompt {
                            client_name: client.name().as_inner().to_string(),
                            redirect_host: redirect_host(deferred.redirect_uri()),
                            error: deferred.error().to_owned(),
                        },
                    });
                }
                // Already consumed by a concurrent resume: usable only once.
                if !uow
                    .deferred_authorization_errors()
                    .delete(request_id)
                    .await?
                {
                    return Err(non_redirectable(NonRedirectableError::RequestNotFound));
                }
                uow.commit().await?;
                return Ok(AuthorizeOutcome::Redirect {
                    location: error_location(
                        deferred.redirect_uri(),
                        deferred.error(),
                        deferred.error_description(),
                        deferred.state(),
                        &self.deps.config.issuer,
                    ),
                });
            }
            Err(e) => return Err(e),
        };
        let subject = self.session_subject(uow.as_mut(), session, now).await?;
        self.proceed(ctx, uow, &client, request, subject, false)
            .await
    }

    /// Redirects a deferred error to the client after the user confirmed it.
    pub async fn confirm_error_redirect(
        &self,
        _ctx: &RequestContext,
        request_id: AuthorizationRequestId,
        csrf: &OpaqueToken,
        session: Option<&OpaqueToken>,
    ) -> Result<AuthorizeOutcome, AuthorizeError> {
        let now = self.deps.clock.now();
        let mut uow = self.deps.store.begin().await?;
        // Intentionally no dynamic-client check: an admin client's deferred error is redirected
        // by `resume` anyway.
        let (deferred, _) = self.load_deferred(uow.as_mut(), request_id, now).await?;
        if !deferred.verify_csrf(csrf) {
            return Err(non_redirectable(NonRedirectableError::CsrfMismatch));
        }
        if self
            .session_subject(uow.as_mut(), session, now)
            .await?
            .is_none()
        {
            return Err(non_redirectable(NonRedirectableError::LoginRequired));
        }
        // Already consumed by a concurrent request: usable only once.
        if !uow
            .deferred_authorization_errors()
            .delete(request_id)
            .await?
        {
            return Err(non_redirectable(NonRedirectableError::RequestNotFound));
        }
        uow.commit().await?;
        Ok(AuthorizeOutcome::Redirect {
            location: error_location(
                deferred.redirect_uri(),
                deferred.error(),
                deferred.error_description(),
                deferred.state(),
                &self.deps.config.issuer,
            ),
        })
    }

    /// Records the user's consent decision and returns the redirect target.
    pub async fn decide(
        &self,
        ctx: &RequestContext,
        request_id: AuthorizationRequestId,
        csrf: &OpaqueToken,
        session: Option<&OpaqueToken>,
        approve: bool,
    ) -> Result<String, AuthorizeError> {
        let deps = &self.deps;
        let now = deps.clock.now();
        let mut uow = deps.store.begin().await?;
        let (mut request, _client) = self.load_pending(uow.as_mut(), request_id, now).await?;
        if !request.verify_csrf(csrf) {
            return Err(non_redirectable(NonRedirectableError::CsrfMismatch));
        }
        let Some(subject) = self.session_subject(uow.as_mut(), session, now).await? else {
            return Err(non_redirectable(NonRedirectableError::LoginRequired));
        };
        let not_found = |_| non_redirectable(NonRedirectableError::RequestNotFound);
        let mut events = Vec::new();
        let location = if approve {
            let scope = request.scope().clone();
            let resources = request.resources().to_vec();
            let mut consent = match uow.consents().find(&subject, request.client_id()).await? {
                Some(mut existing) => {
                    existing.extend(&scope, &resources, now);
                    existing
                }
                None => Consent::grant(
                    subject.clone(),
                    request.client_id().clone(),
                    scope,
                    resources,
                    now,
                ),
            };
            uow.consents().upsert(&consent).await?;
            events.extend(consent_events(deps, ctx, &mut consent));
            request.approve(subject, now).map_err(not_found)?;
            let (mut code, location) = self.issue_code(&request, now)?;
            uow.authorization_requests().update(&request).await?;
            uow.authorization_codes().insert(&code).await?;
            uow.clients().mark_used(request.client_id(), now).await?;
            events.extend(request_events(deps, ctx, &mut request));
            events.extend(code_events(deps, ctx, &mut code));
            location
        } else {
            request.deny(subject, now).map_err(not_found)?;
            uow.authorization_requests().update(&request).await?;
            events.extend(request_events(deps, ctx, &mut request));
            error_location(
                request.redirect_uri(),
                AuthorizeErrorCode::AccessDenied.as_str(),
                "the resource owner denied the request",
                request.state(),
                &deps.config.issuer,
            )
        };
        append_all(uow.as_mut(), events).await?;
        uow.commit().await?;
        Ok(location)
    }

    /// Deletes the login session, if there is one.
    pub async fn logout(
        &self,
        ctx: &RequestContext,
        session: &OpaqueToken,
    ) -> Result<(), StoreError> {
        let deps = &self.deps;
        let id = session.hash();
        let mut uow = deps.store.begin().await?;
        let Some(found) = uow.login_sessions().find(&id).await? else {
            return Ok(());
        };
        uow.login_sessions().delete(&id).await?;
        let event = audit_event(
            deps,
            ctx,
            AuditKind::Logout,
            AuditOutcome::Success,
            AuditActor::User,
        )
        .subject(found.subject());
        append_all(uow.as_mut(), vec![event]).await?;
        uow.commit().await
    }

    /// The pending, unexpired request and its (active) client.
    async fn load_pending(
        &self,
        uow: &mut dyn UnitOfWork,
        request_id: AuthorizationRequestId,
        now: OffsetDateTime,
    ) -> Result<(AuthorizationRequest, Client), AuthorizeError> {
        let not_found = || non_redirectable(NonRedirectableError::RequestNotFound);
        let request = uow
            .authorization_requests()
            .find_for_update(request_id)
            .await?
            .filter(|r| r.status() == AuthorizationRequestStatus::Pending && !r.is_expired(now))
            .ok_or_else(not_found)?;
        let client = uow
            .clients()
            .find(request.client_id())
            .await?
            .filter(Client::is_active)
            .filter(|c| {
                self.deps.client_metadata_documents.serves(&self.deps)
                    || c.origin() != ClientOrigin::MetadataDocument
            })
            .ok_or_else(not_found)?;
        Ok((request, client))
    }

    /// The unexpired deferred error and its (active) client.
    async fn load_deferred(
        &self,
        uow: &mut dyn UnitOfWork,
        request_id: AuthorizationRequestId,
        now: OffsetDateTime,
    ) -> Result<(DeferredAuthorizationError, Client), AuthorizeError> {
        let not_found = || non_redirectable(NonRedirectableError::RequestNotFound);
        let deferred = uow
            .deferred_authorization_errors()
            .find(request_id)
            .await?
            .filter(|e| !e.is_expired(now))
            .ok_or_else(not_found)?;
        let client = uow
            .clients()
            .find(deferred.client_id())
            .await?
            .filter(Client::is_active)
            .filter(|c| {
                self.deps.client_metadata_documents.serves(&self.deps)
                    || c.origin() != ClientOrigin::MetadataDocument
            })
            .ok_or_else(not_found)?;
        Ok((deferred, client))
    }

    /// The subject of a valid login session of an active user.
    async fn session_subject(
        &self,
        uow: &mut dyn UnitOfWork,
        session: Option<&OpaqueToken>,
        now: OffsetDateTime,
    ) -> Result<Option<Subject>, StoreError> {
        let Some(session) = session else {
            return Ok(None);
        };
        let Some(found) = uow.login_sessions().find(&session.hash()).await? else {
            return Ok(None);
        };
        if !found.is_valid_at(now) {
            return Ok(None);
        }
        let subject = found.subject().clone();
        if !self.deps.authenticator.is_active(uow, &subject).await? {
            return Ok(None);
        }
        Ok(Some(subject))
    }

    /// Issues a code for an approved request and builds the redirect URI carrying it.
    fn issue_code(
        &self,
        request: &AuthorizationRequest,
        now: OffsetDateTime,
    ) -> Result<(AuthorizationCode, String), AuthorizeError> {
        let deps = &self.deps;
        let token = new_opaque_token(deps.random.as_ref());
        let code = AuthorizationCode::issue(
            token.hash(),
            request,
            now,
            deps.config.authorization_code_ttl,
        )
        .map_err(|e| AuthorizeError::Store(StoreError::Other(e.to_string())))?;
        let mut params = vec![("code", token.expose())];
        if let Some(state) = request.state() {
            params.push(("state", state.as_inner()));
        }
        params.push(("iss", &deps.config.issuer));
        let location = request.redirect_uri().with_query_params(&params);
        Ok((code, location))
    }

    /// Step 12 of `start`: decides login / consent / code issuance and commits.
    async fn proceed(
        &self,
        ctx: &RequestContext,
        mut uow: Box<dyn UnitOfWork>,
        client: &Client,
        mut request: AuthorizationRequest,
        subject: Option<Subject>,
        is_new: bool,
    ) -> Result<AuthorizeOutcome, AuthorizeError> {
        let deps = &self.deps;
        let now = deps.clock.now();
        let request_id = *request.id();
        let Some(subject) = subject else {
            if is_new {
                uow.authorization_requests().insert(&request).await?;
            }
            uow.commit().await?;
            return Ok(AuthorizeOutcome::LoginRequired { request_id });
        };
        // RFC 8252 §8.6: a public client cannot be told apart from an impostor, so a remembered
        // consent never skips the prompt for it.
        let covered = match client.client_type() {
            ClientType::Confidential => match uow.consents().find(&subject, client.id()).await? {
                Some(consent) => consent.covers(request.scope(), request.resources()),
                None => false,
            },
            ClientType::Public => false,
        };
        // A request with `authorization_details` always asks, unless the client skips consent.
        let covered = covered && request.authorization_details().is_empty();
        if client.skip_consent() || covered {
            request
                .approve(subject, now)
                .map_err(|_| non_redirectable(NonRedirectableError::RequestNotFound))?;
            let (mut code, location) = self.issue_code(&request, now)?;
            if is_new {
                uow.authorization_requests().insert(&request).await?;
            } else {
                uow.authorization_requests().update(&request).await?;
            }
            uow.authorization_codes().insert(&code).await?;
            uow.clients().mark_used(client.id(), now).await?;
            let mut events = request_events(deps, ctx, &mut request);
            events.extend(code_events(deps, ctx, &mut code));
            append_all(uow.as_mut(), events).await?;
            uow.commit().await?;
            return Ok(AuthorizeOutcome::Redirect { location });
        }
        if is_new {
            uow.authorization_requests().insert(&request).await?;
            uow.commit().await?;
        }
        let scopes = request
            .scope()
            .iter()
            .map(|name| ScopeView {
                name: name.as_str().to_owned(),
                description: deps
                    .config
                    .scopes
                    .iter()
                    .find(|d| d.name == *name)
                    .map(|d| d.description.clone())
                    .unwrap_or_default(),
            })
            .collect();
        Ok(AuthorizeOutcome::ConsentRequired {
            request_id,
            prompt: ConsentPrompt {
                client_name: client.name().as_inner().to_string(),
                unverified: is_unverified(client),
                client_id_host: client_id_host(client),
                redirect_host: redirect_host(request.redirect_uri()),
                loopback_redirect: is_loopback_redirect(client, request.redirect_uri()),
                scopes,
                resources: request
                    .target_resources()
                    .iter()
                    .map(|r| r.as_str().to_owned())
                    .collect(),
                authorization_details: request
                    .authorization_details()
                    .iter()
                    .map(|detail| AuthorizationDetailView {
                        detail_type: detail.detail_type().as_str().to_owned(),
                        description: deps.authorization_details.describe(detail),
                        json: serde_json::to_string_pretty(detail.as_object())
                            .expect("a JSON object always serializes"),
                    })
                    .collect(),
                frame_ancestors: client.frame_ancestors().to_vec(),
            },
        })
    }
}
