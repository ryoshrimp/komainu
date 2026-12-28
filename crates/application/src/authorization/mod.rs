//! The authorization endpoint use cases: start, login, consent and logout.

mod error;
mod params;
mod pushed;
mod request_object;
mod response;
mod session_check;
mod ttl;
mod validate;

use komainu_domain::{
    Acr, AuthorizationCode, AuthorizationDetails, AuthorizationRequest, AuthorizationRequestId,
    AuthorizationRequestStatus, Client, ClientId, ClientOrigin, Consent,
    DeferredAuthorizationError, LoginHint, MaxAge, NewAuthorizationRequest,
    NewDeferredAuthorizationError, OpaqueToken, Origin, RedirectUri, ScopeSet, Secret, State,
    Subject, TokenHash,
};
use time::OffsetDateTime;

pub use error::{AuthorizeError, AuthorizeErrorCode, LoginError, NonRedirectableError};
pub use params::AuthorizeParams;
pub use pushed::{
    PushedAuthorizationError, PushedAuthorizationResponse, PushedAuthorizationService,
};
use response::{ResponseTarget, location};
use session_check::{SessionCheck, check_session};
use validate::{Rejection, RequestEntry, RequestInvalid, ValidatedRequest, validate_request};

use crate::audit::{AuditActor, AuditKind, AuditOutcome};
use crate::client_metadata::{ResolveEndpoint, ResolveError};
use crate::config::LoginMode;
use crate::context::RequestContext;
use crate::deps::Dependencies;
use crate::ids::{new_opaque_token, new_uuid_v7};
use crate::login::{LoginTarget, SignedIn, finish_login, password_login, signed_in};
use crate::port::{AuthenticatedUser, LoginCredentials, StoreError, UnitOfWork};
use crate::signing::PreparedSigners;
use crate::support::{
    AuditEventExt, append_all, audit_event, code_events, consent_events, request_events,
};
use komainu_domain::ClientType;

/// The part of a `request_uri` (RFC 9126) before the random token.
const REQUEST_URI_PREFIX: &str = "urn:ietf:params:oauth:request_uri:";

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
    /// Redirect (`303`) to this absolute URI (code or error response to the client, or a single
    /// `response` JWT (JARM)).
    Redirect { location: String },
}

#[derive(Debug)]
pub struct StartResult {
    pub outcome: AuthorizeOutcome,
    /// Set when the outcome is not a redirect: the token of the new pending request, or of the
    /// deferred error behind it.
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
    /// The request has `prompt=login` or `max_age`: the user must authenticate now, and a
    /// route of your own must report when they did (`AuthenticatedUser::with_auth_time`).
    /// False for a deferred error.
    pub reauthenticate: bool,
    /// The `max_age` of the request. `None` for a deferred error.
    pub max_age: Option<MaxAge>,
    /// The `acr_values` of the request, in order. Empty for a deferred error.
    pub acr_values: Vec<Acr>,
    /// The `login_hint` of the request; `Some` only when the CSRF token given to
    /// `login_form` is the request's.
    pub login_hint: Option<LoginHint>,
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
    pub(crate) deps: Dependencies,
}

/// The scopes of a confirmation screen, with their descriptions from the configuration.
pub(crate) fn scope_views(deps: &Dependencies, scope: &ScopeSet) -> Vec<ScopeView> {
    scope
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
        .collect()
}

/// The `authorization_details` elements of a confirmation screen.
pub(crate) fn detail_views(
    deps: &Dependencies,
    details: &AuthorizationDetails,
) -> Vec<AuthorizationDetailView> {
    details
        .iter()
        .map(|detail| AuthorizationDetailView {
            detail_type: detail.detail_type().as_str().to_owned(),
            description: deps.authorization_details.describe(detail),
            json: serde_json::to_string_pretty(detail.as_object())
                .expect("a JSON object always serializes"),
        })
        .collect()
}

fn non_redirectable(error: NonRedirectableError) -> AuthorizeError {
    AuthorizeError::NonRedirectable(error)
}

/// The response parameters of an error, without `iss`. `state` is echoed only when valid.
fn error_params<'a>(
    code: &'a str,
    description: &'a str,
    state: Option<&'a State>,
) -> Vec<(&'a str, &'a str)> {
    let mut params = vec![("error", code), ("error_description", description)];
    if let Some(state) = state {
        params.push(("state", state.as_inner()));
    }
    params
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

impl AuthorizationService {
    pub fn new(mut deps: Dependencies) -> Self {
        deps.mark_credential_datasets();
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
        let signers = PreparedSigners::prepare(deps.signing_keys.as_deref()).await;

        // A: the stored parameters of a pushed request (RFC 9126) replace the query.
        let pushed_params;
        let mut request_uri_hash = None;
        let (params, entry) = match params.request_uri.as_deref() {
            Some(raw) => {
                let (loaded, hash) = self.load_pushed(&params, raw, now).await?;
                pushed_params = loaded;
                request_uri_hash = Some(hash);
                (&pushed_params, RequestEntry::FromPushed)
            }
            None => (&params, RequestEntry::Front),
        };
        let has = |name: &str| params.duplicated.contains(&name);

        // 1-2: errors that must not redirect.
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

        // 3-10b
        let ValidatedRequest {
            redirect_uri,
            redirect_uri_provided,
            state,
            scope,
            resources,
            authorization_details,
            dpop_jkt,
            issuer_state,
            pkce,
            authentication_requirements,
            signed_response,
        } = match validate_request(deps, ctx, uow.as_mut(), &client, params, entry).await? {
            Ok(validated) => validated,
            Err(RequestInvalid::NonRedirectable(error)) => return Err(non_redirectable(error)),
            Err(RequestInvalid::Rejected {
                redirect_uri,
                state,
                rejection,
                signed_response,
            }) => {
                return self
                    .reject(
                        uow,
                        client,
                        redirect_uri,
                        state,
                        signed_response,
                        rejection,
                        session,
                        &signers,
                    )
                    .await;
            }
        };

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
                redirect_uri_provided,
                scope,
                resources,
                authorization_details,
                dpop_jkt,
                issuer_state,
                request_uri_hash,
                state,
                csrf_token_hash: csrf.hash(),
                pkce,
                signed_response,
                authentication_requirements,
            },
            now,
            deps.config.authorization_request_ttl,
        );

        // 12
        let signed_in = signed_in(deps, uow.as_mut(), session, now).await?;
        let outcome = self
            .proceed(ctx, uow, &client, request, signed_in, true, &signers)
            .await?;
        let csrf_token = (!matches!(outcome, AuthorizeOutcome::Redirect { .. })).then_some(csrf);
        Ok(StartResult {
            outcome,
            csrf_token,
        })
    }

    /// Step A of `start`: reads the pushed request named by `raw` (`request_uri`) and returns its
    /// parameters with the `client_id` of the query, and the hash of the `request_uri`. The row
    /// is not changed: it is used up when an authorization made from it completes
    /// (`use_up_request_uri`).
    async fn load_pushed(
        &self,
        params: &AuthorizeParams,
        raw: &str,
        now: OffsetDateTime,
    ) -> Result<(AuthorizeParams, TokenHash), AuthorizeError> {
        let has = |name: &str| params.duplicated.contains(&name);
        if has("request_uri") || has("client_id") {
            return Err(non_redirectable(NonRedirectableError::DuplicateParameter));
        }
        let Some(client_id) = params.client_id.as_deref() else {
            return Err(non_redirectable(NonRedirectableError::MissingClientId));
        };
        let invalid = || non_redirectable(NonRedirectableError::InvalidRequestUri);
        let token = raw
            .strip_prefix(REQUEST_URI_PREFIX)
            .and_then(|rest| OpaqueToken::try_new(Secret::new(rest.to_owned())).ok())
            .ok_or_else(invalid)?;
        let hash = token.hash();
        // The row is not changed, so the unit of work is dropped without a commit.
        let mut uow = self.deps.store.begin().await?;
        let pushed = uow.pushed_authorization_requests().find(&hash).await?;
        let pushed = pushed
            .filter(|pushed| {
                !pushed.is_expired(now)
                    && !pushed.is_used()
                    && pushed.client_id().as_inner() == client_id
            })
            .ok_or_else(invalid)?;
        let mut params = AuthorizeParams::from_pairs(
            pushed
                .parameters()
                .iter()
                .cloned()
                .chain([("client_id".to_owned(), client_id.to_owned())]),
        );
        // The value `/par` accepted comes from its own column, not from `parameters`.
        params.issuer_state = pushed.issuer_state().map(|value| value.as_str().to_owned());
        Ok((params, hash))
    }

    /// Marks the pushed request of `request` used (FAPI 2.0 SP 5.3.2.2 Note 3). `Ok` when the
    /// request did not come from `/par`. The caller returns without committing on an error, so
    /// nothing is written.
    async fn use_up_request_uri(
        uow: &mut dyn UnitOfWork,
        request: &AuthorizationRequest,
        now: OffsetDateTime,
    ) -> Result<(), AuthorizeError> {
        let Some(hash) = request.request_uri_hash() else {
            return Ok(());
        };
        if uow
            .pushed_authorization_requests()
            .mark_used(hash, now)
            .await?
        {
            Ok(())
        } else {
            Err(non_redirectable(NonRedirectableError::InvalidRequestUri))
        }
    }

    /// Reports a redirectable error found by `start` (RFC 9700 §4.11.2).
    ///
    /// With a valid login session the error is redirected to the client at once. Without one,
    /// the error is stored and the user is sent to the login screen first, so that an
    /// unauthenticated request cannot bounce the user agent to an arbitrary registered URI.
    #[allow(clippy::too_many_arguments)] // the keys are one more input of the same decision
    async fn reject(
        &self,
        mut uow: Box<dyn UnitOfWork>,
        client: Client,
        redirect_uri: RedirectUri,
        state: Option<State>,
        signed_response: bool,
        rejection: Rejection,
        session: Option<&OpaqueToken>,
        signers: &PreparedSigners,
    ) -> Result<StartResult, AuthorizeError> {
        let deps = &self.deps;
        let now = deps.clock.now();
        let signed_in = signed_in(deps, uow.as_mut(), session, now).await?.is_some();
        // A dynamic or metadata document client's redirect URI is self-asserted, so even a
        // signed-in user is asked first.
        if signed_in && !is_unverified(&client) {
            let located = location(
                signers,
                &ResponseTarget {
                    issuer: &deps.config.issuer,
                    client_id: client.id(),
                    alg: client.authorization_signed_response_alg(),
                    redirect_uri: &redirect_uri,
                    signed: signed_response,
                },
                &error_params(
                    rejection.code.as_str(),
                    &rejection.description,
                    state.as_ref(),
                ),
                now,
            );
            // Persists audit events appended by the caller, even when signing failed.
            uow.commit().await?;
            return Err(match located {
                Ok(location) => AuthorizeError::Redirect {
                    location,
                    error: rejection.code,
                },
                Err(error) => error,
            });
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
                signed_response,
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
        csrf: Option<&OpaqueToken>,
    ) -> Result<LoginFormView, AuthorizeError> {
        let now = self.deps.clock.now();
        let mut uow = self.deps.store.begin().await?;
        let (client, redirect_uri, loopback_redirect, requirements, csrf_ok) =
            match self.load_pending(uow.as_mut(), request_id, now).await {
                Ok((request, client)) => {
                    let loopback = is_loopback_redirect(&client, request.redirect_uri());
                    let csrf_ok = csrf.is_some_and(|csrf| request.verify_csrf(csrf));
                    let requirements = request.authentication_requirements().clone();
                    let redirect_uri = request.redirect_uri().clone();
                    (client, redirect_uri, loopback, requirements, csrf_ok)
                }
                Err(e) if is_request_not_found(&e) => {
                    let (deferred, client) =
                        self.load_deferred(uow.as_mut(), request_id, now).await?;
                    let redirect_uri = deferred.redirect_uri().clone();
                    (client, redirect_uri, false, Default::default(), false)
                }
                Err(e) => return Err(e),
            };
        let reauthenticate = requirements.reauthenticate();
        Ok(LoginFormView {
            reauthenticate,
            max_age: requirements.max_age,
            acr_values: requirements.acr_values,
            login_hint: requirements.login_hint.filter(|_| csrf_ok),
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
        if !matches!(deps.config.login, LoginMode::Screen { password: true }) {
            return Err(non_redirectable(NonRedirectableError::RequestNotFound).into());
        }
        let mut uow = deps.store.begin().await?;
        let target = self
            .load_login_target(uow.as_mut(), request_id, csrf)
            .await?;
        password_login(deps, ctx, uow, target, credentials).await
    }

    /// Finishes the login of a user your own route has identified. Only with
    /// `LoginMode::External`. `csrf` is the value of the `komainu_csrf` cookie.
    ///
    /// # Errors
    ///
    /// `InvalidAuthentication` when the mode is another one (nothing is read or audited), when
    /// the request has `prompt=login` or `max_age` and `user.auth_time` is `None`, or when a
    /// reported value is invalid. `Inactive` when `is_active` is false for the user.
    /// `Authorize` for an unknown or expired request or a CSRF mismatch.
    pub async fn complete_login(
        &self,
        ctx: &RequestContext,
        request_id: AuthorizationRequestId,
        csrf: &OpaqueToken,
        user: AuthenticatedUser,
    ) -> Result<LoggedIn, LoginError> {
        if !matches!(self.deps.config.login, LoginMode::External { .. }) {
            return Err(LoginError::InvalidAuthentication(
                "external login is not enabled",
            ));
        }
        let mut uow = self.deps.store.begin().await?;
        let target = self
            .load_login_target(uow.as_mut(), request_id, csrf)
            .await?;
        finish_login(&self.deps, ctx, uow, target, user, "external", None).await
    }

    /// How the resource owner signs in (`ApplicationConfig::login`).
    pub fn login_mode(&self) -> &LoginMode {
        &self.deps.config.login
    }

    /// The first step of a login: the pending request (or deferred error) exists and the
    /// CSRF token matches. The request stays locked in `uow`.
    async fn load_login_target(
        &self,
        uow: &mut dyn UnitOfWork,
        request_id: AuthorizationRequestId,
        csrf: &OpaqueToken,
    ) -> Result<LoginTarget, LoginError> {
        let now = self.deps.clock.now();
        let request = uow
            .authorization_requests()
            .find_for_update(request_id)
            .await?
            .filter(|r| r.status() == AuthorizationRequestStatus::Pending && !r.is_expired(now));
        // A deferred error (RFC 9700 §4.11.2) shares the ID space and the login screen.
        let (client_id, csrf_ok) = match &request {
            Some(request) => (request.client_id().clone(), request.verify_csrf(csrf)),
            None => {
                let (deferred, _) = self.load_deferred(uow, request_id, now).await?;
                (deferred.client_id().clone(), deferred.verify_csrf(csrf))
            }
        };
        if !csrf_ok {
            return Err(non_redirectable(NonRedirectableError::CsrfMismatch).into());
        }
        Ok(LoginTarget {
            client_id: Some(client_id),
            request,
            now,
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
        let signers = PreparedSigners::prepare(self.deps.signing_keys.as_deref()).await;
        let mut uow = self.deps.store.begin().await?;
        let (request, client) = match self.load_pending(uow.as_mut(), request_id, now).await {
            Ok(found) => found,
            Err(e) if is_request_not_found(&e) => {
                let (deferred, client) = self.load_deferred(uow.as_mut(), request_id, now).await?;
                if signed_in(&self.deps, uow.as_mut(), session, now)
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
                let location = self.deferred_location(&signers, &deferred, &client, now)?;
                // Already consumed by a concurrent resume: usable only once.
                if !uow
                    .deferred_authorization_errors()
                    .delete(request_id)
                    .await?
                {
                    return Err(non_redirectable(NonRedirectableError::RequestNotFound));
                }
                uow.commit().await?;
                return Ok(AuthorizeOutcome::Redirect { location });
            }
            Err(e) => return Err(e),
        };
        let signed_in = signed_in(&self.deps, uow.as_mut(), session, now).await?;
        self.proceed(ctx, uow, &client, request, signed_in, false, &signers)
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
        let signers = PreparedSigners::prepare(self.deps.signing_keys.as_deref()).await;
        let mut uow = self.deps.store.begin().await?;
        // Intentionally no dynamic-client check: an admin client's deferred error is redirected
        // by `resume` anyway.
        let (deferred, client) = self.load_deferred(uow.as_mut(), request_id, now).await?;
        if !deferred.verify_csrf(csrf) {
            return Err(non_redirectable(NonRedirectableError::CsrfMismatch));
        }
        if signed_in(&self.deps, uow.as_mut(), session, now)
            .await?
            .is_none()
        {
            return Err(non_redirectable(NonRedirectableError::LoginRequired));
        }
        let location = self.deferred_location(&signers, &deferred, &client, now)?;
        // Already consumed by a concurrent request: usable only once.
        if !uow
            .deferred_authorization_errors()
            .delete(request_id)
            .await?
        {
            return Err(non_redirectable(NonRedirectableError::RequestNotFound));
        }
        uow.commit().await?;
        Ok(AuthorizeOutcome::Redirect { location })
    }

    /// The `Location` of a deferred error. No store access.
    fn deferred_location(
        &self,
        signers: &PreparedSigners,
        deferred: &DeferredAuthorizationError,
        client: &Client,
        now: OffsetDateTime,
    ) -> Result<String, AuthorizeError> {
        location(
            signers,
            &ResponseTarget {
                issuer: &self.deps.config.issuer,
                client_id: client.id(),
                alg: client.authorization_signed_response_alg(),
                redirect_uri: deferred.redirect_uri(),
                signed: deferred.signed_response(),
            },
            &error_params(
                deferred.error(),
                deferred.error_description(),
                deferred.state(),
            ),
            now,
        )
    }

    /// Records the user's consent decision. The outcome is `Redirect`, or
    /// `ErrorRedirectConfirmation` when an approval ends with an error for a self-asserted
    /// client (the session no longer satisfies the request).
    ///
    /// An approval is checked like `resume`; a session that has to be renewed is
    /// `NonRedirectableError::LoginRequired`. A denial is not checked: no code is issued.
    pub async fn decide(
        &self,
        ctx: &RequestContext,
        request_id: AuthorizationRequestId,
        csrf: &OpaqueToken,
        session: Option<&OpaqueToken>,
        approve: bool,
    ) -> Result<AuthorizeOutcome, AuthorizeError> {
        let deps = &self.deps;
        let now = deps.clock.now();
        let signers = PreparedSigners::prepare(deps.signing_keys.as_deref()).await;
        let mut uow = deps.store.begin().await?;
        let (mut request, client) = self.load_pending(uow.as_mut(), request_id, now).await?;
        if !request.verify_csrf(csrf) {
            return Err(non_redirectable(NonRedirectableError::CsrfMismatch));
        }
        let signed_in = signed_in(deps, uow.as_mut(), session, now).await?;
        let login_required = || non_redirectable(NonRedirectableError::LoginRequired);
        let (subject, authentication) = if approve {
            let check = check_session(
                &request,
                signed_in.as_ref().map(|(_, authentication)| authentication),
                &deps.config.acr_values_supported,
                now,
            );
            match (check, signed_in) {
                (SessionCheck::Reject(code), signed_in) => {
                    let subject = signed_in.map(|(subject, _)| subject);
                    return self
                        .end_with_error(ctx, uow, &client, request, code, subject, false, &signers)
                        .await;
                }
                (SessionCheck::Proceed, Some(signed_in)) => signed_in,
                (SessionCheck::Proceed | SessionCheck::Login, _) => return Err(login_required()),
            }
        } else {
            signed_in.ok_or_else(login_required)?
        };
        let not_found = |_| non_redirectable(NonRedirectableError::RequestNotFound);
        let mut events = Vec::new();
        let location = if approve {
            Self::use_up_request_uri(uow.as_mut(), &request, now).await?;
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
            request
                .approve(subject, authentication, now)
                .map_err(not_found)?;
            let (mut code, location) = self.issue_code(&signers, &client, &request, now)?;
            uow.authorization_requests().update(&request).await?;
            uow.authorization_codes().insert(&code).await?;
            uow.clients().mark_used(request.client_id(), now).await?;
            events.extend(request_events(deps, ctx, &mut request));
            events.extend(code_events(deps, ctx, &mut code));
            location
        } else {
            Self::use_up_request_uri(uow.as_mut(), &request, now).await?;
            request.deny(Some(subject), now).map_err(not_found)?;
            uow.authorization_requests().update(&request).await?;
            events.extend(request_events(deps, ctx, &mut request));
            location(
                &signers,
                &ResponseTarget {
                    issuer: &deps.config.issuer,
                    client_id: client.id(),
                    alg: client.authorization_signed_response_alg(),
                    redirect_uri: request.redirect_uri(),
                    signed: request.signed_response(),
                },
                &error_params(
                    AuthorizeErrorCode::AccessDenied.as_str(),
                    "the resource owner denied the request",
                    request.state(),
                ),
                now,
            )?
        };
        append_all(uow.as_mut(), events).await?;
        uow.commit().await?;
        Ok(AuthorizeOutcome::Redirect { location })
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

    /// Issues a code for an approved request and builds the redirect URI carrying it.
    fn issue_code(
        &self,
        signers: &PreparedSigners,
        client: &Client,
        request: &AuthorizationRequest,
        now: OffsetDateTime,
    ) -> Result<(AuthorizationCode, String), AuthorizeError> {
        let deps = &self.deps;
        let token = new_opaque_token(deps.random.as_ref());
        let code = AuthorizationCode::issue(
            token.hash(),
            request,
            now,
            ttl::effective_code_ttl(&deps.config, client),
        )
        .map_err(|e| AuthorizeError::Store(StoreError::Other(e.to_string())))?;
        let mut params = vec![("code", token.expose())];
        if let Some(state) = request.state() {
            params.push(("state", state.as_inner()));
        }
        let location = location(
            signers,
            &ResponseTarget {
                issuer: &deps.config.issuer,
                client_id: client.id(),
                alg: client.authorization_signed_response_alg(),
                redirect_uri: request.redirect_uri(),
                signed: request.signed_response(),
            },
            &params,
            now,
        )?;
        Ok((code, location))
    }

    /// Ends a request that cannot be authorized without asking the user (authentication.md,
    /// "エラーで終える"): denies it, uses up its `request_uri`, audits, and decides how the
    /// error reaches the client. `subject` is that of the valid login session, if any.
    /// `is_new` requests are not stored. Commits `uow`, unless signing the response fails. For a
    /// self-asserted client nothing is signed here: the response is signed when the user confirms
    /// (`confirm_error_redirect`).
    #[allow(clippy::too_many_arguments)] // one more input of the same decision each
    async fn end_with_error(
        &self,
        ctx: &RequestContext,
        mut uow: Box<dyn UnitOfWork>,
        client: &Client,
        mut request: AuthorizationRequest,
        code: AuthorizeErrorCode,
        subject: Option<Subject>,
        is_new: bool,
        signers: &PreparedSigners,
    ) -> Result<AuthorizeOutcome, AuthorizeError> {
        let deps = &self.deps;
        let now = deps.clock.now();
        let signed_in = subject.is_some();
        // Signed before anything is written: a signing failure leaves the request pending.
        let location = if is_unverified(client) {
            None
        } else {
            Some(location(
                signers,
                &ResponseTarget {
                    issuer: &deps.config.issuer,
                    client_id: client.id(),
                    alg: client.authorization_signed_response_alg(),
                    redirect_uri: request.redirect_uri(),
                    signed: request.signed_response(),
                },
                &error_params(code.as_str(), code.description(), request.state()),
                now,
            )?)
        };
        Self::use_up_request_uri(uow.as_mut(), &request, now).await?;
        request
            .deny(subject, now)
            .map_err(|_| non_redirectable(NonRedirectableError::RequestNotFound))?;
        if !is_new {
            uow.authorization_requests().update(&request).await?;
        }
        let events = request_events(deps, ctx, &mut request)
            .into_iter()
            .map(|event| event.detail("error", code.as_str()))
            .collect();
        append_all(uow.as_mut(), events).await?;

        if let Some(location) = location {
            uow.commit().await?;
            return Err(AuthorizeError::Redirect {
                location,
                error: code,
            });
        }
        // A self-asserted redirect URI: nobody who is not signed in is sent there, and a
        // signed-in user is asked first.
        if !signed_in {
            uow.commit().await?;
            return Err(AuthorizeError::LoginRejected);
        }
        let request_id = *request.id();
        let record = request.to_record();
        let prompt = ErrorRedirectPrompt {
            client_name: client.name().as_inner().to_string(),
            redirect_host: redirect_host(&record.redirect_uri),
            error: code.as_str().to_owned(),
        };
        let deferred = DeferredAuthorizationError::create(
            NewDeferredAuthorizationError {
                id: request_id,
                client_id: record.client_id,
                redirect_uri: record.redirect_uri,
                state: record.state,
                error: code.as_str().to_owned(),
                error_description: code.description().to_owned(),
                csrf_token_hash: record.csrf_token_hash,
                signed_response: record.signed_response,
            },
            now,
            deps.config.authorization_request_ttl,
        );
        uow.deferred_authorization_errors()
            .insert(&deferred)
            .await?;
        uow.commit().await?;
        Ok(AuthorizeOutcome::ErrorRedirectConfirmation { request_id, prompt })
    }

    /// Step 12 of `start`: decides login / consent / code issuance / error and commits.
    #[allow(clippy::too_many_arguments)] // the keys are one more input of the same decision
    async fn proceed(
        &self,
        ctx: &RequestContext,
        mut uow: Box<dyn UnitOfWork>,
        client: &Client,
        mut request: AuthorizationRequest,
        signed_in: Option<SignedIn>,
        is_new: bool,
        signers: &PreparedSigners,
    ) -> Result<AuthorizeOutcome, AuthorizeError> {
        let deps = &self.deps;
        let now = deps.clock.now();
        let request_id = *request.id();
        let check = check_session(
            &request,
            signed_in.as_ref().map(|(_, authentication)| authentication),
            &deps.config.acr_values_supported,
            now,
        );
        let (subject, authentication) = match (check, signed_in) {
            (SessionCheck::Reject(code), signed_in) => {
                let subject = signed_in.map(|(subject, _)| subject);
                return self
                    .end_with_error(ctx, uow, client, request, code, subject, is_new, signers)
                    .await;
            }
            (SessionCheck::Proceed, Some(signed_in)) => signed_in,
            (SessionCheck::Proceed | SessionCheck::Login, _) => {
                if is_new {
                    uow.authorization_requests().insert(&request).await?;
                }
                uow.commit().await?;
                return Ok(AuthorizeOutcome::LoginRequired { request_id });
            }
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
            Self::use_up_request_uri(uow.as_mut(), &request, now).await?;
            request
                .approve(subject, authentication, now)
                .map_err(|_| non_redirectable(NonRedirectableError::RequestNotFound))?;
            let (mut code, location) = self.issue_code(signers, client, &request, now)?;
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
        // OpenID Connect Core 3.1.2.1: `prompt=none` never shows a screen.
        if request.authentication_requirements().is_silent() {
            let code = AuthorizeErrorCode::ConsentRequired;
            return self
                .end_with_error(
                    ctx,
                    uow,
                    client,
                    request,
                    code,
                    Some(subject),
                    is_new,
                    signers,
                )
                .await;
        }
        if is_new {
            uow.authorization_requests().insert(&request).await?;
            uow.commit().await?;
        }
        Ok(AuthorizeOutcome::ConsentRequired {
            request_id,
            prompt: ConsentPrompt {
                client_name: client.name().as_inner().to_string(),
                unverified: is_unverified(client),
                client_id_host: client_id_host(client),
                redirect_host: redirect_host(request.redirect_uri()),
                loopback_redirect: is_loopback_redirect(client, request.redirect_uri()),
                scopes: scope_views(deps, request.scope()),
                resources: request
                    .target_resources()
                    .iter()
                    .map(|r| r.as_str().to_owned())
                    .collect(),
                authorization_details: detail_views(deps, request.authorization_details()),
                frame_ancestors: client.frame_ancestors().to_vec(),
            },
        })
    }
}
