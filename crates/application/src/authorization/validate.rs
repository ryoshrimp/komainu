//! The checks of `/authorize` after the client is found, shared by `/authorize` and `/par`.

use std::str::FromStr;

use komainu_domain::{
    AuthorizationDetails, Client, ClientType, CodeChallenge, CodeChallengeMethod, GrantType,
    IssuerState, Jkt, PkceChallenge, RedirectUri, ResourceUri, ResponseMode, ScopeSet, State,
};

use super::{AuthorizeErrorCode, AuthorizeParams, NonRedirectableError};
use crate::audit::{AuditActor, AuditKind, AuditOutcome};
use crate::authorization_details::validate_new;
use crate::context::RequestContext;
use crate::deps::Dependencies;
use crate::port::{AuthorizationDetailStage, IssuerStateRequest, StoreError, UnitOfWork};
use crate::support::{AuditEventExt, audit_event};

/// A redirectable error found by `validate_request`, before it is either redirected or
/// deferred.
pub(crate) struct Rejection {
    pub code: AuthorizeErrorCode,
    pub description: String,
    /// The reason of a port failure, for the log. Never shown to the client.
    pub cause: Option<Box<str>>,
}

/// Where the parameters came from.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RequestEntry {
    /// `/authorize` without `request_uri`.
    Front,
    /// `POST /par`.
    Pushed,
    /// `/authorize` with `request_uri`: the stored parameters.
    FromPushed,
}

pub(crate) struct ValidatedRequest {
    pub redirect_uri: RedirectUri,
    pub redirect_uri_provided: bool,
    pub state: Option<State>,
    pub scope: ScopeSet,
    pub resources: Vec<ResourceUri>,
    pub authorization_details: AuthorizationDetails,
    pub dpop_jkt: Option<Jkt>,
    pub issuer_state: Option<IssuerState>,
    pub pkce: PkceChallenge,
    /// The response goes back as a signed JWT (JARM).
    pub signed_response: bool,
}

#[allow(clippy::large_enum_variant)] // built once per request, so boxing buys nothing
pub(crate) enum RequestInvalid {
    /// Not reported to the redirect URI.
    NonRedirectable(NonRedirectableError),
    /// Reported to `redirect_uri` (or held, see `AuthorizationService::reject`). `state` is
    /// `None` when `state` was malformed or duplicated.
    Rejected {
        redirect_uri: RedirectUri,
        state: Option<State>,
        rejection: Rejection,
        /// The error goes back as a signed JWT (JARM).
        signed_response: bool,
    },
}

/// Whether `client` can get a signed response now: `Dependencies::signing_keys` is set and
/// its algorithms include `client.authorization_signed_response_alg()`.
fn can_sign(deps: &Dependencies, client: &Client) -> bool {
    deps.signing_keys.as_ref().is_some_and(|keys| {
        keys.config()
            .algorithms()
            .contains(&client.authorization_signed_response_alg())
    })
}

fn fail(code: AuthorizeErrorCode, description: &str) -> Rejection {
    Rejection {
        code,
        description: description.to_owned(),
        cause: None,
    }
}

/// The checks of `/authorize` after the client is found, in the order of `start`.
/// Appends the `authorization.pkce_challenge_reused` audit event to `uow` when it rejects
/// for that reason; the caller commits.
pub(crate) async fn validate_request(
    deps: &Dependencies,
    ctx: &RequestContext,
    uow: &mut dyn UnitOfWork,
    client: &Client,
    params: &AuthorizeParams,
    entry: RequestEntry,
) -> Result<Result<ValidatedRequest, RequestInvalid>, StoreError> {
    let has = |name: &str| params.duplicated.contains(&name);
    let non_redirectable = |e| Ok(Err(RequestInvalid::NonRedirectable(e)));

    if has("client_id") || has("redirect_uri") {
        return non_redirectable(NonRedirectableError::DuplicateParameter);
    }
    let presented = match params.redirect_uri.as_deref() {
        Some(raw) => match RedirectUri::try_new(raw.to_owned()) {
            Ok(uri) => Some(uri),
            Err(_) => return non_redirectable(NonRedirectableError::InvalidRedirectUri),
        },
        None => None,
    };
    let redirect_uri = match client.resolve_redirect_uri(presented.as_ref()) {
        Ok(uri) => uri,
        Err(komainu_domain::RedirectUriError::NotRegistered) => {
            return non_redirectable(NonRedirectableError::RedirectUriMismatch);
        }
        Err(komainu_domain::RedirectUriError::Missing) => {
            return non_redirectable(NonRedirectableError::MissingRedirectUri);
        }
    };
    if redirect_uri.is_private_use() && !deps.config.allow_private_use_redirect_schemes {
        return non_redirectable(NonRedirectableError::RedirectUriSchemeNotAllowed);
    }

    // How an error is delivered: signed when the client asks for a JWT response it accepts, or
    // requires one. An unknown or repeated `response_mode` counts as `query`.
    let requested = match (has("response_mode"), params.response_mode.as_deref()) {
        (true, _) => None,
        (false, None) => Some(ResponseMode::Query),
        (false, Some(raw)) => ResponseMode::from_str(raw).ok(),
    };
    let signed = can_sign(deps, client)
        && match requested {
            Some(mode) if mode.is_jwt() => client.allows_response_mode(mode),
            _ => client.requires_signed_response(),
        };

    // 4: state must be valid before it can be echoed.
    let rejected = |state: Option<State>, rejection: Rejection| {
        Ok(Err(RequestInvalid::Rejected {
            redirect_uri: redirect_uri.clone(),
            state,
            rejection,
            signed_response: signed,
        }))
    };
    let state = match params.state.as_deref() {
        Some(raw) => match State::try_new(raw.to_owned()) {
            Ok(state) => Some(state),
            Err(_) => {
                return rejected(
                    None,
                    fail(AuthorizeErrorCode::InvalidRequest, "state is malformed"),
                );
            }
        },
        None => None,
    };
    // `issuer_state` counts only where `CredentialDatasets` is set; elsewhere it is unknown.
    let datasets = deps.credential_datasets.as_ref();
    let repeated = params
        .duplicated
        .iter()
        .any(|name| *name != "issuer_state" || datasets.is_some());
    let echo = if has("state") { None } else { state.clone() };
    let checked = (|| -> Result<_, Rejection> {
        // 5-9: errors reported to the client.
        if repeated {
            return Err(fail(
                AuthorizeErrorCode::InvalidRequest,
                "a parameter appears more than once",
            ));
        }
        // RFC 9101 §5: a request object is accepted only at `/par`.
        if entry == RequestEntry::Front && params.request.is_some() {
            return Err(fail(
                AuthorizeErrorCode::RequestNotSupported,
                "request objects are only accepted at the pushed authorization request endpoint",
            ));
        }
        // RFC 9126: a client (or the server) that requires PAR refuses a plain request.
        if entry == RequestEntry::Front
            && (deps.config.require_pushed_authorization_requests
                || client.require_pushed_authorization_requests())
        {
            return Err(fail(
                AuthorizeErrorCode::InvalidRequest,
                "pushed authorization request is required",
            ));
        }
        // RFC 9101 §10.5: a plain request carries no request object.
        if entry == RequestEntry::Front
            && (deps.config.require_signed_request_object || client.require_signed_request_object())
        {
            return Err(fail(
                AuthorizeErrorCode::InvalidRequest,
                "signed request object is required",
            ));
        }
        let mode = match params.response_mode.as_deref() {
            None => ResponseMode::Query,
            Some(raw) => ResponseMode::from_str(raw).map_err(|_| {
                fail(
                    AuthorizeErrorCode::InvalidRequest,
                    "response_mode is not supported",
                )
            })?,
        };
        if mode.is_jwt() && !can_sign(deps, client) {
            return Err(fail(
                AuthorizeErrorCode::InvalidRequest,
                "response_mode jwt is not available",
            ));
        }
        if !client.allows_response_mode(mode) {
            return Err(fail(
                AuthorizeErrorCode::InvalidRequest,
                "response_mode is not allowed for this client",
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
        if !client.supports_grant(&GrantType::AuthorizationCode)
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
        let requested = match params.scope.as_deref() {
            Some(raw) => Some(
                ScopeSet::parse(raw)
                    .map_err(|_| fail(AuthorizeErrorCode::InvalidScope, "scope is malformed"))?,
            ),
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
                client,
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
        let dpop_jkt =
            match params.dpop_jkt.as_deref() {
                Some(raw) => Some(Jkt::parse(raw).map_err(|_| {
                    fail(AuthorizeErrorCode::InvalidRequest, "dpop_jkt is malformed")
                })?),
                None => None,
            };

        // issuer_state (OID4VCI 1.0 §5.1.3): the format here, the port after the checks.
        let issuer_state =
            match (datasets, params.issuer_state.as_deref()) {
                (Some(_), Some(raw)) => Some(IssuerState::new(raw).map_err(|_| {
                    fail(AuthorizeErrorCode::InvalidRequest, "invalid issuer_state")
                })?),
                _ => None,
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
            mode.is_jwt(),
            scope,
            resources,
            authorization_details,
            dpop_jkt,
            issuer_state,
            challenge,
            method,
        ))
    })();
    let (
        signed_response,
        scope,
        resources,
        authorization_details,
        dpop_jkt,
        issuer_state,
        challenge,
        method,
    ) = match checked {
        Ok(checked) => checked,
        Err(rejection) => return rejected(echo, rejection),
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
        return rejected(
            echo,
            fail(
                AuthorizeErrorCode::InvalidRequest,
                "code_challenge was already used",
            ),
        );
    }

    // 11: the port is asked once per request. `/authorize` with a `request_uri` carries the
    // value `/par` accepted, so it does not ask again.
    if let (Some(datasets), Some(value), true) = (
        datasets,
        issuer_state.as_ref(),
        entry != RequestEntry::FromPushed,
    ) {
        let request = IssuerStateRequest::new(client.id(), value.as_str());
        match datasets.accept_issuer_state(request).await {
            Ok(true) => {}
            Ok(false) => {
                return rejected(
                    echo,
                    fail(AuthorizeErrorCode::InvalidRequest, "invalid issuer_state"),
                );
            }
            Err(error) => {
                let cause = error.to_string();
                let event = audit_event(
                    deps,
                    ctx,
                    AuditKind::AuthorizationIssuerStateCheckFailed,
                    AuditOutcome::Failure,
                    AuditActor::Client,
                )
                .client(client.id())
                .detail("error", cause.clone());
                uow.audit_log().append(&event).await?;
                let mut rejection = fail(
                    AuthorizeErrorCode::ServerError,
                    "issuer_state could not be checked",
                );
                rejection.cause = Some(cause.into_boxed_str());
                return rejected(echo, rejection);
            }
        }
    }

    Ok(Ok(ValidatedRequest {
        redirect_uri,
        redirect_uri_provided: presented.is_some(),
        state,
        scope,
        resources,
        authorization_details,
        dpop_jkt,
        issuer_state,
        pkce: PkceChallenge::new(challenge, method),
        signed_response,
    }))
}
