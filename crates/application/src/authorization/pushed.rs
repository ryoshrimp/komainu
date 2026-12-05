//! `POST /par` (RFC 9126): the use case.

use komainu_domain::{NewPushedAuthorizationRequest, PushedAuthorizationRequest};

use super::validate::{RequestEntry, RequestInvalid, validate_request};
use super::{AuthorizationService, AuthorizeErrorCode, AuthorizeParams, NonRedirectableError};
use crate::audit::{AuditActor, AuditKind, AuditOutcome};
use crate::context::RequestContext;
use crate::ids::new_opaque_token;
use crate::port::StoreError;
use crate::support::{AuditEventExt, append_all, audit_event};
use crate::token::{AuthenticatedClient, ClientAuthentication, Endpoint, TokenError, TokenService};

/// Handles `POST /par`.
#[derive(Clone)]
pub struct PushedAuthorizationService {
    authorization: AuthorizationService,
    token: TokenService,
}

/// The successful response of `POST /par`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushedAuthorizationResponse {
    /// `urn:ietf:params:oauth:request_uri:` followed by 43 base64url characters.
    pub request_uri: String,
    /// Seconds; `ApplicationConfig::pushed_authorization_request_ttl`.
    pub expires_in: u64,
}

/// Errors of `POST /par`.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PushedAuthorizationError {
    /// 400 with an authorization error code (RFC 9126 §2.3).
    #[error("{}", code.as_str())]
    Rejected {
        code: AuthorizeErrorCode,
        description: String,
    },
    /// Same meaning as [`TokenError::InvalidClient`] (401).
    #[error("invalid_client")]
    InvalidClient { basic_attempted: bool },
    /// Same meaning as [`TokenError::TemporarilyUnavailable`] (503).
    #[error("temporarily_unavailable")]
    TemporarilyUnavailable,
    /// Same meaning as [`TokenError::UseAttestationChallenge`] (400).
    #[error("use_attestation_challenge")]
    UseAttestationChallenge { challenge: String },
    /// Same meaning as [`TokenError::UseFreshAttestation`] (400).
    #[error("use_fresh_attestation")]
    UseFreshAttestation,
    /// 500; logged by the HTTP layer, not shown to the client.
    #[error("store error: {0}")]
    Server(StoreError),
}

impl PushedAuthorizationError {
    /// The `error` value: the code of `Rejected`, "invalid_client",
    /// "temporarily_unavailable" or "server_error".
    pub fn code(&self) -> &'static str {
        match self {
            Self::Rejected { code, .. } => code.as_str(),
            Self::InvalidClient { .. } => "invalid_client",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
            Self::UseAttestationChallenge { .. } => "use_attestation_challenge",
            Self::UseFreshAttestation => "use_fresh_attestation",
            Self::Server(_) => "server_error",
        }
    }

    /// The client authentication failures of `authenticate_client`.
    fn from_authentication(error: TokenError) -> Self {
        match error {
            TokenError::InvalidClient { basic_attempted } => {
                Self::InvalidClient { basic_attempted }
            }
            TokenError::InvalidRequest => Self::invalid_request("The request is malformed."),
            TokenError::TemporarilyUnavailable => Self::TemporarilyUnavailable,
            TokenError::UseAttestationChallenge { challenge } => {
                Self::UseAttestationChallenge { challenge }
            }
            TokenError::UseFreshAttestation => Self::UseFreshAttestation,
            TokenError::Server(e) => Self::Server(e),
            _ => Self::Server(StoreError::Other(
                "unexpected client authentication error".to_owned(),
            )),
        }
    }

    fn invalid_request(description: &str) -> Self {
        Self::Rejected {
            code: AuthorizeErrorCode::InvalidRequest,
            description: description.to_owned(),
        }
    }
}

fn non_redirectable_description(error: &NonRedirectableError) -> &'static str {
    match error {
        NonRedirectableError::DuplicateParameter => "a parameter appears more than once",
        NonRedirectableError::InvalidRedirectUri => "redirect_uri is malformed",
        NonRedirectableError::RedirectUriMismatch => {
            "redirect_uri is not registered for this client"
        }
        NonRedirectableError::MissingRedirectUri => "redirect_uri is required for this client",
        NonRedirectableError::RedirectUriSchemeNotAllowed => "redirect_uri scheme is not allowed",
        _ => "the request is invalid",
    }
}

impl PushedAuthorizationService {
    /// `authorization` and `token` must be built from the same `Dependencies`.
    pub fn new(authorization: AuthorizationService, token: TokenService) -> Self {
        Self {
            authorization,
            token,
        }
    }

    /// Handles `POST /par` (RFC 9126 §2). `params` has no `client_id`: the HTTP layer moves
    /// it into `auth`.
    pub async fn push(
        &self,
        ctx: &RequestContext,
        auth: ClientAuthentication,
        params: AuthorizeParams,
    ) -> Result<PushedAuthorizationResponse, PushedAuthorizationError> {
        let deps = &self.authorization.deps;
        let AuthenticatedClient {
            mut uow, client, ..
        } = self
            .token
            .authenticate_client(ctx, &auth, Endpoint::PushedAuthorization, None)
            .await
            .map_err(PushedAuthorizationError::from_authentication)?;
        if params.request_uri.is_some() {
            return Err(PushedAuthorizationError::invalid_request(
                "request_uri must not be pushed",
            ));
        }
        if params.request.is_some() {
            return Err(PushedAuthorizationError::invalid_request(
                "request objects are not supported",
            ));
        }
        let issuer_state = match validate_request(
            deps,
            ctx,
            uow.as_mut(),
            &client,
            &params,
            RequestEntry::Pushed,
        )
        .await
        .map_err(PushedAuthorizationError::Server)?
        {
            Ok(validated) => validated.issuer_state,
            Err(RequestInvalid::Rejected { rejection, .. }) => {
                // The PKCE reuse audit event is in `uow`.
                uow.commit()
                    .await
                    .map_err(PushedAuthorizationError::Server)?;
                if rejection.code == AuthorizeErrorCode::ServerError {
                    // A port failed: 500, not a 400 the client could fix.
                    return Err(PushedAuthorizationError::Server(StoreError::Other(
                        rejection.cause.map_or(rejection.description, String::from),
                    )));
                }
                return Err(PushedAuthorizationError::Rejected {
                    code: rejection.code,
                    description: rejection.description,
                });
            }
            Err(RequestInvalid::NonRedirectable(error)) => {
                return Err(PushedAuthorizationError::invalid_request(
                    non_redirectable_description(&error),
                ));
            }
        };

        let ttl = deps.config.pushed_authorization_request_ttl;
        let token = new_opaque_token(deps.random.as_ref());
        let pushed = PushedAuthorizationRequest::create(
            NewPushedAuthorizationRequest {
                request_uri_hash: token.hash(),
                client_id: client.id().clone(),
                parameters: params.to_pairs(),
                issuer_state,
            },
            deps.clock.now(),
            ttl,
        );
        uow.pushed_authorization_requests()
            .insert(&pushed)
            .await
            .map_err(PushedAuthorizationError::Server)?;
        let event = audit_event(
            deps,
            ctx,
            AuditKind::AuthorizationRequestPushed,
            AuditOutcome::Success,
            AuditActor::Client,
        )
        .client(client.id());
        append_all(uow.as_mut(), vec![event])
            .await
            .map_err(PushedAuthorizationError::Server)?;
        uow.commit()
            .await
            .map_err(PushedAuthorizationError::Server)?;
        Ok(PushedAuthorizationResponse {
            request_uri: format!("{}{}", super::REQUEST_URI_PREFIX, token.expose()),
            expires_in: u64::try_from(ttl.whole_seconds()).unwrap_or(0),
        })
    }
}
