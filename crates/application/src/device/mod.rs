//! The Device Authorization Grant (RFC 8628): issuing codes, signing the user in, and the
//! user's decision on a `user_code`.

use std::fmt;
use std::net::IpAddr;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use komainu_domain::{
    AuthorizationDetails, Client, ClientId, DeviceAuthorization, GrantType, NewDeviceAuthorization,
    OpaqueToken, ScopeSet, Subject, UserCode, UserCodeAttempts,
};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

use crate::audit::{AuditActor, AuditKind, AuditOutcome};
use crate::authorization::{
    AuthorizationDetailView, AuthorizationService, AuthorizeError, LoggedIn, LoginError,
    NonRedirectableError, ScopeView, detail_views, scope_views,
};
use crate::authorization_details::validate_new;
use crate::config::LoginMode;
use crate::context::RequestContext;
use crate::ids::{new_opaque_token, random_string};
use crate::login::{LoginTarget, finish_login, password_login, signed_in};
use crate::port::{
    AuthenticatedUser, AuthorizationDetailStage, LoginCredentials, StoreError, UnitOfWork,
};
use crate::support::{
    AuditEventExt, ResourceRejection, append_all, audit_event, collect_params, collect_repeated,
    device_events, resolve_resources,
};
use crate::token::{
    AuthenticatedClient, ClientAuthentication, Endpoint, InvalidTargetReason, TokenError,
    TokenService,
};

/// How many `user_code`s are drawn before giving up because all of them are taken.
const MAX_USER_CODE_DRAWS: u32 = 5;

/// What the CSRF token of the signed-in forms is derived from, before the session token.
const CSRF_CONTEXT: &[u8] = b"komainu:device-csrf:";

/// Handles `POST /device_authorization` and the screens of `/device`.
#[derive(Clone)]
pub struct DeviceAuthorizationService {
    authorization: AuthorizationService,
    token: TokenService,
}

/// Parameters of `POST /device_authorization`, without client credentials.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct DeviceAuthorizationRequest {
    pub scope: Option<String>,
    /// [`Self::from_pairs`] drops empty values (RFC 8628 §3.1).
    pub resources: Vec<String>,
    pub authorization_details: Option<String>,
    /// Parameters other than `resource` that appear more than once.
    pub duplicated: Vec<&'static str>,
}

impl DeviceAuthorizationRequest {
    /// Reads the form. Empty values are absent; unknown parameters are ignored.
    pub fn from_pairs(pairs: impl IntoIterator<Item = (String, String)>) -> Self {
        let pairs: Vec<(String, String)> = pairs.into_iter().collect();
        let mut resources = collect_repeated(&pairs, "resource");
        resources.retain(|value| !value.is_empty());
        let ([scope, authorization_details], duplicated) =
            collect_params(pairs, ["scope", "authorization_details"]);
        Self {
            scope,
            resources,
            authorization_details,
            duplicated,
        }
    }
}

impl fmt::Debug for DeviceAuthorizationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceAuthorizationRequest")
            .field("scope", &self.scope)
            .field("resources", &self.resources)
            .field(
                "authorization_details",
                &self.authorization_details.as_ref().map(|_| "[REDACTED]"),
            )
            .field("duplicated", &self.duplicated)
            .finish()
    }
}

/// The successful response of `POST /device_authorization` (RFC 8628 §3.2).
#[non_exhaustive]
pub struct DeviceAuthorizationResponse {
    pub device_code: OpaqueToken,
    /// "WDJB-MJHT".
    pub user_code: String,
    pub verification_uri: String,
    /// Only when `DeviceAuthorizationConfig::verification_uri_complete` is on.
    pub verification_uri_complete: Option<String>,
    /// Seconds.
    pub expires_in: u64,
    /// The polling interval in seconds.
    pub interval: u32,
}

/// Shows neither code.
impl fmt::Debug for DeviceAuthorizationResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceAuthorizationResponse")
            .field("verification_uri", &self.verification_uri)
            .field("expires_in", &self.expires_in)
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

/// How the network of the user compares with the one the device sent its request from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceNetwork {
    /// The same IPv4 address, or IPv6 addresses in the same /64.
    Same,
    Different,
    /// An address is not known.
    Unknown,
}

impl DeviceNetwork {
    fn compare(current: Option<IpAddr>, requested: Option<IpAddr>) -> Self {
        let (Some(current), Some(requested)) = (current, requested) else {
            return Self::Unknown;
        };
        let same = match (current.to_canonical(), requested.to_canonical()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => a == b,
            (IpAddr::V6(a), IpAddr::V6(b)) => a.octets()[..8] == b.octets()[..8],
            // Different versions count as different, so that a request over the other one
            // does not avoid the warning.
            _ => false,
        };
        if same { Self::Same } else { Self::Different }
    }

    /// The value of the audit detail `network`.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Same => "same",
            Self::Different => "different",
            Self::Unknown => "unknown",
        }
    }
}

/// The data of the confirmation screen.
#[derive(Clone)]
#[non_exhaustive]
pub struct DevicePrompt {
    pub client_name: String,
    /// "WDJB-MJHT".
    pub user_code: String,
    pub scopes: Vec<ScopeView>,
    /// From `DeviceAuthorization::target_resources`.
    pub resources: Vec<String>,
    pub authorization_details: Vec<AuthorizationDetailView>,
    /// The address the device sent its request from.
    pub requested_ip: Option<IpAddr>,
    pub network: DeviceNetwork,
    pub requested_at: OffsetDateTime,
    /// Whole minutes since `requested_at`.
    pub requested_minutes_ago: u64,
}

/// Does not show `user_code`.
impl fmt::Debug for DevicePrompt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevicePrompt")
            .field("client_name", &self.client_name)
            .field("scopes", &self.scopes)
            .field("resources", &self.resources)
            .field("authorization_details", &self.authorization_details)
            .field("requested_ip", &self.requested_ip)
            .field("network", &self.network)
            .field("requested_at", &self.requested_at)
            .field("requested_minutes_ago", &self.requested_minutes_ago)
            .finish_non_exhaustive()
    }
}

/// Errors of the screens of `/device`.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DeviceVerificationError {
    #[error("login required")]
    LoginRequired,
    /// Wrong, expired, decided, or entered by another user first.
    #[error("invalid user code")]
    InvalidCode,
    #[error("too many attempts")]
    TooManyAttempts { retry_after: Duration },
    #[error("store error: {0}")]
    Store(StoreError),
}

impl From<StoreError> for DeviceVerificationError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// The client of `authorization`, if it is still active and may use `device_code`.
async fn allowed_client(
    uow: &mut dyn UnitOfWork,
    authorization: &DeviceAuthorization,
) -> Result<Option<Client>, StoreError> {
    Ok(uow
        .clients()
        .find(authorization.client_id())
        .await?
        .filter(|c| c.is_active() && c.supports_grant(&GrantType::DeviceCode)))
}

impl DeviceAuthorizationService {
    /// Both must be built from the same `Dependencies`.
    pub fn new(authorization: AuthorizationService, token: TokenService) -> Self {
        Self {
            authorization,
            token,
        }
    }

    /// The flow is on: see `ApplicationConfig::active_device_authorization`.
    pub fn is_enabled(&self) -> bool {
        self.token
            .deps
            .config
            .active_device_authorization()
            .is_some()
    }

    /// `verification_uri_complete` is on.
    pub fn accepts_prefilled_code(&self) -> bool {
        self.token
            .deps
            .config
            .active_device_authorization()
            .is_some_and(|c| c.verification_uri_complete)
    }

    /// Handles `POST /device_authorization` (RFC 8628 §3.1).
    pub async fn authorize(
        &self,
        ctx: &RequestContext,
        auth: ClientAuthentication,
        request: DeviceAuthorizationRequest,
    ) -> Result<DeviceAuthorizationResponse, TokenError> {
        let deps = &self.token.deps;
        let Some(settings) = deps.config.active_device_authorization() else {
            return Err(TokenError::UnsupportedGrantType);
        };
        if !request.duplicated.is_empty() {
            return Err(TokenError::InvalidRequest);
        }
        let AuthenticatedClient {
            mut uow, client, ..
        } = self
            .token
            .authenticate_client(ctx, &auth, Endpoint::DeviceAuthorization, None)
            .await?;
        if !client.supports_grant(&GrantType::DeviceCode) {
            return Err(TokenError::UnauthorizedClient);
        }
        let requested = request
            .scope
            .as_deref()
            .map(ScopeSet::parse)
            .transpose()
            .map_err(|_| TokenError::InvalidScope)?;
        let scope = client
            .resolve_scope(requested.as_ref())
            .map_err(|_| TokenError::InvalidScope)?;
        let resources = resolve_resources(&client, &request.resources).map_err(|reason| {
            TokenError::InvalidTarget(match reason {
                ResourceRejection::Malformed => InvalidTargetReason::InvalidUri,
                ResourceRejection::NotAllowed => InvalidTargetReason::NotAllowedForGrant,
            })
        })?;
        let authorization_details = match request.authorization_details.as_deref() {
            Some(raw) => validate_new(
                raw,
                &client,
                deps.authorization_details.as_ref(),
                AuthorizationDetailStage::AuthorizationRequest,
            )
            .map_err(TokenError::InvalidAuthorizationDetails)?,
            None => AuthorizationDetails::none(),
        };

        let now = deps.clock.now();
        let device_code = new_opaque_token(deps.random.as_ref());
        let mut attempts = 0;
        let (mut authorization, user_code) = loop {
            let raw = random_string(deps.random.as_ref(), UserCode::ALPHABET, UserCode::LENGTH);
            let user_code = UserCode::parse(&raw).expect("made of the user code alphabet");
            let authorization = DeviceAuthorization::issue(
                NewDeviceAuthorization {
                    id: device_code.hash(),
                    user_code_hash: user_code.hash(),
                    client_id: client.id().clone(),
                    scope: scope.clone(),
                    resources: resources.clone(),
                    authorization_details: authorization_details.clone(),
                    requested_ip: ctx.client_ip,
                    ttl: settings.ttl,
                },
                now,
            );
            if uow.device_authorizations().insert(&authorization).await? {
                break (authorization, user_code);
            }
            attempts += 1;
            if attempts == MAX_USER_CODE_DRAWS {
                return Err(TokenError::Server(StoreError::Other(
                    "no free user_code was found".to_owned(),
                )));
            }
        };
        let events = device_events(deps, ctx, &mut authorization, None);
        append_all(uow.as_mut(), events).await?;
        uow.commit().await?;

        let verification_uri = format!("{}/device", deps.config.issuer.trim_end_matches('/'));
        let user_code = user_code.formatted();
        let verification_uri_complete = settings
            .verification_uri_complete
            .then(|| format!("{verification_uri}?user_code={user_code}"));
        Ok(DeviceAuthorizationResponse {
            device_code,
            user_code,
            verification_uri,
            verification_uri_complete,
            expires_in: settings.ttl.whole_seconds().unsigned_abs(),
            interval: DeviceAuthorization::INITIAL_INTERVAL_SECS,
        })
    }

    /// The CSRF token of the forms shown to this session: base64url (no padding) of
    /// SHA-256("komainu:device-csrf:" followed by the session token).
    pub fn csrf_token(&self, session: &OpaqueToken) -> String {
        let digest = Sha256::new()
            .chain_update(CSRF_CONTEXT)
            .chain_update(session.expose())
            .finalize();
        URL_SAFE_NO_PAD.encode(digest)
    }

    /// A new random value for the CSRF cookie of the login form, which is shown before there is
    /// a session to derive one from: 32 random bytes in base64url.
    pub fn new_login_csrf_token(&self) -> OpaqueToken {
        new_opaque_token(self.token.deps.random.as_ref())
    }

    /// Whether `session` is a valid login session of an active user.
    pub async fn is_signed_in(&self, session: Option<&OpaqueToken>) -> Result<bool, StoreError> {
        let deps = &self.authorization.deps;
        let mut uow = deps.store.begin().await?;
        let now = deps.clock.now();
        Ok(signed_in(deps, uow.as_mut(), session, now).await?.is_some())
    }

    /// Authenticates the user with a password and starts a login session. Only for
    /// `LoginMode::Screen { password: true }`; otherwise it is
    /// `NonRedirectableError::RequestNotFound` and the password is not checked.
    pub async fn login(
        &self,
        ctx: &RequestContext,
        credentials: LoginCredentials,
    ) -> Result<LoggedIn, LoginError> {
        let deps = &self.authorization.deps;
        if !matches!(deps.config.login, LoginMode::Screen { password: true }) {
            let error = AuthorizeError::NonRedirectable(NonRedirectableError::RequestNotFound);
            return Err(error.into());
        }
        let uow = deps.store.begin().await?;
        password_login(deps, ctx, uow, self.login_target(), credentials).await
    }

    /// Starts a login session for a user that your own route identified
    /// (`LoginMode::External`). The caller checks that the request belongs to the browser;
    /// `Komainu::complete_device_login` does that.
    ///
    /// # Errors
    ///
    /// `InvalidAuthentication` for another login mode, when `user.auth_time` is `None`, or for
    /// another invalid report; `Inactive` for an inactive user; and `Store`.
    pub async fn complete_login(
        &self,
        ctx: &RequestContext,
        user: AuthenticatedUser,
    ) -> Result<LoggedIn, LoginError> {
        let deps = &self.authorization.deps;
        if !matches!(deps.config.login, LoginMode::External { .. }) {
            return Err(LoginError::InvalidAuthentication(
                "external login is not enabled",
            ));
        }
        let uow = deps.store.begin().await?;
        finish_login(deps, ctx, uow, self.login_target(), user, "external", None).await
    }

    /// A login of `/device` is for no client and no authorization request.
    fn login_target(&self) -> LoginTarget {
        LoginTarget {
            client_id: None,
            request: None,
            now: self.authorization.deps.clock.now(),
        }
    }

    /// Looks up the `user_code` the signed-in user entered and binds it to them. A wrong one
    /// is counted against the user.
    pub async fn verify(
        &self,
        ctx: &RequestContext,
        session: Option<&OpaqueToken>,
        user_code: &str,
    ) -> Result<DevicePrompt, DeviceVerificationError> {
        let deps = &self.token.deps;
        if !self.is_enabled() {
            return Err(DeviceVerificationError::InvalidCode);
        }
        let now = deps.clock.now();
        let mut uow = deps.store.begin().await?;
        let Some((subject, _)) = signed_in(deps, uow.as_mut(), session, now).await? else {
            return Err(DeviceVerificationError::LoginRequired);
        };
        // Locked before the code is looked up, so that concurrent guesses are all counted.
        let attempts = uow.user_code_attempts().lock(&subject, now).await?;
        if let Some(until) = attempts.blocked_until(now) {
            return Err(DeviceVerificationError::TooManyAttempts {
                retry_after: until - now,
            });
        }

        let code = UserCode::parse(user_code).ok();
        let mut found = match &code {
            Some(code) => {
                uow.device_authorizations()
                    .find_by_user_code_for_update(&code.hash())
                    .await?
            }
            None => None,
        };
        let client = match &found {
            Some(authorization) => allowed_client(uow.as_mut(), authorization).await?,
            None => None,
        };
        let claimed = match (code, &mut found, client) {
            (Some(code), Some(authorization), Some(client)) => authorization
                .claim(&subject, now)
                .ok()
                .map(|()| (code, authorization, client)),
            _ => None,
        };
        let Some((code, authorization, client)) = claimed else {
            let client_id = found.as_ref().map(DeviceAuthorization::client_id);
            return Err(self
                .count_failure(ctx, uow, attempts, &subject, client_id, now)
                .await?);
        };
        uow.device_authorizations().update(authorization).await?;
        uow.commit().await?;

        let requested_at = authorization.issued_at();
        Ok(DevicePrompt {
            client_name: client.name().as_inner().to_string(),
            user_code: code.formatted(),
            scopes: scope_views(deps, authorization.scope()),
            resources: authorization
                .target_resources()
                .iter()
                .map(|r| r.as_str().to_owned())
                .collect(),
            authorization_details: detail_views(deps, authorization.authorization_details()),
            requested_ip: authorization.requested_ip(),
            network: DeviceNetwork::compare(ctx.client_ip, authorization.requested_ip()),
            requested_at,
            requested_minutes_ago: u64::try_from((now - requested_at).whole_minutes()).unwrap_or(0),
        })
    }

    /// Records a wrong `user_code` with its audit event, commits, and returns the error to
    /// report. The entered code is not recorded.
    async fn count_failure(
        &self,
        ctx: &RequestContext,
        mut uow: Box<dyn UnitOfWork>,
        mut attempts: UserCodeAttempts,
        subject: &Subject,
        client_id: Option<&ClientId>,
        now: OffsetDateTime,
    ) -> Result<DeviceVerificationError, StoreError> {
        attempts.record_failure(now);
        uow.user_code_attempts().update(&attempts).await?;
        let mut event = audit_event(
            &self.token.deps,
            ctx,
            AuditKind::UserCodeFailed,
            AuditOutcome::Failure,
            AuditActor::User,
        )
        .subject(subject)
        .detail("failures", attempts.failures.to_string())
        .detail("locked", attempts.blocked_until(now).is_some().to_string());
        if let Some(client_id) = client_id {
            event = event.client(client_id);
        }
        append_all(uow.as_mut(), vec![event]).await?;
        uow.commit().await?;
        Ok(DeviceVerificationError::InvalidCode)
    }

    /// Allows or denies the device that showed `user_code`. Only a code the user entered with
    /// [`Self::verify`] can be decided.
    pub async fn decide(
        &self,
        ctx: &RequestContext,
        session: Option<&OpaqueToken>,
        user_code: &str,
        approve: bool,
    ) -> Result<(), DeviceVerificationError> {
        let deps = &self.token.deps;
        if !self.is_enabled() {
            return Err(DeviceVerificationError::InvalidCode);
        }
        let now = deps.clock.now();
        let mut uow = deps.store.begin().await?;
        let Some((subject, authentication)) = signed_in(deps, uow.as_mut(), session, now).await?
        else {
            return Err(DeviceVerificationError::LoginRequired);
        };
        let code = UserCode::parse(user_code).map_err(|_| DeviceVerificationError::InvalidCode)?;
        let mut authorization = uow
            .device_authorizations()
            .find_by_user_code_for_update(&code.hash())
            .await?
            .ok_or(DeviceVerificationError::InvalidCode)?;
        let decided = if approve {
            authorization.approve(&subject, authentication, now)
        } else {
            authorization.deny(&subject, now)
        };
        decided.map_err(|_| DeviceVerificationError::InvalidCode)?;
        // Only after the user's binding is checked, so that the response time of another user's
        // code does not differ from that of an unknown one. Dropping the unit of work discards
        // the decision.
        if allowed_client(uow.as_mut(), &authorization)
            .await?
            .is_none()
        {
            return Err(DeviceVerificationError::InvalidCode);
        }
        uow.device_authorizations().update(&authorization).await?;
        if approve {
            uow.clients()
                .mark_used(authorization.client_id(), now)
                .await?;
        }
        let network = DeviceNetwork::compare(ctx.client_ip, authorization.requested_ip());
        let events = device_events(deps, ctx, &mut authorization, Some(network));
        append_all(uow.as_mut(), events).await?;
        uow.commit().await?;
        Ok(())
    }
}
