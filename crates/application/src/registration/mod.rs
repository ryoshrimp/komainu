//! Dynamic client registration (RFC 7591) and client configuration (RFC 7592).

mod error;
mod metadata;
mod software_statement;
mod validate;

use komainu_domain::{
    Client, ClientId, ClientOrigin, DynamicRegistration, InitialAccessToken, OpaqueToken,
    RegistrationMetadata, Secret, SecurityProfile, TokenEndpointAuthMethod, TokenHash,
};
use serde_json::{Map, Value};
use time::OffsetDateTime;

pub use error::{RegistrationError, RegistrationErrorCode};
use software_statement::Rejection;
pub(crate) use validate::display_metadata;

use crate::admin::{AdminError, checks, delete_client_in};
use crate::audit::{AuditActor, AuditKind, AuditOutcome};
use crate::config::RegistrationMode;
use crate::context::RequestContext;
use crate::deps::Dependencies;
use crate::ids::new_opaque_token;
use crate::port::UnitOfWork;
use crate::support::{AuditEventExt, append_all, audit_event, client_events};

/// Client metadata as JSON members (RFC 7591 §2), as received.
#[derive(Debug, Clone, Default)]
pub struct RegistrationRequest {
    pub members: Map<String, Value>,
}

/// Client information response (RFC 7591 §3.2.1, RFC 7592 §3).
#[derive(Debug, Clone)]
pub struct ClientInformation {
    /// Serialized as the JSON response body as is.
    pub body: Map<String, Value>,
}

/// Dynamic client registration use cases.
#[derive(Clone)]
pub struct RegistrationService {
    deps: Dependencies,
}

impl From<AdminError> for RegistrationError {
    fn from(error: AdminError) -> Self {
        match error {
            AdminError::Store(e) => Self::Store(e),
            other => Self::metadata(other.to_string()),
        }
    }
}

/// Records the verified software statement in the metadata.
fn set_statement(
    metadata: &mut RegistrationMetadata,
    statement: Option<software_statement::Verified>,
) {
    if let Some(s) = statement {
        metadata.software_statement = Some(s.token);
        metadata.software_statement_issuer = Some(s.issuer);
    }
}

/// Whether a `fapi2` result must refuse the statement: only `ES256` is accepted (design §5.3).
fn statement_alg_refused(
    profile: Option<SecurityProfile>,
    statement: Option<&software_statement::Verified>,
) -> bool {
    profile.is_some() && statement.is_some_and(|s| s.alg != crate::assertion::fapi2_jws_alg())
}

impl RegistrationService {
    pub fn new(deps: Dependencies) -> Self {
        Self { deps }
    }

    pub fn mode(&self) -> RegistrationMode {
        self.deps.config.registration.mode
    }

    fn ensure_enabled(&self) -> Result<(), RegistrationError> {
        match self.mode() {
            RegistrationMode::Disabled => Err(RegistrationError::Disabled),
            _ => Ok(()),
        }
    }

    /// Records a rejection in its own unit of work (the failed one has been dropped).
    async fn audit_rejection(
        &self,
        ctx: &RequestContext,
        client_id: Option<&ClientId>,
        reason: &str,
    ) -> Result<(), RegistrationError> {
        let mut event = audit_event(
            &self.deps,
            ctx,
            AuditKind::RegistrationRejected,
            AuditOutcome::Failure,
            AuditActor::Client,
        )
        .detail("reason", reason);
        if let Some(id) = client_id {
            event = event.client(id);
        }
        let mut uow = self.deps.store.begin().await?;
        append_all(uow.as_mut(), vec![event]).await?;
        uow.commit().await?;
        Ok(())
    }

    /// The software statement error, after auditing the rejection.
    async fn reject_software_statement(
        &self,
        ctx: &RequestContext,
        client_id: Option<&ClientId>,
        rejection: Rejection,
    ) -> RegistrationError {
        if let Err(e) = self
            .audit_rejection(ctx, client_id, rejection.reason())
            .await
        {
            return e;
        }
        RegistrationError::Invalid {
            code: rejection.code(),
            description: rejection.description().to_owned(),
        }
    }

    /// Opens the unit of work of a registration and checks the initial access token, if the mode
    /// needs one. The returned token has this use counted but not saved.
    async fn begin_registration(
        &self,
        ctx: &RequestContext,
        initial_token: Option<&OpaqueToken>,
        now: OffsetDateTime,
    ) -> Result<(Box<dyn UnitOfWork>, Option<InitialAccessToken>), RegistrationError> {
        let mut uow = self.deps.store.begin().await?;
        if self.mode() != RegistrationMode::InitialAccessToken {
            return Ok((uow, None));
        }
        let outcome = match initial_token {
            None => Err("missing"),
            Some(token) => {
                match uow
                    .initial_access_tokens()
                    .find_by_hash_for_update(&token.hash())
                    .await?
                {
                    None => Err("not_found"),
                    Some(mut found) => found
                        .consume(now)
                        .map(|()| found)
                        .map_err(|rejection| rejection.as_str()),
                }
            }
        };
        match outcome {
            Ok(found) => Ok((uow, Some(found))),
            Err(reason) => {
                drop(uow);
                self.audit_rejection(ctx, None, reason).await?;
                Err(RegistrationError::InvalidToken)
            }
        }
    }

    /// POST /register. `initial_token` is the Bearer token, if any.
    /// `client_configuration_base` is `{public_base_url}/register` (no trailing slash).
    pub async fn register(
        &self,
        ctx: &RequestContext,
        request: RegistrationRequest,
        initial_token: Option<&OpaqueToken>,
        client_configuration_base: &str,
    ) -> Result<ClientInformation, RegistrationError> {
        let deps = &self.deps;
        self.ensure_enabled()?;
        let mut now = deps.clock.now();
        let (mut uow, mut consumed) = self.begin_registration(ctx, initial_token, now).await?;

        let mut fetched = None;
        if let Some((issuer, keys)) =
            software_statement::remote_keys(uow.as_mut(), &request.members).await?
        {
            // No unit of work is open while the keys are fetched. The initial access token is
            // checked again afterwards; its use is saved only once, with the client.
            drop(uow);
            fetched = Some(
                software_statement::fetch_and_verify(deps, &request.members, issuer, keys).await,
            );
            now = deps.clock.now();
            (uow, consumed) = self.begin_registration(ctx, initial_token, now).await?;
        }

        let (members, statement) = match software_statement::apply(
            deps,
            uow.as_mut(),
            &request.members,
            deps.clock.now(),
            fetched.as_ref(),
        )
        .await
        {
            Ok(applied) => applied,
            Err(software_statement::Error::Rejected(rejection)) => {
                drop(uow);
                return Err(self.reject_software_statement(ctx, None, rejection).await);
            }
            Err(software_statement::Error::Store(e)) => return Err(e.into()),
        };

        let id = ClientId::try_new(
            crate::ids::new_uuid_v7(deps.clock.as_ref(), deps.random.as_ref()).to_string(),
        )
        .map_err(validate::domain_error)?;
        let (new, mut metadata) = validate::validate(deps, &members, &id)?;
        if statement_alg_refused(new.security_profile, statement.as_ref()) {
            drop(uow);
            return Err(self
                .reject_software_statement(ctx, None, Rejection::Invalid)
                .await);
        }
        checks::check_profile_signing(&deps.config, new.security_profile, new.access_token.format)?;
        checks::check_authorization_response_signing(
            &deps.config,
            new.authorization.response_modes.as_deref(),
            new.authorization.signed_response_alg,
        )?;
        set_statement(&mut metadata, statement);
        checks::check_enabled(deps, Some(&new.auth_method), Some(&new.grant_types))?;
        checks::check_public_allowed(deps, new.client_type)?;
        checks::check_scopes(deps, &new.allowed_scopes)?;
        checks::check_keys(deps, &new.auth_method, new.keys.as_ref(), None)?;
        checks::check_tls_client_auth_subject(new.tls_client_auth_subject.as_ref())?;
        checks::check_certificate_bound(
            &deps.config,
            new.access_token.tls_client_certificate_bound,
        )?;

        let secret = matches!(
            &new.auth_method,
            TokenEndpointAuthMethod::ClientSecretBasic | TokenEndpointAuthMethod::ClientSecretPost
        )
        .then(|| new_opaque_token(deps.random.as_ref()));
        let rat = new_opaque_token(deps.random.as_ref());
        let mut client = Client::register_dynamic(
            new,
            secret.as_ref().map(OpaqueToken::hash),
            DynamicRegistration {
                metadata,
                registration_token_hash: rat.hash(),
            },
            now,
        )
        .map_err(validate::domain_error)?;

        uow.clients().insert(&client).await?;
        if let Some(token) = &consumed {
            uow.initial_access_tokens().update(token).await?;
        }
        append_all(
            uow.as_mut(),
            client_events(deps, ctx, &mut client, AuditActor::Client),
        )
        .await?;
        uow.commit().await?;
        Ok(metadata::client_information(
            &client,
            secret.as_ref(),
            &rat,
            client_configuration_base,
        ))
    }

    /// Opens a unit of work and locks the live dynamic client that `token` belongs to.
    /// Anything else is `InvalidToken`.
    async fn authenticate(
        &self,
        client_id: &str,
        token: &OpaqueToken,
    ) -> Result<(Box<dyn UnitOfWork>, Client), RegistrationError> {
        self.ensure_enabled()?;
        let id =
            ClientId::try_new(client_id.to_owned()).map_err(|_| RegistrationError::InvalidToken)?;
        let mut uow = self.deps.store.begin().await?;
        let hash: TokenHash = token.hash();
        let client = uow
            .clients()
            .find_by_registration_token_for_update(&hash)
            .await?
            .filter(|c| c.id() == &id && c.origin() == ClientOrigin::Dynamic && c.is_active())
            .ok_or(RegistrationError::InvalidToken)?;
        Ok((uow, client))
    }

    /// [`Self::authenticate`], then the checks of an update request against the client.
    async fn authenticate_update(
        &self,
        client_id: &str,
        token: &OpaqueToken,
        members: &Map<String, Value>,
    ) -> Result<(Box<dyn UnitOfWork>, Client), RegistrationError> {
        let (uow, client) = self.authenticate(client_id, token).await?;
        let id = client.id().as_inner().as_str();
        if members.get("client_id").and_then(Value::as_str) != Some(id) {
            return Err(RegistrationError::metadata(
                "client_id must be present and match the client",
            ));
        }
        if let Some(secret) = members.get("client_secret") {
            let matches = secret
                .as_str()
                .and_then(|s| OpaqueToken::try_new(Secret::new(s.to_owned())).ok())
                .is_some_and(|presented| client.verify_secret(&presented));
            if !matches {
                return Err(RegistrationError::metadata("client_secret does not match"));
            }
        }
        Ok((uow, client))
    }

    /// GET /register/{client_id}. Returns the presented registration access token as is.
    pub async fn read(
        &self,
        _ctx: &RequestContext,
        client_id: &str,
        token: &OpaqueToken,
        client_configuration_base: &str,
    ) -> Result<ClientInformation, RegistrationError> {
        let (_uow, client) = self.authenticate(client_id, token).await?;
        Ok(metadata::client_information(
            &client,
            None,
            token,
            client_configuration_base,
        ))
    }

    /// PUT /register/{client_id}: replaces the whole metadata and rotates the registration
    /// access token.
    pub async fn update(
        &self,
        ctx: &RequestContext,
        client_id: &str,
        token: &OpaqueToken,
        request: RegistrationRequest,
        client_configuration_base: &str,
    ) -> Result<ClientInformation, RegistrationError> {
        let deps = &self.deps;
        let members = &request.members;
        let (mut uow, mut client) = self.authenticate_update(client_id, token, members).await?;

        let mut fetched = None;
        if let Some((issuer, keys)) = software_statement::remote_keys(uow.as_mut(), members).await?
        {
            // No unit of work is open while the keys are fetched.
            drop(uow);
            fetched = Some(software_statement::fetch_and_verify(deps, members, issuer, keys).await);
            (uow, client) = self.authenticate_update(client_id, token, members).await?;
        }
        let id = client.id().clone();

        let (members, statement) = match software_statement::apply(
            deps,
            uow.as_mut(),
            members,
            deps.clock.now(),
            fetched.as_ref(),
        )
        .await
        {
            Ok(applied) => applied,
            Err(software_statement::Error::Rejected(rejection)) => {
                drop(uow);
                return Err(self
                    .reject_software_statement(ctx, Some(&id), rejection)
                    .await);
            }
            Err(software_statement::Error::Store(e)) => return Err(e.into()),
        };

        let (new, mut metadata) = validate::validate(deps, &members, &id)?;
        if statement_alg_refused(new.security_profile, statement.as_ref()) {
            drop(uow);
            return Err(self
                .reject_software_statement(ctx, Some(&id), Rejection::Invalid)
                .await);
        }
        checks::check_profile_signing(&deps.config, new.security_profile, new.access_token.format)?;
        checks::check_authorization_response_signing(
            &deps.config,
            new.authorization.response_modes.as_deref(),
            new.authorization.signed_response_alg,
        )?;
        set_statement(&mut metadata, statement);
        checks::check_enabled(deps, Some(&new.auth_method), Some(&new.grant_types))?;
        checks::check_public_allowed(deps, new.client_type)?;
        checks::check_scopes(deps, &new.allowed_scopes)?;
        checks::check_keys(deps, &new.auth_method, new.keys.as_ref(), None)?;
        checks::check_tls_client_auth_subject(new.tls_client_auth_subject.as_ref())?;
        checks::check_certificate_bound(
            &deps.config,
            new.access_token.tls_client_certificate_bound,
        )?;

        let rat = new_opaque_token(deps.random.as_ref());
        client
            .replace_registration(
                new,
                DynamicRegistration {
                    metadata,
                    registration_token_hash: rat.hash(),
                },
                deps.clock.now(),
            )
            .map_err(validate::domain_error)?;
        uow.clients().update(&client).await?;
        append_all(
            uow.as_mut(),
            client_events(deps, ctx, &mut client, AuditActor::Client),
        )
        .await?;
        uow.commit().await?;
        Ok(metadata::client_information(
            &client,
            None,
            &rat,
            client_configuration_base,
        ))
    }

    /// DELETE /register/{client_id}: deletes the client and revokes its grants.
    pub async fn delete(
        &self,
        ctx: &RequestContext,
        client_id: &str,
        token: &OpaqueToken,
    ) -> Result<(), RegistrationError> {
        let (mut uow, mut client) = self.authenticate(client_id, token).await?;
        delete_client_in(
            &self.deps,
            ctx,
            uow.as_mut(),
            &mut client,
            AuditActor::Client,
            self.deps.clock.now(),
        )
        .await?;
        uow.commit().await?;
        Ok(())
    }
}
