//! Administration use cases for clients and users (used by the CLI).

pub(crate) mod checks;
mod error;
mod initial_access_token;
mod issuer;
mod resource_server;

use std::collections::BTreeSet;

use komainu_domain::{
    AccessTokenFormat, AuthorizationDetailType, Client, ClientId, ClientKeys, ClientName,
    ClientOrigin, ClientType, ClientUpdate, GrantType, JweSettings, NewClient, NewPassword,
    OpaqueToken, Origin, RedirectUri, ResourceUri, RevocationReason, ScopeSet, SecurityProfile,
    SigningAlgorithm, TlsClientAuthSubject, TokenEndpointAuthMethod, User, UserId, Username,
};
use time::OffsetDateTime;

pub use error::AdminError;
pub use initial_access_token::{
    InitialAccessTokenView, IssueInitialAccessToken, IssuedInitialAccessToken,
};
pub use issuer::{IssuerView, RegisterIssuer, SubjectMappingView};
pub use resource_server::{RegisterResourceServer, ResourceServerView, UpdateResourceServer};

use crate::audit::AuditActor;
use crate::context::RequestContext;
use crate::deps::Dependencies;
use crate::ids::{new_opaque_token, new_uuid_v7};
use crate::port::{ListPage, UnitOfWork};
use crate::support::{append_all, client_events, grant_events, user_events};

/// Input of [`AdminService::register_client`].
#[derive(Debug, Clone)]
pub struct RegisterClient {
    /// The `client_id`. `None`: a new UUIDv7. [`AdminError::Conflict`] when it is taken.
    pub client_id: Option<ClientId>,
    pub name: ClientName,
    pub client_type: ClientType,
    pub auth_method: TokenEndpointAuthMethod,
    pub redirect_uris: Vec<RedirectUri>,
    pub grant_types: BTreeSet<GrantType>,
    pub allowed_scopes: ScopeSet,
    pub default_scopes: ScopeSet,
    pub skip_consent: bool,
    /// Required for `private_key_jwt` and when `introspection_encryption` is set, forbidden
    /// otherwise (extension methods may have them).
    pub keys: Option<ClientKeys>,
    pub allowed_origins: Vec<Origin>,
    /// Origins that may frame the login and consent screens.
    pub frame_ancestors: Vec<Origin>,
    pub access_token_format: AccessTokenFormat,
    pub access_token_audiences: Vec<ResourceUri>,
    /// `authorization_details` types the client may use. Each must be supported by the server.
    pub authorization_details_types: Vec<AuthorizationDetailType>,
    pub access_token_signing_alg: SigningAlgorithm,
    pub introspection_allowed: bool,
    pub introspection_signed_response_alg: SigningAlgorithm,
    /// Encrypts JWT introspection responses to `keys`.
    pub introspection_encryption: Option<JweSettings>,
    pub introspection_resources: Vec<ResourceUri>,
    /// RFC 9449 `dpop_bound_access_tokens`.
    pub dpop_bound_access_tokens: bool,
    /// RFC 8705 `tls_client_certificate_bound_access_tokens`.
    pub tls_client_certificate_bound_access_tokens: bool,
    /// The client must push its authorization requests to `/par` (RFC 9126).
    pub require_pushed_authorization_requests: bool,
    /// FAPI mode. Not normalized here: the caller fills in the profile's values.
    pub security_profile: Option<SecurityProfile>,
    /// The client must push a signed request object to `/par` (RFC 9101 §10.5). Needs keys.
    pub require_signed_request_object: bool,
    /// `None`: any mode. Not the same type as `capabilities::ResponseMode`.
    pub response_modes: Option<Vec<komainu_domain::ResponseMode>>,
    /// JARM §3. Must be enabled by `[signing]` when `response_modes` names `jwt`.
    pub authorization_signed_response_alg: SigningAlgorithm,
    /// The certificate field a `tls_client_auth` client is identified by. Required for
    /// `tls_client_auth` and forbidden otherwise.
    pub tls_client_auth_subject: Option<TlsClientAuthSubject>,
}

/// Read model of a client. Never contains the secret hash.
#[derive(Debug, Clone)]
pub struct ClientView {
    pub id: ClientId,
    pub name: ClientName,
    pub client_type: ClientType,
    pub auth_method: TokenEndpointAuthMethod,
    pub redirect_uris: Vec<RedirectUri>,
    pub grant_types: BTreeSet<GrantType>,
    pub allowed_scopes: ScopeSet,
    pub default_scopes: ScopeSet,
    pub skip_consent: bool,
    pub keys: Option<ClientKeys>,
    pub allowed_origins: Vec<Origin>,
    /// Origins that may frame the login and consent screens.
    pub frame_ancestors: Vec<Origin>,
    pub access_token_format: AccessTokenFormat,
    pub access_token_audiences: Vec<ResourceUri>,
    /// `authorization_details` types the client may use. Each must be supported by the server.
    pub authorization_details_types: Vec<AuthorizationDetailType>,
    pub access_token_signing_alg: SigningAlgorithm,
    pub introspection_allowed: bool,
    pub introspection_signed_response_alg: SigningAlgorithm,
    /// Encrypts JWT introspection responses to `keys`.
    pub introspection_encryption: Option<JweSettings>,
    pub introspection_resources: Vec<ResourceUri>,
    pub dpop_bound_access_tokens: bool,
    pub tls_client_certificate_bound_access_tokens: bool,
    pub require_pushed_authorization_requests: bool,
    pub security_profile: Option<SecurityProfile>,
    pub require_signed_request_object: bool,
    pub response_modes: Option<Vec<komainu_domain::ResponseMode>>,
    pub authorization_signed_response_alg: SigningAlgorithm,
    pub tls_client_auth_subject: Option<TlsClientAuthSubject>,
    pub active: bool,
    pub origin: ClientOrigin,
    /// Set once the client is logically deleted.
    pub deleted_at: Option<OffsetDateTime>,
    /// `software_id` of a dynamically registered or metadata document client.
    pub software_id: Option<String>,
    /// `software_version` of a dynamically registered or metadata document client.
    pub software_version: Option<String>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl ClientView {
    fn of(client: &Client) -> Self {
        // A metadata document client keeps its display metadata in the cached document.
        let display = client
            .registration_metadata()
            .or_else(|| client.metadata_document().map(|d| &d.metadata));
        Self {
            id: client.id().clone(),
            name: client.name().clone(),
            client_type: client.client_type(),
            auth_method: client.auth_method(),
            redirect_uris: client.redirect_uris().to_vec(),
            grant_types: client.grant_types().clone(),
            allowed_scopes: client.allowed_scopes().clone(),
            default_scopes: client.default_scopes().clone(),
            skip_consent: client.skip_consent(),
            keys: client.keys().cloned(),
            allowed_origins: client.allowed_origins().to_vec(),
            frame_ancestors: client.frame_ancestors().to_vec(),
            access_token_format: client.access_token_format(),
            access_token_audiences: client.access_token_audiences().to_vec(),
            authorization_details_types: client.authorization_details_types().to_vec(),
            access_token_signing_alg: client.access_token_signing_alg(),
            introspection_allowed: client.introspection_allowed(),
            introspection_signed_response_alg: client.introspection_signed_response_alg(),
            introspection_encryption: client.introspection_encryption(),
            introspection_resources: client.introspection_resources().to_vec(),
            dpop_bound_access_tokens: client.dpop_bound_access_tokens(),
            tls_client_certificate_bound_access_tokens: client
                .tls_client_certificate_bound_access_tokens(),
            require_pushed_authorization_requests: client.require_pushed_authorization_requests(),
            security_profile: client.security_profile(),
            require_signed_request_object: client.require_signed_request_object(),
            response_modes: client.response_modes().map(<[_]>::to_vec),
            authorization_signed_response_alg: client.authorization_signed_response_alg(),
            tls_client_auth_subject: client.tls_client_auth_subject().cloned(),
            active: client.is_active(),
            origin: client.origin(),
            deleted_at: client.deleted_at(),
            software_id: display.and_then(|m| m.software_id.clone()),
            software_version: display.and_then(|m| m.software_version.clone()),
            created_at: client.created_at(),
            updated_at: client.updated_at(),
        }
    }
}

/// Result of [`AdminService::register_client`].
#[derive(Debug)]
pub struct RegisteredClient {
    pub client: ClientView,
    /// Some for confidential clients. Shown once; only the hash is stored.
    pub secret: Option<OpaqueToken>,
}

/// Read model of a user. Never contains the password hash.
#[derive(Debug, Clone)]
pub struct UserView {
    pub id: UserId,
    pub username: Username,
    pub active: bool,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl UserView {
    fn of(user: &User) -> Self {
        Self {
            id: *user.id(),
            username: user.username().clone(),
            active: user.is_active(),
            created_at: user.created_at(),
            updated_at: user.updated_at(),
        }
    }
}

/// Deletes the client logically in the unit of work: changes its status, revokes its active
/// grants with `ClientDeleted` and appends the audit events with `actor`. The caller commits.
///
/// Shared by [`AdminService::delete_client`] and the registration service.
pub(crate) async fn delete_client_in(
    deps: &Dependencies,
    ctx: &RequestContext,
    uow: &mut dyn UnitOfWork,
    client: &mut Client,
    actor: AuditActor,
    now: OffsetDateTime,
) -> Result<(), AdminError> {
    if client.is_deleted() {
        return Err(AdminError::ClientDeleted);
    }
    client.delete(now)?;
    uow.clients().update(client).await?;
    let mut events = client_events(deps, ctx, client, actor);
    for mut grant in uow.grants().list_active_by_client(client.id()).await? {
        grant.revoke(RevocationReason::ClientDeleted, now);
        uow.grants().update(&grant).await?;
        events.extend(grant_events(deps, ctx, &mut grant, actor));
    }
    append_all(uow, events).await?;
    Ok(())
}

/// Client and user administration. Every audit event has actor `admin`.
#[derive(Clone)]
pub struct AdminService {
    deps: Dependencies,
}

impl AdminService {
    pub fn new(deps: Dependencies) -> Self {
        Self { deps }
    }

    /// Whether the client can be issued tokens in its format: a jwt-format client needs its
    /// algorithm enabled by `Dependencies::signing_keys`. Opaque clients always can.
    fn access_token_alg_enabled(&self, client: &Client) -> bool {
        client.access_token_format() != AccessTokenFormat::Jwt
            || self.deps.signing_keys.as_ref().is_some_and(|s| {
                s.config()
                    .algorithms()
                    .contains(&client.access_token_signing_alg())
            })
    }

    fn check_access_token_alg(&self, client: &Client) -> Result<(), AdminError> {
        if self.access_token_alg_enabled(client) {
            Ok(())
        } else {
            Err(AdminError::AccessTokenAlgorithmNotEnabled(
                client.access_token_signing_alg(),
            ))
        }
    }

    /// Jwt-format clients whose `access_token_signing_alg` is not enabled by
    /// `Dependencies::signing_keys` (all jwt-format clients when it is `None`).
    /// Pages through `clients().list` 1000 at a time, in client id order.
    pub async fn clients_with_disabled_access_token_alg(
        &self,
        _ctx: &RequestContext,
    ) -> Result<Vec<(ClientId, SigningAlgorithm)>, AdminError> {
        let mut uow = self.deps.store.begin().await?;
        let mut found = Vec::new();
        let mut after = None;
        loop {
            let page = ListPage { after, limit: 1000 };
            let clients = uow.clients().list(&page).await?;
            found.extend(
                clients
                    .iter()
                    .filter(|c| !self.access_token_alg_enabled(c))
                    .map(|c| (c.id().clone(), c.access_token_signing_alg())),
            );
            match clients.last() {
                Some(last) if clients.len() == 1000 => after = Some(last.id().clone()),
                _ => return Ok(found),
            }
        }
    }

    /// Whether the client's JWT introspection responses can be signed: true when signing is
    /// not configured, when the client cannot introspect, or when its algorithm is enabled.
    /// Unlike `access_token_alg_enabled`, a missing `signing_keys` is not a mismatch: signing
    /// may be off on purpose when nobody asks for JWT responses.
    fn introspection_alg_enabled(&self, client: &Client) -> bool {
        !client.introspection_allowed()
            || self.deps.signing_keys.as_ref().is_none_or(|s| {
                s.config()
                    .algorithms()
                    .contains(&client.introspection_signed_response_alg())
            })
    }

    fn check_introspection_alg(&self, client: &Client) -> Result<(), AdminError> {
        if self.introspection_alg_enabled(client) {
            Ok(())
        } else {
            Err(AdminError::IntrospectionAlgorithmNotEnabled(
                client.introspection_signed_response_alg(),
            ))
        }
    }

    fn check_authorization_response_alg(&self, client: &Client) -> Result<(), AdminError> {
        checks::check_authorization_response_signing(
            &self.deps.config,
            client.response_modes(),
            client.authorization_signed_response_alg(),
        )
    }

    /// Clients that declare a signed response (`Client::declares_signed_response`) whose
    /// `authorization_signed_response_alg` is not enabled by `Dependencies::signing_keys`
    /// (all such clients when it is `None`). Pages through `clients().list` 1000 at a time,
    /// in client id order.
    pub async fn clients_with_disabled_authorization_response_alg(
        &self,
        _ctx: &RequestContext,
    ) -> Result<Vec<(ClientId, SigningAlgorithm)>, AdminError> {
        let mut uow = self.deps.store.begin().await?;
        let mut found = Vec::new();
        let mut after = None;
        loop {
            let page = ListPage { after, limit: 1000 };
            let clients = uow.clients().list(&page).await?;
            found.extend(
                clients
                    .iter()
                    .filter(|c| {
                        c.declares_signed_response()
                            && self.deps.signing_keys.as_ref().is_none_or(|s| {
                                !s.config()
                                    .algorithms()
                                    .contains(&c.authorization_signed_response_alg())
                            })
                    })
                    .map(|c| (c.id().clone(), c.authorization_signed_response_alg())),
            );
            match clients.last() {
                Some(last) if clients.len() == 1000 => after = Some(last.id().clone()),
                _ => return Ok(found),
            }
        }
    }

    /// Introspection clients (`introspection_allowed`) whose
    /// `introspection_signed_response_alg` is not enabled by `Dependencies::signing_keys`.
    /// Empty when signing is not configured. Pages through `clients().list` 1000 at a time,
    /// in client id order.
    pub async fn introspection_clients_with_disabled_alg(
        &self,
        _ctx: &RequestContext,
    ) -> Result<Vec<(ClientId, SigningAlgorithm)>, AdminError> {
        if self.deps.signing_keys.is_none() {
            return Ok(Vec::new());
        }
        let mut uow = self.deps.store.begin().await?;
        let mut found = Vec::new();
        let mut after = None;
        loop {
            let page = ListPage { after, limit: 1000 };
            let clients = uow.clients().list(&page).await?;
            found.extend(
                clients
                    .iter()
                    .filter(|c| !self.introspection_alg_enabled(c))
                    .map(|c| (c.id().clone(), c.introspection_signed_response_alg())),
            );
            match clients.last() {
                Some(last) if clients.len() == 1000 => after = Some(last.id().clone()),
                _ => return Ok(found),
            }
        }
    }

    /// Introspection clients (`introspection_allowed`) whose
    /// `introspection_resources` is empty, such as ones registered before the
    /// field existed (F-17). Pages through `clients().list` 1000 at a time, in
    /// client id order.
    pub async fn introspection_clients_without_resources(
        &self,
        _ctx: &RequestContext,
    ) -> Result<Vec<ClientId>, AdminError> {
        let mut uow = self.deps.store.begin().await?;
        let mut found = Vec::new();
        let mut after = None;
        loop {
            let page = ListPage { after, limit: 1000 };
            let clients = uow.clients().list(&page).await?;
            found.extend(
                clients
                    .iter()
                    .filter(|c| c.introspection_allowed() && c.introspection_resources().is_empty())
                    .map(|c| c.id().clone()),
            );
            match clients.last() {
                Some(last) if clients.len() == 1000 => after = Some(last.id().clone()),
                _ => return Ok(found),
            }
        }
    }

    /// Loads the client for update. A deleted client is [`AdminError::ClientDeleted`].
    async fn load_client(uow: &mut dyn UnitOfWork, id: &ClientId) -> Result<Client, AdminError> {
        let client = uow
            .clients()
            .find_for_update(id)
            .await?
            .ok_or(AdminError::NotFound)?;
        if client.is_deleted() {
            return Err(AdminError::ClientDeleted);
        }
        Ok(client)
    }

    /// Like [`Self::load_client`], but refuses metadata document clients: their definition is
    /// the fetched document, so an admin cannot edit it or give it a secret.
    async fn load_client_for_edit(
        uow: &mut dyn UnitOfWork,
        id: &ClientId,
    ) -> Result<Client, AdminError> {
        let client = Self::load_client(uow, id).await?;
        if client.origin() == ClientOrigin::MetadataDocument {
            return Err(AdminError::Conflict);
        }
        Ok(client)
    }

    async fn load_user(uow: &mut dyn UnitOfWork, username: &Username) -> Result<User, AdminError> {
        let found = uow
            .users()
            .find_by_username(username)
            .await?
            .ok_or(AdminError::NotFound)?;
        uow.users()
            .find_for_update(*found.id())
            .await?
            .ok_or(AdminError::NotFound)
    }

    /// Registers a client. Confidential clients get a generated secret, returned once.
    pub async fn register_client(
        &self,
        ctx: &RequestContext,
        input: RegisterClient,
    ) -> Result<RegisteredClient, AdminError> {
        let deps = &self.deps;
        checks::check_enabled(deps, Some(&input.auth_method), Some(&input.grant_types))?;
        checks::check_public_allowed(deps, input.client_type)?;
        let grants: Vec<GrantType> = input.grant_types.iter().cloned().collect();
        Client::check_redirect_uris(
            input.client_type,
            &grants,
            &input.redirect_uris,
            deps.config.allow_private_use_redirect_schemes,
        )
        .map_err(AdminError::Invalid)?;
        checks::check_scopes(deps, &input.allowed_scopes)?;
        checks::check_authorization_details_types(deps, &input.authorization_details_types)?;
        checks::check_keys(
            deps,
            &input.auth_method,
            input.keys.as_ref(),
            input.introspection_encryption,
        )?;
        checks::check_tls_client_auth_subject(input.tls_client_auth_subject.as_ref())?;
        checks::check_certificate_bound(
            &deps.config,
            input.tls_client_certificate_bound_access_tokens,
        )?;
        let secret = matches!(
            input.auth_method,
            TokenEndpointAuthMethod::ClientSecretBasic | TokenEndpointAuthMethod::ClientSecretPost
        )
        .then(|| new_opaque_token(deps.random.as_ref()));
        let id = match input.client_id {
            Some(id) => id,
            None => ClientId::try_new(
                new_uuid_v7(deps.clock.as_ref(), deps.random.as_ref()).to_string(),
            )?,
        };
        let mut client = Client::register(
            NewClient {
                id,
                name: input.name,
                client_type: input.client_type,
                auth_method: input.auth_method,
                redirect_uris: input.redirect_uris,
                grant_types: input.grant_types,
                allowed_scopes: input.allowed_scopes,
                default_scopes: input.default_scopes,
                skip_consent: input.skip_consent,
                keys: input.keys,
                allowed_origins: input.allowed_origins,
                frame_ancestors: input.frame_ancestors,
                access_token_format: input.access_token_format,
                access_token_audiences: input.access_token_audiences,
                authorization_details_types: input.authorization_details_types,
                access_token_signing_alg: input.access_token_signing_alg,
                introspection_allowed: input.introspection_allowed,
                introspection_signed_response_alg: input.introspection_signed_response_alg,
                introspection_encryption: input.introspection_encryption,
                introspection_resources: input.introspection_resources,
                dpop_bound_access_tokens: input.dpop_bound_access_tokens,
                tls_client_certificate_bound_access_tokens: input
                    .tls_client_certificate_bound_access_tokens,
                require_pushed_authorization_requests: input.require_pushed_authorization_requests,
                security_profile: input.security_profile,
                require_signed_request_object: input.require_signed_request_object,
                response_modes: input.response_modes,
                authorization_signed_response_alg: input.authorization_signed_response_alg,
                tls_client_auth_subject: input.tls_client_auth_subject,
            },
            secret.as_ref().map(OpaqueToken::hash),
            deps.clock.now(),
        )?;
        self.check_access_token_alg(&client)?;
        self.check_introspection_alg(&client)?;
        self.check_authorization_response_alg(&client)?;
        let mut uow = deps.store.begin().await?;
        uow.clients().insert(&client).await?;
        append_all(
            uow.as_mut(),
            client_events(deps, ctx, &mut client, AuditActor::Admin),
        )
        .await?;
        uow.commit().await?;
        Ok(RegisteredClient {
            client: ClientView::of(&client),
            secret,
        })
    }

    pub async fn update_client(
        &self,
        ctx: &RequestContext,
        id: &ClientId,
        update: ClientUpdate,
    ) -> Result<ClientView, AdminError> {
        let deps = &self.deps;
        checks::check_enabled(
            deps,
            update.auth_method.as_ref(),
            update.grant_types.as_ref(),
        )?;
        if let Some(scopes) = &update.allowed_scopes {
            checks::check_scopes(deps, scopes)?;
        }
        if let Some(types) = &update.authorization_details_types {
            checks::check_authorization_details_types(deps, types)?;
        }
        checks::check_fetcher(deps, update.keys.as_ref())?;
        let mut uow = deps.store.begin().await?;
        let mut client = Self::load_client_for_edit(uow.as_mut(), id).await?;
        let checks_redirects = update.redirect_uris.is_some();
        let rechecks_keys = update.keys.is_some()
            || update.auth_method.is_some()
            || matches!(update.introspection_encryption, Some(Some(_)));
        let checks_subject = update.tls_client_auth_subject.is_some();
        let was_certificate_bound = client.tls_client_certificate_bound_access_tokens();
        client.update(update, deps.clock.now())?;
        // A client that is already bound stays editable while client certificates are off.
        if !was_certificate_bound {
            checks::check_certificate_bound(
                &deps.config,
                client.tls_client_certificate_bound_access_tokens(),
            )?;
        }
        if rechecks_keys {
            checks::check_keys(
                deps,
                &client.auth_method(),
                client.keys(),
                client.introspection_encryption(),
            )?;
        }
        if checks_subject {
            checks::check_tls_client_auth_subject(client.tls_client_auth_subject())?;
        }
        if checks_redirects {
            let grants: Vec<GrantType> = client.grant_types().iter().cloned().collect();
            Client::check_redirect_uris(
                client.client_type(),
                &grants,
                client.redirect_uris(),
                deps.config.allow_private_use_redirect_schemes,
            )
            .map_err(AdminError::Invalid)?;
        }
        self.check_access_token_alg(&client)?;
        self.check_introspection_alg(&client)?;
        self.check_authorization_response_alg(&client)?;
        uow.clients().update(&client).await?;
        append_all(
            uow.as_mut(),
            client_events(deps, ctx, &mut client, AuditActor::Admin),
        )
        .await?;
        uow.commit().await?;
        Ok(ClientView::of(&client))
    }

    /// Replaces the secret. Returns the new secret, shown once.
    pub async fn rotate_client_secret(
        &self,
        ctx: &RequestContext,
        id: &ClientId,
    ) -> Result<OpaqueToken, AdminError> {
        let deps = &self.deps;
        let secret = new_opaque_token(deps.random.as_ref());
        let mut uow = deps.store.begin().await?;
        let mut client = Self::load_client_for_edit(uow.as_mut(), id).await?;
        client.rotate_secret(secret.hash(), deps.clock.now())?;
        uow.clients().update(&client).await?;
        append_all(
            uow.as_mut(),
            client_events(deps, ctx, &mut client, AuditActor::Admin),
        )
        .await?;
        uow.commit().await?;
        Ok(secret)
    }

    /// Disables the client and revokes all its active grants (reason `ClientDisabled`).
    pub async fn disable_client(
        &self,
        ctx: &RequestContext,
        id: &ClientId,
    ) -> Result<ClientView, AdminError> {
        let deps = &self.deps;
        let now = deps.clock.now();
        let mut uow = deps.store.begin().await?;
        let mut client = Self::load_client(uow.as_mut(), id).await?;
        client.disable(now)?;
        uow.clients().update(&client).await?;
        let mut events = client_events(deps, ctx, &mut client, AuditActor::Admin);
        for mut grant in uow.grants().list_active_by_client(id).await? {
            grant.revoke(RevocationReason::ClientDisabled, now);
            uow.grants().update(&grant).await?;
            events.extend(grant_events(deps, ctx, &mut grant, AuditActor::Admin));
        }
        append_all(uow.as_mut(), events).await?;
        uow.commit().await?;
        Ok(ClientView::of(&client))
    }

    /// Logically deletes the client and revokes all its active grants (reason `ClientDeleted`).
    /// Audit actor is `admin`. An already deleted client is [`AdminError::ClientDeleted`].
    pub async fn delete_client(
        &self,
        ctx: &RequestContext,
        id: &ClientId,
    ) -> Result<(), AdminError> {
        let deps = &self.deps;
        let now = deps.clock.now();
        let mut uow = deps.store.begin().await?;
        let mut client = Self::load_client(uow.as_mut(), id).await?;
        delete_client_in(deps, ctx, uow.as_mut(), &mut client, AuditActor::Admin, now).await?;
        uow.commit().await?;
        Ok(())
    }

    pub async fn enable_client(
        &self,
        ctx: &RequestContext,
        id: &ClientId,
    ) -> Result<ClientView, AdminError> {
        let deps = &self.deps;
        let mut uow = deps.store.begin().await?;
        let mut client = Self::load_client(uow.as_mut(), id).await?;
        client.enable(deps.clock.now())?;
        uow.clients().update(&client).await?;
        append_all(
            uow.as_mut(),
            client_events(deps, ctx, &mut client, AuditActor::Admin),
        )
        .await?;
        uow.commit().await?;
        Ok(ClientView::of(&client))
    }

    pub async fn get_client(
        &self,
        _ctx: &RequestContext,
        id: &ClientId,
    ) -> Result<ClientView, AdminError> {
        let mut uow = self.deps.store.begin().await?;
        let client = uow.clients().find(id).await?.ok_or(AdminError::NotFound)?;
        Ok(ClientView::of(&client))
    }

    pub async fn list_clients(
        &self,
        _ctx: &RequestContext,
        page: ListPage<ClientId>,
    ) -> Result<Vec<ClientView>, AdminError> {
        let page = ListPage {
            limit: page.limit.clamp(1, 1000),
            ..page
        };
        let mut uow = self.deps.store.begin().await?;
        let clients = uow.clients().list(&page).await?;
        Ok(clients.iter().map(ClientView::of).collect())
    }

    pub async fn create_user(
        &self,
        ctx: &RequestContext,
        username: Username,
        password: NewPassword,
    ) -> Result<UserView, AdminError> {
        let deps = &self.deps;
        let hash = deps
            .password_hasher
            .hash(password.as_password())
            .await
            .map_err(AdminError::PasswordHash)?;
        let id = UserId::new(new_uuid_v7(deps.clock.as_ref(), deps.random.as_ref()));
        let mut uow = deps.store.begin().await?;
        if uow.users().find_by_username(&username).await?.is_some() {
            return Err(AdminError::Conflict);
        }
        let mut user = User::create(id, username, hash, deps.clock.now());
        uow.users().insert(&user).await?;
        append_all(uow.as_mut(), user_events(deps, ctx, &mut user)).await?;
        uow.commit().await?;
        Ok(UserView::of(&user))
    }

    /// Does not revoke existing login sessions or grants.
    pub async fn set_user_password(
        &self,
        ctx: &RequestContext,
        username: &Username,
        password: NewPassword,
    ) -> Result<UserView, AdminError> {
        let deps = &self.deps;
        let hash = deps
            .password_hasher
            .hash(password.as_password())
            .await
            .map_err(AdminError::PasswordHash)?;
        let mut uow = deps.store.begin().await?;
        let mut user = Self::load_user(uow.as_mut(), username).await?;
        user.change_password(hash, deps.clock.now());
        uow.users().update(&user).await?;
        append_all(uow.as_mut(), user_events(deps, ctx, &mut user)).await?;
        uow.commit().await?;
        Ok(UserView::of(&user))
    }

    /// Disables the user, revokes their grants (reason `UserDisabled`) and deletes their
    /// login sessions.
    pub async fn disable_user(
        &self,
        ctx: &RequestContext,
        username: &Username,
    ) -> Result<UserView, AdminError> {
        let deps = &self.deps;
        let now = deps.clock.now();
        let mut uow = deps.store.begin().await?;
        let mut user = Self::load_user(uow.as_mut(), username).await?;
        user.disable(now);
        uow.users().update(&user).await?;
        let subject = user.subject();
        let mut events = user_events(deps, ctx, &mut user);
        for mut grant in uow.grants().list_active_by_subject(&subject).await? {
            grant.revoke(RevocationReason::UserDisabled, now);
            uow.grants().update(&grant).await?;
            events.extend(grant_events(deps, ctx, &mut grant, AuditActor::Admin));
        }
        uow.login_sessions().delete_by_subject(&subject).await?;
        append_all(uow.as_mut(), events).await?;
        uow.commit().await?;
        Ok(UserView::of(&user))
    }

    pub async fn enable_user(
        &self,
        ctx: &RequestContext,
        username: &Username,
    ) -> Result<UserView, AdminError> {
        let deps = &self.deps;
        let mut uow = deps.store.begin().await?;
        let mut user = Self::load_user(uow.as_mut(), username).await?;
        user.enable(deps.clock.now());
        uow.users().update(&user).await?;
        append_all(uow.as_mut(), user_events(deps, ctx, &mut user)).await?;
        uow.commit().await?;
        Ok(UserView::of(&user))
    }

    pub async fn get_user(
        &self,
        _ctx: &RequestContext,
        username: &Username,
    ) -> Result<UserView, AdminError> {
        let mut uow = self.deps.store.begin().await?;
        let user = uow
            .users()
            .find_by_username(username)
            .await?
            .ok_or(AdminError::NotFound)?;
        Ok(UserView::of(&user))
    }

    pub async fn list_users(
        &self,
        _ctx: &RequestContext,
        page: ListPage<Username>,
    ) -> Result<Vec<UserView>, AdminError> {
        let page = ListPage {
            limit: page.limit.clamp(1, 1000),
            ..page
        };
        let mut uow = self.deps.store.begin().await?;
        let users = uow.users().list(&page).await?;
        Ok(users.iter().map(UserView::of).collect())
    }
}
