//! Client ID Metadata Documents
//! (draft-ietf-oauth-client-id-metadata-document-03): a `client_id` that is an HTTPS URL is
//! resolved by fetching the JSON document behind it and keeping the client it describes in the
//! store.
//!
//! [`ClientMetadataDocumentResolver::prepare`] is called before a client is loaded. It fetches
//! the document when the client is unknown or its cached copy has expired, and leaves the store
//! up to date or fails with a [`ResolveError`]. Fetching never happens inside a database
//! transaction.

mod document;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use komainu_domain::{
    Client, ClientId, ClientOrigin, IssuerId, MetadataDocumentState, RevocationReason,
};
use time::OffsetDateTime;

use crate::audit::{AuditActor, AuditEvent, AuditKind, AuditOutcome};
use crate::config::ClientMetadataDocumentPolicy;
use crate::context::RequestContext;
use crate::deps::Dependencies;
use crate::port::{
    Clock, MetadataDocumentFetchError, MetadataDocumentFetcher, StoreError, UnitOfWork,
};
use crate::support::{AuditEventExt, append_all, audit_event, client_events, grant_events};

/// The shortest time a fetched document is trusted.
pub(crate) const MIN_TTL: Duration = Duration::from_secs(5 * 60);
/// The longest time a fetched document is trusted.
pub(crate) const MAX_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// The time a document is trusted when the response says nothing about caching.
pub(crate) const DEFAULT_TTL: Duration = Duration::from_secs(60 * 60);
/// How long a failed fetch of a URL is remembered; requests in between get the same failure.
pub(crate) const FAILURE_BACKOFF: Duration = Duration::from_secs(10);

/// The endpoint that asks for the client. `/authorize` and `/par` register a new client;
/// `/token`, `/revoke` and `/introspect` never do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveEndpoint {
    Authorize,
    Token,
}

/// Why a document was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalReason {
    /// `client_id` in the document differs from its URL.
    ClientIdMismatch,
    /// The document or its response is unusable.
    InvalidDocument,
    /// The URL is excluded by the policy or collides with an identifier of this server.
    NotAllowed,
}

impl TerminalReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::ClientIdMismatch => "client_id_mismatch",
            Self::InvalidDocument => "invalid_document",
            Self::NotAllowed => "not_allowed",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    /// The document could not be fetched now; the stored client is unchanged.
    #[error("metadata document temporarily unavailable")]
    Transient,
    /// The document was rejected; the stored client keeps its data but its grants are revoked.
    #[error("metadata document rejected: {0:?}")]
    Terminal(TerminalReason),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// A remembered failure or a fetch that is running.
#[derive(Clone, Copy)]
enum Slot {
    InFlight,
    Failed { error: Failure, at: OffsetDateTime },
}

#[derive(Clone, Copy)]
enum Failure {
    Transient,
    Terminal(TerminalReason),
}

impl Failure {
    fn into_error(self) -> ResolveError {
        match self {
            Self::Transient => ResolveError::Transient,
            Self::Terminal(reason) => ResolveError::Terminal(reason),
        }
    }
}

/// Keeps client ID metadata document clients up to date.
///
/// Share one instance (`Arc<ClientMetadataDocumentResolver>`) so that concurrent requests for
/// one URL fetch it once.
pub struct ClientMetadataDocumentResolver {
    fetcher: Option<Arc<dyn MetadataDocumentFetcher>>,
    clock: Arc<dyn Clock>,
    slots: Mutex<HashMap<ClientId, Slot>>,
}

/// Owns the in-flight slot of a URL; on drop (also when the future is dropped) the slot becomes
/// the recorded failure, or is removed.
struct InFlight<'a> {
    resolver: &'a ClientMetadataDocumentResolver,
    url: &'a ClientId,
    failure: Option<Failure>,
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        let at = self.resolver.clock.now();
        let mut slots = self.resolver.lock();
        match self.failure {
            Some(error) => {
                slots.insert(self.url.clone(), Slot::Failed { error, at });
            }
            None => {
                slots.remove(self.url);
            }
        }
    }
}

impl ClientMetadataDocumentResolver {
    /// Without a fetcher every URL `client_id` is left to the repository (not found).
    pub fn new(fetcher: Option<Arc<dyn MetadataDocumentFetcher>>, clock: Arc<dyn Clock>) -> Self {
        Self {
            fetcher,
            clock,
            slots: Mutex::new(HashMap::new()),
        }
    }

    /// How many URLs the resolver keeps state for (running fetches and remembered failures).
    /// For tests of the cleanup.
    #[doc(hidden)]
    pub fn tracked_urls(&self) -> usize {
        self.lock().len()
    }

    /// Whether stored metadata document clients may be used: the policy is enabled and a
    /// fetcher is configured. Otherwise they behave as unknown clients (their grants are left
    /// alone).
    pub(crate) fn serves(&self, deps: &Dependencies) -> bool {
        deps.config.client_metadata_document.enabled && self.fetcher.is_some()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<ClientId, Slot>> {
        self.slots.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Makes the store hold the current client for `client_id` when that is a metadata document
    /// URL. Other ids, a disabled feature and a missing fetcher make this a no-op.
    ///
    /// A second request for a URL that is being fetched does not wait: it gets
    /// [`ResolveError::Transient`].
    pub async fn prepare(
        &self,
        deps: &Dependencies,
        ctx: &RequestContext,
        client_id: &ClientId,
        endpoint: ResolveEndpoint,
    ) -> Result<(), ResolveError> {
        let policy = &deps.config.client_metadata_document;
        if !client_id.is_metadata_document_url() || !policy.enabled {
            return Ok(());
        }
        let Some(fetcher) = &self.fetcher else {
            return Ok(());
        };

        // Policy checks and the stored state, in one short transaction.
        let mut not_allowed = !self.allowed_by_config(deps, client_id, policy);
        let existing = {
            let mut uow = deps.store.begin().await?;
            if !not_allowed
                && let Ok(issuer_id) = IssuerId::try_new(client_id.as_inner().to_owned())
                && uow.trusted_issuers().find(&issuer_id).await?.is_some()
            {
                not_allowed = true;
            }
            uow.clients().find(client_id).await?
        };
        // An administrator registered this URL client_id: nothing to fetch or refuse.
        if existing
            .as_ref()
            .is_some_and(|c| c.origin() == ClientOrigin::Admin)
        {
            return Ok(());
        }
        if not_allowed {
            return self
                .reject(deps, ctx, client_id, TerminalReason::NotAllowed)
                .await;
        }
        let now = self.clock.now();
        match &existing {
            Some(client) if client.is_deleted() => return Ok(()),
            Some(client)
                if client
                    .metadata_document()
                    .is_none_or(|state| now < state.expires_at) =>
            {
                return Ok(());
            }
            None if endpoint == ResolveEndpoint::Token => return Ok(()),
            _ => {}
        }

        // One fetch per URL, and a pause after a failure.
        let mut guard = {
            let mut slots = self.lock();
            match slots.get(client_id).copied() {
                Some(Slot::InFlight) => return Err(ResolveError::Transient),
                Some(Slot::Failed { error, at }) if now - at < FAILURE_BACKOFF => {
                    return Err(error.into_error());
                }
                Some(Slot::Failed { .. }) => {
                    slots.remove(client_id);
                }
                None => {}
            }
            // Forget every expired failure, not only this URL's: otherwise requests for many
            // distinct URLs would grow the map without bound.
            slots.retain(
                |_, slot| !matches!(slot, Slot::Failed { at, .. } if now - *at >= FAILURE_BACKOFF),
            );
            slots.insert(client_id.clone(), Slot::InFlight);
            InFlight {
                resolver: self,
                url: client_id,
                failure: None,
            }
        };

        let result = self
            .fetch_and_store(deps, ctx, fetcher.as_ref(), client_id, policy)
            .await;
        match &result {
            Err(ResolveError::Transient) => guard.failure = Some(Failure::Transient),
            Err(ResolveError::Terminal(reason)) => guard.failure = Some(Failure::Terminal(*reason)),
            _ => {}
        }
        drop(guard);
        result
    }

    async fn fetch_and_store(
        &self,
        deps: &Dependencies,
        ctx: &RequestContext,
        fetcher: &dyn MetadataDocumentFetcher,
        client_id: &ClientId,
        policy: &ClientMetadataDocumentPolicy,
    ) -> Result<(), ResolveError> {
        let fetched_at = self.clock.now();
        let fetched = match fetcher.fetch(client_id).await {
            Ok(fetched) => fetched,
            Err(error) if is_transient(&error) => return Err(ResolveError::Transient),
            Err(_) => {
                return self
                    .reject(deps, ctx, client_id, TerminalReason::InvalidDocument)
                    .await;
            }
        };
        let (new, metadata) = match document::interpret(
            client_id,
            &fetched.body,
            policy,
            &deps.config,
            &deps.authorization_details.supported_types(),
        ) {
            Ok(parsed) => parsed,
            Err(reason) => return self.reject(deps, ctx, client_id, reason).await,
        };
        let ttl = fetched
            .max_age
            .unwrap_or(DEFAULT_TTL)
            .clamp(MIN_TTL, MAX_TTL);
        let state = MetadataDocumentState {
            metadata,
            fetched_at,
            expires_at: fetched_at + time::Duration::seconds(ttl.as_secs() as i64),
        };

        let mut uow = deps.store.begin().await?;
        let mut events: Vec<AuditEvent> = Vec::new();
        match uow.clients().find_for_update(client_id).await? {
            None => {
                let Ok(mut client) =
                    Client::register_from_metadata_document(new, state, fetched_at)
                else {
                    drop(uow);
                    return self
                        .reject(deps, ctx, client_id, TerminalReason::InvalidDocument)
                        .await;
                };
                match uow.clients().insert(&client).await {
                    Ok(()) => {}
                    // Someone else registered it first.
                    Err(StoreError::Conflict) => return Ok(()),
                    Err(error) => return Err(error.into()),
                }
                events.extend(
                    client_events(deps, ctx, &mut client, AuditActor::System)
                        .into_iter()
                        .map(|e| e.detail("origin", "metadata_document")),
                );
            }
            Some(mut client) => {
                let newer = client
                    .metadata_document()
                    .is_none_or(|current| current.fetched_at < fetched_at);
                // An administrator may have registered this URL while the document was fetched.
                if client.origin() == ClientOrigin::Admin || client.is_deleted() || !newer {
                    return Ok(());
                }
                let Ok(refresh) = client.refresh_metadata_document(new, state, fetched_at) else {
                    drop(uow);
                    return self
                        .reject(deps, ctx, client_id, TerminalReason::InvalidDocument)
                        .await;
                };
                if refresh.auth_family_changed {
                    revoke_grants(
                        deps,
                        ctx,
                        uow.as_mut(),
                        client_id,
                        TerminalReason::InvalidDocument,
                        Some("auth_method_changed"),
                        &mut events,
                    )
                    .await?;
                }
                events.extend(
                    client_events(deps, ctx, &mut client, AuditActor::System)
                        .into_iter()
                        .map(|e| {
                            let e = e.detail("reason", "metadata_refreshed");
                            if refresh.auth_family_changed {
                                e.detail("auth_method_changed", "true")
                            } else {
                                e
                            }
                        }),
                );
                uow.clients().update(&client).await?;
            }
        }
        append_all(uow.as_mut(), events).await?;
        uow.commit().await?;
        Ok(())
    }

    /// Step 8: revokes the grants of the stored client and fails.
    async fn reject(
        &self,
        deps: &Dependencies,
        ctx: &RequestContext,
        client_id: &ClientId,
        reason: TerminalReason,
    ) -> Result<(), ResolveError> {
        let mut uow = deps.store.begin().await?;
        let stored = uow.clients().find_for_update(client_id).await?;
        if stored.is_some_and(|client| !client.is_deleted()) {
            let mut events = Vec::new();
            revoke_grants(
                deps,
                ctx,
                uow.as_mut(),
                client_id,
                reason,
                None,
                &mut events,
            )
            .await?;
            append_all(uow.as_mut(), events).await?;
            uow.commit().await?;
        }
        Err(ResolveError::Terminal(reason))
    }

    /// The checks of design §5.1 that need no store.
    fn allowed_by_config(
        &self,
        deps: &Dependencies,
        client_id: &ClientId,
        policy: &ClientMetadataDocumentPolicy,
    ) -> bool {
        let url = client_id.as_inner();
        let Some(host) = client_id.metadata_document_host() else {
            return false;
        };
        let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
        if unbracketed.parse::<IpAddr>().is_ok() {
            return false;
        }
        if !policy.allowed_hosts.is_empty()
            && !policy.allowed_hosts.iter().any(|p| p.matches(&host))
        {
            return false;
        }
        if url == deps.config.issuer.as_str() {
            return false;
        }
        !policy
            .access_token_audiences
            .iter()
            .chain(&deps.config.registration.access_token_audiences)
            .any(|audience| audience.as_str() == url)
    }
}

fn is_transient(error: &MetadataDocumentFetchError) -> bool {
    match error {
        MetadataDocumentFetchError::Timeout | MetadataDocumentFetchError::Transport(_) => true,
        MetadataDocumentFetchError::Status(code) => {
            matches!(code, 408 | 429 | 500..=599)
        }
        _ => false,
    }
}

/// Revokes the active grants of `client_id` and records `client.metadata_invalidated` plus the
/// grant events.
async fn revoke_grants(
    deps: &Dependencies,
    ctx: &RequestContext,
    uow: &mut dyn UnitOfWork,
    client_id: &ClientId,
    reason: TerminalReason,
    reason_override: Option<&'static str>,
    events: &mut Vec<AuditEvent>,
) -> Result<(), StoreError> {
    let now = deps.clock.now();
    events.push(
        audit_event(
            deps,
            ctx,
            AuditKind::ClientMetadataInvalidated,
            AuditOutcome::Success,
            AuditActor::System,
        )
        .client(client_id)
        .detail("reason", reason_override.unwrap_or(reason.as_str())),
    );
    for mut grant in uow.grants().list_active_by_client(client_id).await? {
        grant.revoke(RevocationReason::ClientMetadataInvalidated, now);
        uow.grants().update(&grant).await?;
        events.extend(grant_events(deps, ctx, &mut grant, AuditActor::System));
    }
    Ok(())
}
