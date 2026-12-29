use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use komainu_application::*;
use komainu_domain::*;
use time::OffsetDateTime;

/// Everything the in-memory store holds. Cloned on `begin`, replaced on `commit`.
#[derive(Debug, Clone, Default)]
pub struct InMemoryState {
    pub clients: BTreeMap<ClientId, ClientRecord>,
    pub users: BTreeMap<UserId, UserRecord>,
    pub login_sessions: BTreeMap<TokenHash, LoginSessionRecord>,
    pub authorization_requests: BTreeMap<AuthorizationRequestId, AuthorizationRequestRecord>,
    pub deferred_authorization_errors:
        BTreeMap<AuthorizationRequestId, DeferredAuthorizationErrorRecord>,
    pub pushed_authorization_requests: BTreeMap<TokenHash, PushedAuthorizationRequestRecord>,
    pub authorization_codes: BTreeMap<TokenHash, AuthorizationCodeRecord>,
    pub pre_authorized_codes: BTreeMap<TokenHash, PreAuthorizedCodeRecord>,
    pub device_authorizations: BTreeMap<TokenHash, DeviceAuthorizationRecord>,
    /// Keyed by the user.
    pub user_code_attempts: BTreeMap<Subject, UserCodeAttempts>,
    pub consents: BTreeMap<ConsentId, ConsentRecord>,
    pub grants: BTreeMap<GrantId, GrantRecord>,
    pub access_tokens: BTreeMap<TokenHash, AccessTokenRecord>,
    pub refresh_tokens: BTreeMap<TokenHash, RefreshTokenRecord>,
    pub initial_access_tokens: BTreeMap<InitialAccessTokenId, InitialAccessTokenRecord>,
    pub trusted_issuers: BTreeMap<IssuerId, TrustedIssuerRecord>,
    pub subject_mappings: BTreeMap<(IssuerId, ExternalSubject), SubjectMapping>,
    pub resource_servers: BTreeMap<ResourceUri, ResourceServerRecord>,
    pub user_claims: BTreeMap<Subject, UserClaimsRecord>,
    /// Keyed by `(kind, issuer, jti)`; the value is `expires_at`.
    pub used_assertions: BTreeMap<(AssertionKind, String, String), OffsetDateTime>,
    /// Keyed by `kid`.
    pub signing_keys: BTreeMap<String, ServerSigningKey>,
    /// Keyed by `kid`.
    pub credential_signing_keys: BTreeMap<String, CredentialSigningKey>,
    pub audit_events: Vec<AuditEvent>,
}

/// Snapshot-and-replace store. Not safe for concurrent writers (tests are sequential).
#[derive(Clone, Default)]
pub struct InMemoryUnitOfWorkFactory {
    committed: Arc<Mutex<InMemoryState>>,
    fail_next: Arc<AtomicBool>,
    begin_count: Arc<AtomicUsize>,
}

impl InMemoryUnitOfWorkFactory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Committed audit events in append order.
    pub fn audit_events(&self) -> Vec<AuditEvent> {
        self.committed.lock().unwrap().audit_events.clone()
    }

    /// Committed state, for assertions.
    pub fn state(&self) -> InMemoryState {
        self.committed.lock().unwrap().clone()
    }

    /// Edits the committed state directly, to set up rows that no operation creates (for
    /// example a record stored before a migration).
    pub fn modify_state(&self, f: impl FnOnce(&mut InMemoryState)) {
        f(&mut self.committed.lock().unwrap());
    }

    /// How many times `begin()` has been called (`ping()` does not count).
    pub fn begin_count(&self) -> usize {
        self.begin_count.load(Ordering::SeqCst)
    }

    /// The next begin()/ping() returns StoreError::Unavailable.
    pub fn fail_next(&self) {
        self.fail_next.store(true, Ordering::SeqCst);
    }

    fn check_failure(&self) -> Result<(), StoreError> {
        if self.fail_next.swap(false, Ordering::SeqCst) {
            Err(StoreError::Unavailable("injected failure".to_owned()))
        } else {
            Ok(())
        }
    }
}

impl UnitOfWorkFactory for InMemoryUnitOfWorkFactory {
    fn begin(&self) -> BoxFuture<'_, Result<Box<dyn UnitOfWork>, StoreError>> {
        self.begin_count.fetch_add(1, Ordering::SeqCst);
        let result = self.check_failure().map(|()| {
            Box::new(InMemoryUnitOfWork {
                committed: Arc::clone(&self.committed),
                working: self.state(),
            }) as Box<dyn UnitOfWork>
        });
        ready(result)
    }

    fn ping(&self) -> BoxFuture<'_, Result<(), StoreError>> {
        ready(self.check_failure())
    }
}

/// A transaction: a copy of the committed state that `commit` swaps back in.
struct InMemoryUnitOfWork {
    committed: Arc<Mutex<InMemoryState>>,
    working: InMemoryState,
}

fn ready<'a, T: Send + 'a>(value: T) -> BoxFuture<'a, T> {
    Box::pin(std::future::ready(value))
}

fn insert_unique<K: Ord, V>(map: &mut BTreeMap<K, V>, key: K, value: V) -> Result<(), StoreError> {
    if map.contains_key(&key) {
        return Err(StoreError::Conflict);
    }
    map.insert(key, value);
    Ok(())
}

fn replace_existing<K: Ord, V>(
    map: &mut BTreeMap<K, V>,
    key: K,
    value: V,
    what: &str,
) -> Result<(), StoreError> {
    match map.get_mut(&key) {
        Some(slot) => {
            *slot = value;
            Ok(())
        }
        None => Err(StoreError::Other(format!("{what} not found"))),
    }
}

fn delete_where<K: Ord, V>(map: &mut BTreeMap<K, V>, pred: impl Fn(&V) -> bool) -> u64 {
    let before = map.len();
    map.retain(|_, v| !pred(v));
    (before - map.len()) as u64
}

impl UnitOfWork for InMemoryUnitOfWork {
    fn clients(&mut self) -> &mut dyn ClientRepository {
        self
    }
    fn users(&mut self) -> &mut dyn UserRepository {
        self
    }
    fn login_sessions(&mut self) -> &mut dyn LoginSessionRepository {
        self
    }
    fn authorization_requests(&mut self) -> &mut dyn AuthorizationRequestRepository {
        self
    }
    fn deferred_authorization_errors(&mut self) -> &mut dyn DeferredAuthorizationErrorRepository {
        self
    }
    fn pushed_authorization_requests(&mut self) -> &mut dyn PushedAuthorizationRequestRepository {
        self
    }
    fn pre_authorized_codes(&mut self) -> &mut dyn PreAuthorizedCodeRepository {
        self
    }
    fn authorization_codes(&mut self) -> &mut dyn AuthorizationCodeRepository {
        self
    }
    fn device_authorizations(&mut self) -> &mut dyn DeviceAuthorizationRepository {
        self
    }
    fn user_code_attempts(&mut self) -> &mut dyn UserCodeAttemptRepository {
        self
    }
    fn consents(&mut self) -> &mut dyn ConsentRepository {
        self
    }
    fn grants(&mut self) -> &mut dyn GrantRepository {
        self
    }
    fn access_tokens(&mut self) -> &mut dyn AccessTokenRepository {
        self
    }
    fn refresh_tokens(&mut self) -> &mut dyn RefreshTokenRepository {
        self
    }
    fn audit_log(&mut self) -> &mut dyn AuditLogRepository {
        self
    }
    fn initial_access_tokens(&mut self) -> &mut dyn InitialAccessTokenRepository {
        self
    }
    fn trusted_issuers(&mut self) -> &mut dyn TrustedIssuerRepository {
        self
    }
    fn subject_mappings(&mut self) -> &mut dyn SubjectMappingRepository {
        self
    }
    fn user_claims(&mut self) -> &mut dyn UserClaimsRepository {
        self
    }
    fn resource_servers(&mut self) -> &mut dyn ResourceServerRepository {
        self
    }
    fn used_assertions(&mut self) -> &mut dyn UsedAssertionRepository {
        self
    }
    fn signing_keys(&mut self) -> &mut dyn SigningKeyRepository {
        self
    }
    fn credential_signing_keys(&mut self) -> &mut dyn CredentialSigningKeyRepository {
        self
    }
    fn purge(&mut self) -> &mut dyn PurgeRepository {
        self
    }

    fn commit(self: Box<Self>) -> BoxFuture<'static, Result<(), StoreError>> {
        let this = *self;
        *this.committed.lock().unwrap() = this.working;
        ready(Ok(()))
    }
}

impl ClientRepository for InMemoryUnitOfWork {
    fn find(&mut self, id: &ClientId) -> BoxFuture<'_, Result<Option<Client>, StoreError>> {
        let found = self
            .working
            .clients
            .get(id)
            .cloned()
            .map(Client::from_record);
        ready(Ok(found))
    }

    fn find_for_update(
        &mut self,
        id: &ClientId,
    ) -> BoxFuture<'_, Result<Option<Client>, StoreError>> {
        ClientRepository::find(self, id)
    }

    fn insert(&mut self, client: &Client) -> BoxFuture<'_, Result<(), StoreError>> {
        let record = client.to_record();
        if self.registration_hash_taken(&record) {
            return ready(Err(StoreError::Conflict));
        }
        ready(insert_unique(
            &mut self.working.clients,
            record.id.clone(),
            record,
        ))
    }

    fn update(&mut self, client: &Client) -> BoxFuture<'_, Result<(), StoreError>> {
        let mut record = client.to_record();
        if self.registration_hash_taken(&record) {
            return ready(Err(StoreError::Conflict));
        }
        // `first_used_at` is written only by `mark_used`.
        if let Some(existing) = self.working.clients.get(&record.id) {
            record.first_used_at = existing.first_used_at;
        }
        ready(replace_existing(
            &mut self.working.clients,
            record.id.clone(),
            record,
            "client",
        ))
    }

    fn list(
        &mut self,
        page: &ListPage<ClientId>,
    ) -> BoxFuture<'_, Result<Vec<Client>, StoreError>> {
        let items = self
            .working
            .clients
            .iter()
            .filter(|(id, _)| page.after.as_ref().is_none_or(|after| *id > after))
            .take(page.limit as usize)
            .map(|(_, r)| Client::from_record(r.clone()))
            .collect();
        ready(Ok(items))
    }

    fn find_by_registration_token_for_update(
        &mut self,
        hash: &TokenHash,
    ) -> BoxFuture<'_, Result<Option<Client>, StoreError>> {
        let found = self
            .working
            .clients
            .values()
            .find(|r| r.registration_token_hash.as_ref() == Some(hash))
            .cloned()
            .map(Client::from_record);
        ready(Ok(found))
    }

    fn mark_used(
        &mut self,
        id: &ClientId,
        now: OffsetDateTime,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        if let Some(record) = self.working.clients.get_mut(id) {
            record.first_used_at.get_or_insert(now);
        }
        ready(Ok(()))
    }

    fn delete_unused_dynamic(
        &mut self,
        created_before: OffsetDateTime,
        now: OffsetDateTime,
    ) -> BoxFuture<'_, Result<Vec<ClientId>, StoreError>> {
        let mut ids = Vec::new();
        // The map iterates in ascending ID order.
        for (id, record) in &mut self.working.clients {
            if record.origin == ClientOrigin::Dynamic
                && record.first_used_at.is_none()
                && record.status != ClientStatus::Deleted
                && record.created_at <= created_before
            {
                record.status = ClientStatus::Deleted;
                record.deleted_at = Some(now);
                record.updated_at = now;
                ids.push(id.clone());
            }
        }
        ready(Ok(ids))
    }

    fn delete_unused_metadata_document(
        &mut self,
        created_before: OffsetDateTime,
    ) -> BoxFuture<'_, Result<Vec<ClientId>, StoreError>> {
        let s = &mut self.working;
        // The map iterates in ascending ID order.
        let gone: BTreeSet<ClientId> = s
            .clients
            .values()
            .filter(|r| {
                r.origin == ClientOrigin::MetadataDocument
                    && r.first_used_at.is_none()
                    && r.status != ClientStatus::Deleted
                    && r.created_at <= created_before
            })
            .map(|r| r.id.clone())
            .collect();
        // Same deletion as the purge of deleted clients; PostgreSQL cascades
        // `trusted_issuer_clients`. The audit log is left alone.
        for issuer in s.trusted_issuers.values_mut() {
            issuer.allowed_clients.retain(|c| !gone.contains(c));
        }
        s.authorization_codes
            .retain(|_, r| !gone.contains(&r.client_id));
        let gone_grants: BTreeSet<GrantId> = s
            .grants
            .values()
            .filter(|r| gone.contains(&r.client_id))
            .map(|r| r.id)
            .collect();
        s.pre_authorized_codes.retain(|_, r| {
            !r.client_id.as_ref().is_some_and(|c| gone.contains(c))
                && !matches!(r.status, PreAuthorizedCodeStatus::Redeemed { grant_id } if gone_grants.contains(&grant_id))
        });
        s.device_authorizations
            .retain(|_, r| !gone.contains(&r.client_id));
        s.access_tokens.retain(|_, r| !gone.contains(&r.client_id));
        s.refresh_tokens.retain(|_, r| !gone.contains(&r.client_id));
        s.authorization_requests
            .retain(|_, r| !gone.contains(&r.client_id));
        s.deferred_authorization_errors
            .retain(|_, r| !gone.contains(&r.client_id));
        s.pushed_authorization_requests
            .retain(|_, r| !gone.contains(&r.client_id));
        s.consents.retain(|_, r| !gone.contains(&r.id.client_id));
        s.grants.retain(|_, r| !gone.contains(&r.client_id));
        s.clients.retain(|id, _| !gone.contains(id));
        ready(Ok(gone.into_iter().collect()))
    }
}

impl InMemoryUnitOfWork {
    /// Whether another client already holds `record`'s registration token hash.
    fn registration_hash_taken(&self, record: &ClientRecord) -> bool {
        record.registration_token_hash.as_ref().is_some_and(|hash| {
            self.working.clients.values().any(|other| {
                other.id != record.id && other.registration_token_hash.as_ref() == Some(hash)
            })
        })
    }
}

impl InitialAccessTokenRepository for InMemoryUnitOfWork {
    fn find_by_hash_for_update(
        &mut self,
        hash: &TokenHash,
    ) -> BoxFuture<'_, Result<Option<InitialAccessToken>, StoreError>> {
        let found = self
            .working
            .initial_access_tokens
            .values()
            .find(|r| &r.token_hash == hash)
            .cloned()
            .map(InitialAccessToken::from_record);
        ready(Ok(found))
    }

    fn find_for_update(
        &mut self,
        id: InitialAccessTokenId,
    ) -> BoxFuture<'_, Result<Option<InitialAccessToken>, StoreError>> {
        let found = self
            .working
            .initial_access_tokens
            .get(&id)
            .cloned()
            .map(InitialAccessToken::from_record);
        ready(Ok(found))
    }

    fn insert(&mut self, token: &InitialAccessToken) -> BoxFuture<'_, Result<(), StoreError>> {
        let record = token.to_record();
        let hash_taken = self
            .working
            .initial_access_tokens
            .values()
            .any(|r| r.token_hash == record.token_hash);
        if hash_taken {
            return ready(Err(StoreError::Conflict));
        }
        ready(insert_unique(
            &mut self.working.initial_access_tokens,
            record.id,
            record,
        ))
    }

    fn update(&mut self, token: &InitialAccessToken) -> BoxFuture<'_, Result<(), StoreError>> {
        let record = token.to_record();
        let hash_taken = self
            .working
            .initial_access_tokens
            .values()
            .any(|r| r.id != record.id && r.token_hash == record.token_hash);
        if hash_taken {
            return ready(Err(StoreError::Conflict));
        }
        ready(replace_existing(
            &mut self.working.initial_access_tokens,
            record.id,
            record,
            "initial access token",
        ))
    }

    fn list(
        &mut self,
        page: &ListPage<InitialAccessTokenId>,
    ) -> BoxFuture<'_, Result<Vec<InitialAccessToken>, StoreError>> {
        let items = self
            .working
            .initial_access_tokens
            .iter()
            .filter(|(id, _)| page.after.is_none_or(|after| **id > after))
            .take(page.limit as usize)
            .map(|(_, r)| InitialAccessToken::from_record(r.clone()))
            .collect();
        ready(Ok(items))
    }
}

impl UserRepository for InMemoryUnitOfWork {
    fn find(&mut self, id: UserId) -> BoxFuture<'_, Result<Option<User>, StoreError>> {
        let found = self.working.users.get(&id).cloned().map(User::from_record);
        ready(Ok(found))
    }

    fn find_for_update(&mut self, id: UserId) -> BoxFuture<'_, Result<Option<User>, StoreError>> {
        UserRepository::find(self, id)
    }

    fn find_by_username(
        &mut self,
        username: &Username,
    ) -> BoxFuture<'_, Result<Option<User>, StoreError>> {
        let found = self
            .working
            .users
            .values()
            .find(|r| r.username == *username)
            .cloned()
            .map(User::from_record);
        ready(Ok(found))
    }

    fn insert(&mut self, user: &User) -> BoxFuture<'_, Result<(), StoreError>> {
        let record = user.to_record();
        let duplicate_name = self
            .working
            .users
            .values()
            .any(|r| r.username == record.username);
        let result = if duplicate_name {
            Err(StoreError::Conflict)
        } else {
            insert_unique(&mut self.working.users, record.id, record)
        };
        ready(result)
    }

    fn update(&mut self, user: &User) -> BoxFuture<'_, Result<(), StoreError>> {
        let record = user.to_record();
        let taken = self
            .working
            .users
            .values()
            .any(|r| r.id != record.id && r.username == record.username);
        let result = if taken {
            Err(StoreError::Conflict)
        } else {
            replace_existing(&mut self.working.users, record.id, record, "user")
        };
        ready(result)
    }

    fn list(&mut self, page: &ListPage<Username>) -> BoxFuture<'_, Result<Vec<User>, StoreError>> {
        let mut records: Vec<&UserRecord> = self
            .working
            .users
            .values()
            .filter(|r| page.after.as_ref().is_none_or(|after| r.username > *after))
            .collect();
        records.sort_by(|a, b| a.username.cmp(&b.username));
        let items = records
            .into_iter()
            .take(page.limit as usize)
            .map(|r| User::from_record(r.clone()))
            .collect();
        ready(Ok(items))
    }
}

impl LoginSessionRepository for InMemoryUnitOfWork {
    fn find(&mut self, id: &TokenHash) -> BoxFuture<'_, Result<Option<LoginSession>, StoreError>> {
        let found = self
            .working
            .login_sessions
            .get(id)
            .cloned()
            .map(LoginSession::from_record);
        ready(Ok(found))
    }

    fn insert(&mut self, session: &LoginSession) -> BoxFuture<'_, Result<(), StoreError>> {
        let record = session.to_record();
        ready(insert_unique(
            &mut self.working.login_sessions,
            record.id,
            record,
        ))
    }

    fn delete(&mut self, id: &TokenHash) -> BoxFuture<'_, Result<(), StoreError>> {
        self.working.login_sessions.remove(id);
        ready(Ok(()))
    }

    fn delete_by_subject(&mut self, subject: &Subject) -> BoxFuture<'_, Result<u64, StoreError>> {
        let deleted = delete_where(&mut self.working.login_sessions, |r| r.subject == *subject);
        ready(Ok(deleted))
    }
}

impl AuthorizationRequestRepository for InMemoryUnitOfWork {
    fn find_for_update(
        &mut self,
        id: AuthorizationRequestId,
    ) -> BoxFuture<'_, Result<Option<AuthorizationRequest>, StoreError>> {
        let found = self
            .working
            .authorization_requests
            .get(&id)
            .cloned()
            .map(AuthorizationRequest::from_record);
        ready(Ok(found))
    }

    fn insert(&mut self, request: &AuthorizationRequest) -> BoxFuture<'_, Result<(), StoreError>> {
        let record = request.to_record();
        ready(insert_unique(
            &mut self.working.authorization_requests,
            record.id,
            record,
        ))
    }

    fn update(&mut self, request: &AuthorizationRequest) -> BoxFuture<'_, Result<(), StoreError>> {
        let record = request.to_record();
        ready(replace_existing(
            &mut self.working.authorization_requests,
            record.id,
            record,
            "authorization request",
        ))
    }
}

impl DeferredAuthorizationErrorRepository for InMemoryUnitOfWork {
    fn find(
        &mut self,
        id: AuthorizationRequestId,
    ) -> BoxFuture<'_, Result<Option<DeferredAuthorizationError>, StoreError>> {
        let found = self
            .working
            .deferred_authorization_errors
            .get(&id)
            .cloned()
            .map(DeferredAuthorizationError::from_record);
        ready(Ok(found))
    }

    fn insert(
        &mut self,
        error: &DeferredAuthorizationError,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        let record = error.to_record();
        ready(insert_unique(
            &mut self.working.deferred_authorization_errors,
            record.id,
            record,
        ))
    }

    fn delete(&mut self, id: AuthorizationRequestId) -> BoxFuture<'_, Result<bool, StoreError>> {
        ready(Ok(self
            .working
            .deferred_authorization_errors
            .remove(&id)
            .is_some()))
    }
}

impl PushedAuthorizationRequestRepository for InMemoryUnitOfWork {
    fn insert(
        &mut self,
        request: &PushedAuthorizationRequest,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        let record = request.to_record();
        ready(insert_unique(
            &mut self.working.pushed_authorization_requests,
            record.request_uri_hash,
            record,
        ))
    }

    fn find(
        &mut self,
        request_uri_hash: &TokenHash,
    ) -> BoxFuture<'_, Result<Option<PushedAuthorizationRequest>, StoreError>> {
        let found = self
            .working
            .pushed_authorization_requests
            .get(request_uri_hash)
            .cloned()
            .map(PushedAuthorizationRequest::from_record);
        ready(Ok(found))
    }

    fn mark_used(
        &mut self,
        request_uri_hash: &TokenHash,
        now: OffsetDateTime,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let marked = match self
            .working
            .pushed_authorization_requests
            .get_mut(request_uri_hash)
        {
            Some(record) if record.used_at.is_none() => {
                record.used_at = Some(now);
                true
            }
            _ => false,
        };
        ready(Ok(marked))
    }
}

impl AuthorizationCodeRepository for InMemoryUnitOfWork {
    fn find_for_update(
        &mut self,
        id: &TokenHash,
    ) -> BoxFuture<'_, Result<Option<AuthorizationCode>, StoreError>> {
        let found = self
            .working
            .authorization_codes
            .get(id)
            .cloned()
            .map(AuthorizationCode::from_record);
        ready(Ok(found))
    }

    fn insert(&mut self, code: &AuthorizationCode) -> BoxFuture<'_, Result<(), StoreError>> {
        let record = code.to_record();
        ready(insert_unique(
            &mut self.working.authorization_codes,
            record.id,
            record,
        ))
    }

    fn update(&mut self, code: &AuthorizationCode) -> BoxFuture<'_, Result<(), StoreError>> {
        let record = code.to_record();
        ready(replace_existing(
            &mut self.working.authorization_codes,
            record.id,
            record,
            "authorization code",
        ))
    }

    fn exists_with_challenge(
        &mut self,
        client_id: &ClientId,
        challenge: &CodeChallenge,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let found = self
            .working
            .authorization_codes
            .values()
            .any(|r| r.client_id == *client_id && r.pkce.challenge() == challenge);
        ready(Ok(found))
    }
}

impl PreAuthorizedCodeRepository for InMemoryUnitOfWork {
    fn insert(&mut self, code: &PreAuthorizedCode) -> BoxFuture<'_, Result<(), StoreError>> {
        let record = code.to_record();
        ready(insert_unique(
            &mut self.working.pre_authorized_codes,
            record.id,
            record,
        ))
    }

    fn find_for_update(
        &mut self,
        id: &TokenHash,
    ) -> BoxFuture<'_, Result<Option<PreAuthorizedCode>, StoreError>> {
        let found = self
            .working
            .pre_authorized_codes
            .get(id)
            .cloned()
            .map(PreAuthorizedCode::from_record);
        ready(Ok(found))
    }

    /// Like the foreign key of PostgreSQL, `Redeemed` needs the grant to exist.
    fn update(&mut self, code: &PreAuthorizedCode) -> BoxFuture<'_, Result<(), StoreError>> {
        let record = code.to_record();
        if let PreAuthorizedCodeStatus::Redeemed { grant_id } = record.status
            && !self.working.grants.contains_key(&grant_id)
        {
            return ready(Err(StoreError::Other("grant not found".to_owned())));
        }
        ready(replace_existing(
            &mut self.working.pre_authorized_codes,
            record.id,
            record,
            "pre-authorized code",
        ))
    }
}

impl DeviceAuthorizationRepository for InMemoryUnitOfWork {
    fn insert(
        &mut self,
        authorization: &DeviceAuthorization,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let record = authorization.to_record();
        let rows = &mut self.working.device_authorizations;
        // The user_code is judged first, as `ON CONFLICT` of PostgreSQL does.
        if rows
            .values()
            .any(|other| other.user_code_hash == record.user_code_hash)
        {
            return ready(Ok(false));
        }
        ready(insert_unique(rows, record.id, record).map(|()| true))
    }

    fn find_for_update(
        &mut self,
        id: &TokenHash,
    ) -> BoxFuture<'_, Result<Option<DeviceAuthorization>, StoreError>> {
        let found = self
            .working
            .device_authorizations
            .get(id)
            .cloned()
            .map(DeviceAuthorization::from_record);
        ready(Ok(found))
    }

    fn find_by_user_code_for_update(
        &mut self,
        user_code_hash: &TokenHash,
    ) -> BoxFuture<'_, Result<Option<DeviceAuthorization>, StoreError>> {
        let found = self
            .working
            .device_authorizations
            .values()
            .find(|r| r.user_code_hash == *user_code_hash)
            .cloned()
            .map(DeviceAuthorization::from_record);
        ready(Ok(found))
    }

    /// Like the foreign key of PostgreSQL, `Redeemed` needs the grant to exist.
    fn update(
        &mut self,
        authorization: &DeviceAuthorization,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        let record = authorization.to_record();
        if let DeviceAuthorizationStatus::Redeemed { grant_id } = record.status
            && !self.working.grants.contains_key(&grant_id)
        {
            return ready(Err(StoreError::Other("grant not found".to_owned())));
        }
        ready(replace_existing(
            &mut self.working.device_authorizations,
            record.id,
            record,
            "device authorization",
        ))
    }
}

impl UserCodeAttemptRepository for InMemoryUnitOfWork {
    fn lock(
        &mut self,
        subject: &Subject,
        now: OffsetDateTime,
    ) -> BoxFuture<'_, Result<UserCodeAttempts, StoreError>> {
        let attempts = self
            .working
            .user_code_attempts
            .entry(subject.clone())
            .or_insert_with(|| UserCodeAttempts::new(subject.clone(), now))
            .clone();
        ready(Ok(attempts))
    }

    /// Like the `CHECK` of PostgreSQL, rejects more than `MAX_FAILURES` failures.
    fn update(&mut self, attempts: &UserCodeAttempts) -> BoxFuture<'_, Result<(), StoreError>> {
        if attempts.failures > UserCodeAttempts::MAX_FAILURES {
            return ready(Err(StoreError::Other("too many failures".to_owned())));
        }
        ready(replace_existing(
            &mut self.working.user_code_attempts,
            attempts.subject.clone(),
            attempts.clone(),
            "user code attempts",
        ))
    }
}

impl ConsentRepository for InMemoryUnitOfWork {
    fn find(
        &mut self,
        subject: &Subject,
        client_id: &ClientId,
    ) -> BoxFuture<'_, Result<Option<Consent>, StoreError>> {
        let id = ConsentId {
            subject: subject.clone(),
            client_id: client_id.clone(),
        };
        let found = self
            .working
            .consents
            .get(&id)
            .cloned()
            .map(Consent::from_record);
        ready(Ok(found))
    }

    fn upsert(&mut self, consent: &Consent) -> BoxFuture<'_, Result<(), StoreError>> {
        let record = consent.to_record();
        self.working.consents.insert(record.id.clone(), record);
        ready(Ok(()))
    }
}

impl GrantRepository for InMemoryUnitOfWork {
    fn find(&mut self, id: GrantId) -> BoxFuture<'_, Result<Option<Grant>, StoreError>> {
        let found = self
            .working
            .grants
            .get(&id)
            .cloned()
            .map(Grant::from_record);
        ready(Ok(found))
    }

    fn find_for_update(&mut self, id: GrantId) -> BoxFuture<'_, Result<Option<Grant>, StoreError>> {
        GrantRepository::find(self, id)
    }

    fn insert(&mut self, grant: &Grant) -> BoxFuture<'_, Result<(), StoreError>> {
        let record = grant.to_record();
        ready(insert_unique(&mut self.working.grants, record.id, record))
    }

    fn update(&mut self, grant: &Grant) -> BoxFuture<'_, Result<(), StoreError>> {
        let record = grant.to_record();
        ready(replace_existing(
            &mut self.working.grants,
            record.id,
            record,
            "grant",
        ))
    }

    fn list_active_by_client(
        &mut self,
        client_id: &ClientId,
    ) -> BoxFuture<'_, Result<Vec<Grant>, StoreError>> {
        let items = active_grants(&self.working, |r| r.client_id == *client_id);
        ready(Ok(items))
    }

    fn list_active_by_subject(
        &mut self,
        subject: &Subject,
    ) -> BoxFuture<'_, Result<Vec<Grant>, StoreError>> {
        let items = active_grants(&self.working, |r| r.subject.as_ref() == Some(subject));
        ready(Ok(items))
    }
}

fn active_grants(state: &InMemoryState, pred: impl Fn(&GrantRecord) -> bool) -> Vec<Grant> {
    state
        .grants
        .values()
        .filter(|r| matches!(r.status, GrantStatus::Active) && pred(r))
        .cloned()
        .map(Grant::from_record)
        .collect()
}

impl AccessTokenRepository for InMemoryUnitOfWork {
    fn find(&mut self, id: &TokenHash) -> BoxFuture<'_, Result<Option<AccessToken>, StoreError>> {
        let found = self
            .working
            .access_tokens
            .get(id)
            .cloned()
            .map(AccessToken::from_record);
        ready(Ok(found))
    }

    fn insert(&mut self, token: &AccessToken) -> BoxFuture<'_, Result<(), StoreError>> {
        let record = token.to_record();
        ready(insert_unique(
            &mut self.working.access_tokens,
            record.id,
            record,
        ))
    }
}

impl RefreshTokenRepository for InMemoryUnitOfWork {
    fn find_for_update(
        &mut self,
        id: &TokenHash,
    ) -> BoxFuture<'_, Result<Option<RefreshToken>, StoreError>> {
        let found = self
            .working
            .refresh_tokens
            .get(id)
            .cloned()
            .map(RefreshToken::from_record);
        ready(Ok(found))
    }

    fn insert(&mut self, token: &RefreshToken) -> BoxFuture<'_, Result<(), StoreError>> {
        let record = token.to_record();
        ready(insert_unique(
            &mut self.working.refresh_tokens,
            record.id,
            record,
        ))
    }

    fn update(&mut self, token: &RefreshToken) -> BoxFuture<'_, Result<(), StoreError>> {
        let record = token.to_record();
        ready(replace_existing(
            &mut self.working.refresh_tokens,
            record.id,
            record,
            "refresh token",
        ))
    }
}

impl AuditLogRepository for InMemoryUnitOfWork {
    fn append(&mut self, event: &AuditEvent) -> BoxFuture<'_, Result<(), StoreError>> {
        self.working.audit_events.push(event.clone());
        ready(Ok(()))
    }
}

impl TrustedIssuerRepository for InMemoryUnitOfWork {
    fn find(&mut self, id: &IssuerId) -> BoxFuture<'_, Result<Option<TrustedIssuer>, StoreError>> {
        let found = self
            .working
            .trusted_issuers
            .get(id)
            .cloned()
            .map(TrustedIssuer::from_record);
        ready(Ok(found))
    }

    fn find_for_update(
        &mut self,
        id: &IssuerId,
    ) -> BoxFuture<'_, Result<Option<TrustedIssuer>, StoreError>> {
        TrustedIssuerRepository::find(self, id)
    }

    fn insert(&mut self, issuer: &TrustedIssuer) -> BoxFuture<'_, Result<(), StoreError>> {
        let record = issuer.to_record();
        ready(insert_unique(
            &mut self.working.trusted_issuers,
            record.id.clone(),
            record,
        ))
    }

    fn update(&mut self, issuer: &TrustedIssuer) -> BoxFuture<'_, Result<(), StoreError>> {
        let record = issuer.to_record();
        ready(replace_existing(
            &mut self.working.trusted_issuers,
            record.id.clone(),
            record,
            "trusted issuer",
        ))
    }

    fn list(
        &mut self,
        page: &ListPage<IssuerId>,
    ) -> BoxFuture<'_, Result<Vec<TrustedIssuer>, StoreError>> {
        let items = self
            .working
            .trusted_issuers
            .iter()
            .filter(|(id, _)| page.after.as_ref().is_none_or(|after| *id > after))
            .take(page.limit as usize)
            .map(|(_, r)| TrustedIssuer::from_record(r.clone()))
            .collect();
        ready(Ok(items))
    }
}

impl ResourceServerRepository for InMemoryUnitOfWork {
    fn find(
        &mut self,
        uri: &ResourceUri,
    ) -> BoxFuture<'_, Result<Option<ResourceServer>, StoreError>> {
        let found = self
            .working
            .resource_servers
            .get(uri)
            .cloned()
            .map(ResourceServer::from_record);
        ready(Ok(found))
    }

    fn find_for_update(
        &mut self,
        uri: &ResourceUri,
    ) -> BoxFuture<'_, Result<Option<ResourceServer>, StoreError>> {
        ResourceServerRepository::find(self, uri)
    }

    fn find_many(
        &mut self,
        uris: &[ResourceUri],
    ) -> BoxFuture<'_, Result<Vec<ResourceServer>, StoreError>> {
        let found = self
            .working
            .resource_servers
            .iter()
            .filter(|(uri, _)| uris.contains(uri))
            .map(|(_, r)| ResourceServer::from_record(r.clone()))
            .collect();
        ready(Ok(found))
    }

    fn insert(&mut self, rs: &ResourceServer) -> BoxFuture<'_, Result<(), StoreError>> {
        let record = rs.to_record();
        ready(insert_unique(
            &mut self.working.resource_servers,
            record.uri.clone(),
            record,
        ))
    }

    fn update(&mut self, rs: &ResourceServer) -> BoxFuture<'_, Result<(), StoreError>> {
        let record = rs.to_record();
        ready(replace_existing(
            &mut self.working.resource_servers,
            record.uri.clone(),
            record,
            "resource server",
        ))
    }

    fn delete(&mut self, uri: &ResourceUri) -> BoxFuture<'_, Result<bool, StoreError>> {
        ready(Ok(self.working.resource_servers.remove(uri).is_some()))
    }

    fn list(
        &mut self,
        page: &ListPage<ResourceUri>,
    ) -> BoxFuture<'_, Result<Vec<ResourceServer>, StoreError>> {
        let items = self
            .working
            .resource_servers
            .iter()
            .filter(|(uri, _)| page.after.as_ref().is_none_or(|after| *uri > after))
            .take(page.limit as usize)
            .map(|(_, r)| ResourceServer::from_record(r.clone()))
            .collect();
        ready(Ok(items))
    }
}

impl UserClaimsRepository for InMemoryUnitOfWork {
    fn find(
        &mut self,
        subject: &Subject,
    ) -> BoxFuture<'_, Result<Option<UserClaimsRecord>, StoreError>> {
        ready(Ok(self.working.user_claims.get(subject).cloned()))
    }

    fn upsert(&mut self, record: &UserClaimsRecord) -> BoxFuture<'_, Result<(), StoreError>> {
        self.working
            .user_claims
            .insert(record.subject.clone(), record.clone());
        ready(Ok(()))
    }

    fn delete(&mut self, subject: &Subject) -> BoxFuture<'_, Result<bool, StoreError>> {
        ready(Ok(self.working.user_claims.remove(subject).is_some()))
    }
}

impl SubjectMappingRepository for InMemoryUnitOfWork {
    fn find(
        &mut self,
        issuer_id: &IssuerId,
        subject: &ExternalSubject,
    ) -> BoxFuture<'_, Result<Option<SubjectMapping>, StoreError>> {
        let key = (issuer_id.clone(), subject.clone());
        ready(Ok(self.working.subject_mappings.get(&key).cloned()))
    }

    fn upsert(&mut self, mapping: &SubjectMapping) -> BoxFuture<'_, Result<(), StoreError>> {
        let key = (mapping.issuer_id.clone(), mapping.subject.clone());
        self.working.subject_mappings.insert(key, mapping.clone());
        ready(Ok(()))
    }

    fn delete(
        &mut self,
        issuer_id: &IssuerId,
        subject: &ExternalSubject,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let key = (issuer_id.clone(), subject.clone());
        ready(Ok(self.working.subject_mappings.remove(&key).is_some()))
    }

    fn list_by_issuer(
        &mut self,
        issuer_id: &IssuerId,
        page: &ListPage<ExternalSubject>,
    ) -> BoxFuture<'_, Result<Vec<SubjectMapping>, StoreError>> {
        let items = self
            .working
            .subject_mappings
            .values()
            .filter(|m| m.issuer_id == *issuer_id)
            .filter(|m| page.after.as_ref().is_none_or(|after| m.subject > *after))
            .take(page.limit as usize)
            .cloned()
            .collect();
        ready(Ok(items))
    }
}

impl UsedAssertionRepository for InMemoryUnitOfWork {
    fn record(
        &mut self,
        assertion: &UsedAssertion,
    ) -> BoxFuture<'_, Result<RecordOutcome, StoreError>> {
        let key = (
            assertion.kind,
            assertion.issuer.clone(),
            assertion.jti.clone(),
        );
        let outcome = match self.working.used_assertions.entry(key) {
            Entry::Occupied(_) => RecordOutcome::Replayed,
            Entry::Vacant(slot) => {
                slot.insert(assertion.expires_at);
                RecordOutcome::Recorded
            }
        };
        ready(Ok(outcome))
    }
}

impl SigningKeyRepository for InMemoryUnitOfWork {
    /// Does nothing: the in-memory store replaces its whole state on commit, so it cannot
    /// serialize writers.
    fn lock_rotation(&mut self) -> BoxFuture<'_, Result<(), StoreError>> {
        ready(Ok(()))
    }

    fn list(&mut self) -> BoxFuture<'_, Result<Vec<ServerSigningKey>, StoreError>> {
        let mut keys: Vec<_> = self.working.signing_keys.values().cloned().collect();
        keys.sort_by(|a, b| {
            (a.activates_at(), a.kid().as_inner()).cmp(&(b.activates_at(), b.kid().as_inner()))
        });
        ready(Ok(keys))
    }

    fn insert(&mut self, key: &ServerSigningKey) -> BoxFuture<'_, Result<(), StoreError>> {
        ready(insert_unique(
            &mut self.working.signing_keys,
            key.kid().as_inner().clone(),
            key.clone(),
        ))
    }

    fn update_schedule(&mut self, key: &ServerSigningKey) -> BoxFuture<'_, Result<(), StoreError>> {
        let result = match self.working.signing_keys.get_mut(key.kid().as_inner()) {
            Some(stored) => {
                let mut record = stored.to_record();
                record.activates_at = key.activates_at();
                record.retires_at = key.retires_at();
                record.deletes_at = key.deletes_at();
                *stored = ServerSigningKey::from_record(record);
                Ok(())
            }
            None => Err(StoreError::Other("signing key not found".to_owned())),
        };
        ready(result)
    }

    fn delete(&mut self, kid: &SigningKeyId) -> BoxFuture<'_, Result<bool, StoreError>> {
        ready(Ok(self
            .working
            .signing_keys
            .remove(kid.as_inner())
            .is_some()))
    }
}

impl CredentialSigningKeyRepository for InMemoryUnitOfWork {
    fn list(&mut self) -> BoxFuture<'_, Result<Vec<CredentialSigningKey>, StoreError>> {
        let mut keys: Vec<_> = self
            .working
            .credential_signing_keys
            .values()
            .cloned()
            .collect();
        keys.sort_by(|a, b| {
            (a.created_at(), a.kid().as_inner()).cmp(&(b.created_at(), b.kid().as_inner()))
        });
        ready(Ok(keys))
    }

    fn get(
        &mut self,
        kid: &SigningKeyId,
    ) -> BoxFuture<'_, Result<Option<CredentialSigningKey>, StoreError>> {
        ready(Ok(self
            .working
            .credential_signing_keys
            .get(kid.as_inner())
            .cloned()))
    }

    fn insert(&mut self, key: &CredentialSigningKey) -> BoxFuture<'_, Result<(), StoreError>> {
        ready(insert_unique(
            &mut self.working.credential_signing_keys,
            key.kid().as_inner().clone(),
            key.clone(),
        ))
    }

    fn set_certificate(
        &mut self,
        kid: &SigningKeyId,
        certificate: &CredentialCertificate,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let found = match self.working.credential_signing_keys.get_mut(kid.as_inner()) {
            Some(stored) => {
                let mut record = stored.to_record();
                record.certificate = Some(certificate.clone());
                *stored = CredentialSigningKey::from_record(record);
                true
            }
            None => false,
        };
        ready(Ok(found))
    }

    fn delete(&mut self, kid: &SigningKeyId) -> BoxFuture<'_, Result<bool, StoreError>> {
        ready(Ok(self
            .working
            .credential_signing_keys
            .remove(kid.as_inner())
            .is_some()))
    }
}

impl PurgeRepository for InMemoryUnitOfWork {
    fn purge_expired(
        &mut self,
        cutoff: OffsetDateTime,
    ) -> BoxFuture<'_, Result<PurgeCounts, StoreError>> {
        let s = &mut self.working;
        let authorization_codes =
            delete_where(&mut s.authorization_codes, |r| r.expires_at <= cutoff);
        let pre_authorized_codes =
            delete_where(&mut s.pre_authorized_codes, |r| r.expires_at <= cutoff);
        let device_authorizations =
            delete_where(&mut s.device_authorizations, |r| r.expires_at <= cutoff);
        let user_code_attempts =
            delete_where(&mut s.user_code_attempts, |r| r.window_ends_at <= cutoff);
        let access_tokens = delete_where(&mut s.access_tokens, |r| r.expires_at <= cutoff);
        let refresh_tokens = delete_where(&mut s.refresh_tokens, |r| r.expires_at <= cutoff);
        let authorization_requests =
            delete_where(&mut s.authorization_requests, |r| r.expires_at <= cutoff);
        let deferred_authorization_errors =
            delete_where(&mut s.deferred_authorization_errors, |r| {
                r.expires_at <= cutoff
            });
        let pushed_authorization_requests =
            delete_where(&mut s.pushed_authorization_requests, |r| {
                r.retain_until <= cutoff
            });
        let login_sessions = delete_where(&mut s.login_sessions, |r| r.expires_at <= cutoff);

        let mut referenced: BTreeSet<GrantId> = BTreeSet::new();
        referenced.extend(s.access_tokens.values().map(|r| r.grant_id));
        referenced.extend(s.refresh_tokens.values().map(|r| r.grant_id));
        referenced.extend(
            s.authorization_codes
                .values()
                .filter_map(|r| match r.status {
                    AuthorizationCodeStatus::Redeemed { grant_id, .. } => Some(grant_id),
                    AuthorizationCodeStatus::Issued => None,
                }),
        );
        referenced.extend(
            s.pre_authorized_codes
                .values()
                .filter_map(|r| match r.status {
                    PreAuthorizedCodeStatus::Redeemed { grant_id } => Some(grant_id),
                    _ => None,
                }),
        );
        referenced.extend(
            s.device_authorizations
                .values()
                .filter_map(|r| match r.status {
                    DeviceAuthorizationStatus::Redeemed { grant_id } => Some(grant_id),
                    _ => None,
                }),
        );
        let grants = delete_where(&mut s.grants, |r| {
            r.created_at <= cutoff && !referenced.contains(&r.id)
        });

        let used_assertions =
            delete_where(&mut s.used_assertions, |expires_at| *expires_at < cutoff);

        // Deleted clients go last, together with everything that refers to them. The audit
        // log is left alone.
        let gone: BTreeSet<ClientId> = s
            .clients
            .values()
            .filter(|r| {
                r.status == ClientStatus::Deleted && r.deleted_at.is_some_and(|at| at <= cutoff)
            })
            .map(|r| r.id.clone())
            .collect();
        // PostgreSQL cascades `trusted_issuer_clients`.
        for issuer in s.trusted_issuers.values_mut() {
            issuer.allowed_clients.retain(|c| !gone.contains(c));
        }
        s.authorization_codes
            .retain(|_, r| !gone.contains(&r.client_id));
        let gone_grants: BTreeSet<GrantId> = s
            .grants
            .values()
            .filter(|r| gone.contains(&r.client_id))
            .map(|r| r.id)
            .collect();
        s.pre_authorized_codes.retain(|_, r| {
            !r.client_id.as_ref().is_some_and(|c| gone.contains(c))
                && !matches!(r.status, PreAuthorizedCodeStatus::Redeemed { grant_id } if gone_grants.contains(&grant_id))
        });
        s.device_authorizations
            .retain(|_, r| !gone.contains(&r.client_id));
        s.access_tokens.retain(|_, r| !gone.contains(&r.client_id));
        s.refresh_tokens.retain(|_, r| !gone.contains(&r.client_id));
        s.authorization_requests
            .retain(|_, r| !gone.contains(&r.client_id));
        s.deferred_authorization_errors
            .retain(|_, r| !gone.contains(&r.client_id));
        s.pushed_authorization_requests
            .retain(|_, r| !gone.contains(&r.client_id));
        s.consents.retain(|_, r| !gone.contains(&r.id.client_id));
        s.grants.retain(|_, r| !gone.contains(&r.client_id));
        let clients = delete_where(&mut s.clients, |r| gone.contains(&r.id));

        ready(Ok(PurgeCounts {
            device_authorizations,
            user_code_attempts,
            authorization_requests,
            deferred_authorization_errors,
            pushed_authorization_requests,
            authorization_codes,
            pre_authorized_codes,
            access_tokens,
            refresh_tokens,
            login_sessions,
            grants,
            used_assertions,
            clients,
        }))
    }

    fn purge_audit_events(
        &mut self,
        cutoff: OffsetDateTime,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        let before = self.working.audit_events.len();
        self.working.audit_events.retain(|e| e.occurred_at > cutoff);
        ready(Ok((before - self.working.audit_events.len()) as u64))
    }
}

#[cfg(test)]
mod tests {
    use komainu_domain::AuthorizationDetails;
    use time::Duration;

    use super::*;
    use crate::test_util::block_on;

    fn t0() -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH + Duration::days(1000)
    }

    fn authentication() -> AuthenticationContext {
        AuthenticationContext::try_new(t0(), None, Vec::new()).unwrap()
    }

    fn user(n: u128, name: &str) -> User {
        User::create(
            UserId::new(uuid::Uuid::from_u128(n)),
            Username::try_new(name.to_owned()).unwrap(),
            PasswordHash::try_new("plain$pw".to_owned()).unwrap(),
            t0(),
        )
    }

    fn client(id: &str) -> Client {
        Client::register(
            NewClient {
                id: ClientId::try_new(id.to_owned()).unwrap(),
                name: ClientName::try_new("App".to_owned()).unwrap(),
                client_type: ClientType::Public,
                auth_method: TokenEndpointAuthMethod::None,
                redirect_uris: vec![
                    RedirectUri::try_new("https://a.example/cb".to_owned()).unwrap(),
                ],
                grant_types: [GrantType::AuthorizationCode].into(),
                allowed_scopes: ScopeSet::empty(),
                default_scopes: ScopeSet::empty(),
                skip_consent: false,
                keys: None,
                allowed_origins: Vec::new(),
                frame_ancestors: Vec::new(),
                authorization_details_types: Vec::new(),
                security_profile: None,
                tls_client_auth_subject: None,
                access_token: AccessTokenSettings {
                    tls_client_certificate_bound: false,
                    format: AccessTokenFormat::Opaque,
                    audiences: Vec::new(),
                    signing_alg: SigningAlgorithm::Rs256,
                    dpop_bound: false,
                },
                introspection: IntrospectionSettings {
                    allowed: false,
                    signed_response_alg: SigningAlgorithm::Rs256,
                    encryption: None,
                    resources: Vec::new(),
                },
                authorization: AuthorizationSettings {
                    require_pushed_requests: false,
                    require_signed_request_object: false,
                    response_modes: None,
                    signed_response_alg: SigningAlgorithm::Es256,
                },
            },
            None,
            t0(),
        )
        .unwrap()
    }

    fn hash(n: u8) -> TokenHash {
        TokenHash::from_bytes([n; 32])
    }

    fn audit(at: OffsetDateTime) -> AuditEvent {
        AuditEvent {
            id: uuid::Uuid::nil(),
            occurred_at: at,
            kind: AuditKind::Logout,
            outcome: AuditOutcome::Success,
            actor: AuditActor::User,
            request_id: "r".to_owned(),
            client_ip: None,
            client_id: None,
            subject: None,
            details: BTreeMap::new(),
        }
    }

    #[test]
    fn saved_and_committed_is_visible_to_another_uow() {
        block_on(async {
            let store = InMemoryUnitOfWorkFactory::new();
            let u = user(1, "alice");
            let c = client("c1");
            let mut uow = store.begin().await.unwrap();
            uow.users().insert(&u).await.unwrap();
            uow.clients().insert(&c).await.unwrap();
            uow.audit_log().append(&audit(t0())).await.unwrap();
            // Visible inside the transaction, invisible outside until commit.
            assert!(uow.users().find(*u.id()).await.unwrap().is_some());
            assert!(store.state().users.is_empty());
            uow.commit().await.unwrap();

            let mut other = store.begin().await.unwrap();
            let found = other.users().find(*u.id()).await.unwrap().unwrap();
            assert_eq!(found.to_record(), u.to_record());
            let found = other.clients().find(c.id()).await.unwrap().unwrap();
            assert_eq!(found.to_record(), c.to_record());
            assert_eq!(store.audit_events().len(), 1);
        });
    }

    #[test]
    fn dropped_without_commit_is_invisible() {
        block_on(async {
            let store = InMemoryUnitOfWorkFactory::new();
            let u = user(1, "alice");
            let mut uow = store.begin().await.unwrap();
            uow.users().insert(&u).await.unwrap();
            uow.audit_log().append(&audit(t0())).await.unwrap();
            drop(uow);

            let mut other = store.begin().await.unwrap();
            assert!(other.users().find(*u.id()).await.unwrap().is_none());
            assert!(store.audit_events().is_empty());
        });
    }

    #[test]
    fn duplicates_conflict() {
        block_on(async {
            let store = InMemoryUnitOfWorkFactory::new();
            let mut uow = store.begin().await.unwrap();
            uow.users().insert(&user(1, "alice")).await.unwrap();
            // Same user name, different ID: the name is case-insensitive.
            let err = uow.users().insert(&user(2, "ALICE")).await.unwrap_err();
            assert!(matches!(err, StoreError::Conflict));
            let err = uow.users().insert(&user(1, "bob")).await.unwrap_err();
            assert!(matches!(err, StoreError::Conflict));
            uow.clients().insert(&client("c1")).await.unwrap();
            let err = uow.clients().insert(&client("c1")).await.unwrap_err();
            assert!(matches!(err, StoreError::Conflict));
            // Updating a missing row is an error.
            let err = uow.clients().update(&client("c2")).await.unwrap_err();
            assert!(matches!(err, StoreError::Other(_)));
        });
    }

    #[test]
    fn fail_next_fails_once() {
        block_on(async {
            let store = InMemoryUnitOfWorkFactory::new();
            store.fail_next();
            assert!(matches!(
                store.begin().await.err(),
                Some(StoreError::Unavailable(_))
            ));
            assert!(store.begin().await.is_ok());
            store.fail_next();
            assert!(matches!(
                store.ping().await,
                Err(StoreError::Unavailable(_))
            ));
            assert!(store.ping().await.is_ok());
        });
    }

    #[test]
    fn list_is_ordered_and_paged() {
        block_on(async {
            let store = InMemoryUnitOfWorkFactory::new();
            let mut uow = store.begin().await.unwrap();
            for (n, name) in [(1, "carol"), (2, "alice"), (3, "bob")] {
                uow.users().insert(&user(n, name)).await.unwrap();
            }
            let page = ListPage {
                after: None,
                limit: 2,
            };
            let names: Vec<_> = uow
                .users()
                .list(&page)
                .await
                .unwrap()
                .iter()
                .map(|u| u.username().as_str().to_owned())
                .collect();
            assert_eq!(names, ["alice", "bob"]);
            let page = ListPage {
                after: Some(Username::try_new("bob".to_owned()).unwrap()),
                limit: 10,
            };
            let rest = uow.users().list(&page).await.unwrap();
            assert_eq!(rest.len(), 1);
            assert_eq!(rest[0].username().as_str(), "carol");
        });
    }

    #[test]
    fn sessions_delete_by_subject() {
        block_on(async {
            let store = InMemoryUnitOfWorkFactory::new();
            let s1 = Subject::try_new("u1".to_owned()).unwrap();
            let s2 = Subject::try_new("u2".to_owned()).unwrap();
            let ttl = Duration::hours(1);
            let mut uow = store.begin().await.unwrap();
            for (n, s) in [(1, &s1), (2, &s1), (3, &s2)] {
                let session = LoginSession::start(hash(n), s.clone(), authentication(), t0(), ttl);
                uow.login_sessions().insert(&session).await.unwrap();
            }
            assert_eq!(
                uow.login_sessions().delete_by_subject(&s1).await.unwrap(),
                2
            );
            uow.login_sessions().delete(&hash(9)).await.unwrap();
            assert!(uow.login_sessions().find(&hash(3)).await.unwrap().is_some());
            assert!(uow.login_sessions().find(&hash(1)).await.unwrap().is_none());
        });
    }

    #[test]
    fn purge_removes_only_old_rows() {
        block_on(async {
            let store = InMemoryUnitOfWorkFactory::new();
            let cutoff = t0();
            let ttl = Duration::hours(1);
            let mut uow = store.begin().await.unwrap();
            let subject = Subject::try_new("u1".to_owned()).unwrap();
            // Sessions expiring exactly at the cutoff (purged) and one second later (kept).
            let old = LoginSession::start(
                hash(1),
                subject.clone(),
                authentication(),
                cutoff - ttl,
                ttl,
            );
            let fresh = LoginSession::start(
                hash(2),
                subject,
                authentication(),
                cutoff - ttl + Duration::SECOND,
                ttl,
            );
            uow.login_sessions().insert(&old).await.unwrap();
            uow.login_sessions().insert(&fresh).await.unwrap();

            // An old grant with a token that is still stored survives; an unreferenced one goes.
            let cid = ClientId::try_new("c1".to_owned()).unwrap();
            let long_ago = cutoff - Duration::days(10);
            let gid = |n| GrantId::new(uuid::Uuid::from_u128(n));
            let kept = Grant::for_client_credentials(
                gid(1),
                cid.clone(),
                ScopeSet::empty(),
                Vec::new(),
                AuthorizationDetails::none(),
                long_ago,
            );
            let gone = Grant::for_client_credentials(
                gid(2),
                cid,
                ScopeSet::empty(),
                Vec::new(),
                AuthorizationDetails::none(),
                long_ago,
            );
            uow.grants().insert(&kept).await.unwrap();
            uow.grants().insert(&gone).await.unwrap();
            let token = AccessToken::issue(
                hash(3),
                &kept,
                ScopeSet::empty(),
                Vec::new(),
                AuthorizationDetails::none(),
                None,
                cutoff + Duration::days(1),
                Duration::hours(1),
            )
            .unwrap();
            uow.access_tokens().insert(&token).await.unwrap();

            let counts = uow.purge().purge_expired(cutoff).await.unwrap();
            assert_eq!(
                counts,
                PurgeCounts {
                    login_sessions: 1,
                    grants: 1,
                    ..PurgeCounts::default()
                }
            );
            assert!(uow.grants().find(gid(1)).await.unwrap().is_some());
            assert!(uow.grants().find(gid(2)).await.unwrap().is_none());

            uow.audit_log().append(&audit(cutoff)).await.unwrap();
            uow.audit_log()
                .append(&audit(cutoff + Duration::SECOND))
                .await
                .unwrap();
            assert_eq!(uow.purge().purge_audit_events(cutoff).await.unwrap(), 1);
        });
    }
}
