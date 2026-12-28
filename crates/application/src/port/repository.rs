//! Repository traits. Every method takes `&mut self` because they all run inside
//! one transaction. Futures borrow only the repository, so adapters must copy
//! whatever they need from the arguments before the first `.await`.

use komainu_domain::{
    AccessToken, AuthorizationCode, AuthorizationRequest, AuthorizationRequestId, Client, ClientId,
    CodeChallenge, Consent, CredentialCertificate, CredentialSigningKey,
    DeferredAuthorizationError, DeviceAuthorization, ExternalSubject, Grant, GrantId,
    InitialAccessToken, InitialAccessTokenId, IssuerId, LoginSession, PreAuthorizedCode,
    PushedAuthorizationRequest, RefreshToken, ResourceServer, ResourceUri, ServerSigningKey,
    SigningKeyId, Subject, SubjectMapping, TokenHash, TrustedIssuer, User, UserCodeAttempts,
    UserId, Username,
};
use time::OffsetDateTime;

use super::{BoxFuture, ListPage, PurgeCounts, StoreError};
use crate::audit::AuditEvent;

pub trait ClientRepository: Send {
    fn find(&mut self, id: &ClientId) -> BoxFuture<'_, Result<Option<Client>, StoreError>>;
    /// Takes a row lock.
    fn find_for_update(
        &mut self,
        id: &ClientId,
    ) -> BoxFuture<'_, Result<Option<Client>, StoreError>>;
    /// A duplicate ID is `Conflict`.
    fn insert(&mut self, client: &Client) -> BoxFuture<'_, Result<(), StoreError>>;
    /// A missing row is `Other`.
    fn update(&mut self, client: &Client) -> BoxFuture<'_, Result<(), StoreError>>;
    /// In ascending ID order.
    fn list(&mut self, page: &ListPage<ClientId>)
    -> BoxFuture<'_, Result<Vec<Client>, StoreError>>;
    /// Like `find_for_update`, by the registration access token hash (RFC 7592). Deleted
    /// clients are returned too.
    fn find_by_registration_token_for_update(
        &mut self,
        hash: &TokenHash,
    ) -> BoxFuture<'_, Result<Option<Client>, StoreError>>;
    /// Sets `first_used_at = now` when it is NULL. No-op otherwise or when the client is absent.
    fn mark_used(
        &mut self,
        id: &ClientId,
        now: OffsetDateTime,
    ) -> BoxFuture<'_, Result<(), StoreError>>;
    /// Marks active or disabled dynamic clients with `first_used_at IS NULL AND
    /// created_at <= created_before` as deleted (`deleted_at = now`) and returns their IDs
    /// in ascending order.
    fn delete_unused_dynamic(
        &mut self,
        created_before: OffsetDateTime,
        now: OffsetDateTime,
    ) -> BoxFuture<'_, Result<Vec<ClientId>, StoreError>>;
    /// Physically deletes metadata document clients with `first_used_at IS NULL`,
    /// `created_at <= created_before` and `status <> 'deleted'`, together with the rows that
    /// refer to them (authorization codes, access tokens, refresh tokens, authorization
    /// requests, deferred authorization errors, consents, grants, trusted issuer links).
    /// Audit events are kept. Returns their ids.
    fn delete_unused_metadata_document(
        &mut self,
        created_before: OffsetDateTime,
    ) -> BoxFuture<'_, Result<Vec<ClientId>, StoreError>>;
}

pub trait InitialAccessTokenRepository: Send {
    fn find_by_hash_for_update(
        &mut self,
        hash: &TokenHash,
    ) -> BoxFuture<'_, Result<Option<InitialAccessToken>, StoreError>>;
    fn find_for_update(
        &mut self,
        id: InitialAccessTokenId,
    ) -> BoxFuture<'_, Result<Option<InitialAccessToken>, StoreError>>;
    /// A duplicate ID or hash is `Conflict`.
    fn insert(&mut self, token: &InitialAccessToken) -> BoxFuture<'_, Result<(), StoreError>>;
    /// A missing row is `Other`.
    fn update(&mut self, token: &InitialAccessToken) -> BoxFuture<'_, Result<(), StoreError>>;
    /// In ascending ID order.
    fn list(
        &mut self,
        page: &ListPage<InitialAccessTokenId>,
    ) -> BoxFuture<'_, Result<Vec<InitialAccessToken>, StoreError>>;
}

pub trait UserRepository: Send {
    fn find(&mut self, id: UserId) -> BoxFuture<'_, Result<Option<User>, StoreError>>;
    /// Takes a row lock.
    fn find_for_update(&mut self, id: UserId) -> BoxFuture<'_, Result<Option<User>, StoreError>>;
    fn find_by_username(
        &mut self,
        username: &Username,
    ) -> BoxFuture<'_, Result<Option<User>, StoreError>>;
    /// A duplicate username is `Conflict`.
    fn insert(&mut self, user: &User) -> BoxFuture<'_, Result<(), StoreError>>;
    fn update(&mut self, user: &User) -> BoxFuture<'_, Result<(), StoreError>>;
    /// In ascending username order.
    fn list(&mut self, page: &ListPage<Username>) -> BoxFuture<'_, Result<Vec<User>, StoreError>>;
}

pub trait LoginSessionRepository: Send {
    fn find(&mut self, id: &TokenHash) -> BoxFuture<'_, Result<Option<LoginSession>, StoreError>>;
    fn insert(&mut self, session: &LoginSession) -> BoxFuture<'_, Result<(), StoreError>>;
    /// Not an error when the session does not exist.
    fn delete(&mut self, id: &TokenHash) -> BoxFuture<'_, Result<(), StoreError>>;
    /// Returns the number of deleted sessions.
    fn delete_by_subject(&mut self, subject: &Subject) -> BoxFuture<'_, Result<u64, StoreError>>;
}

pub trait AuthorizationRequestRepository: Send {
    fn find_for_update(
        &mut self,
        id: AuthorizationRequestId,
    ) -> BoxFuture<'_, Result<Option<AuthorizationRequest>, StoreError>>;
    fn insert(&mut self, request: &AuthorizationRequest) -> BoxFuture<'_, Result<(), StoreError>>;
    fn update(&mut self, request: &AuthorizationRequest) -> BoxFuture<'_, Result<(), StoreError>>;
}

/// Redirectable authorization errors held until login (RFC 9700 §4.11.2).
pub trait DeferredAuthorizationErrorRepository: Send {
    fn find(
        &mut self,
        id: AuthorizationRequestId,
    ) -> BoxFuture<'_, Result<Option<DeferredAuthorizationError>, StoreError>>;
    /// A duplicate ID is `Conflict`.
    fn insert(
        &mut self,
        error: &DeferredAuthorizationError,
    ) -> BoxFuture<'_, Result<(), StoreError>>;
    /// Returns whether a row was deleted.
    fn delete(&mut self, id: AuthorizationRequestId) -> BoxFuture<'_, Result<bool, StoreError>>;
}

/// Authorization requests pushed to `/par` (RFC 9126).
pub trait PushedAuthorizationRequestRepository: Send {
    /// A duplicate `request_uri_hash` is `Conflict`.
    fn insert(
        &mut self,
        request: &PushedAuthorizationRequest,
    ) -> BoxFuture<'_, Result<(), StoreError>>;
    /// Reads the row, expired or used or not, without a lock. `None` when there is no row.
    fn find(
        &mut self,
        request_uri_hash: &TokenHash,
    ) -> BoxFuture<'_, Result<Option<PushedAuthorizationRequest>, StoreError>>;
    /// Sets `used_at` to `now` when the row exists and `used_at` is not set, and returns whether
    /// it did. Does not look at `expires_at`. Of two concurrent calls for the same hash, at most
    /// one returns `true`; the other waits until the unit of work of the first ends.
    fn mark_used(
        &mut self,
        request_uri_hash: &TokenHash,
        now: OffsetDateTime,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;
}

pub trait AuthorizationCodeRepository: Send {
    fn find_for_update(
        &mut self,
        id: &TokenHash,
    ) -> BoxFuture<'_, Result<Option<AuthorizationCode>, StoreError>>;
    fn insert(&mut self, code: &AuthorizationCode) -> BoxFuture<'_, Result<(), StoreError>>;
    fn update(&mut self, code: &AuthorizationCode) -> BoxFuture<'_, Result<(), StoreError>>;
    /// Whether a code of `client_id` with `challenge` exists, in any status and including
    /// expired rows that are not purged yet (RFC 9700 §2.1.1).
    fn exists_with_challenge(
        &mut self,
        client_id: &ClientId,
        challenge: &CodeChallenge,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;
}

pub trait PreAuthorizedCodeRepository: Send {
    /// Returns `StoreError::Conflict` when the ID is taken.
    fn insert(&mut self, code: &PreAuthorizedCode) -> BoxFuture<'_, Result<(), StoreError>>;
    /// Reads the code and takes a row lock until the unit of work ends.
    fn find_for_update(
        &mut self,
        id: &TokenHash,
    ) -> BoxFuture<'_, Result<Option<PreAuthorizedCode>, StoreError>>;
    /// Writes the failure count and the status. A `Redeemed` status refers to a grant that must
    /// be stored already; otherwise this is a `StoreError`.
    fn update(&mut self, code: &PreAuthorizedCode) -> BoxFuture<'_, Result<(), StoreError>>;
}

pub trait DeviceAuthorizationRepository: Send {
    /// Returns false, storing nothing, when the `user_code_hash` is taken (the unit of work
    /// stays usable). `StoreError::Conflict` when the id is taken.
    fn insert(
        &mut self,
        authorization: &DeviceAuthorization,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;
    /// Reads the row and locks it until the unit of work ends.
    fn find_for_update(
        &mut self,
        id: &TokenHash,
    ) -> BoxFuture<'_, Result<Option<DeviceAuthorization>, StoreError>>;
    /// Same, by the hash of the `user_code`.
    fn find_by_user_code_for_update(
        &mut self,
        user_code_hash: &TokenHash,
    ) -> BoxFuture<'_, Result<Option<DeviceAuthorization>, StoreError>>;
    /// Writes `interval_secs`, `last_polled_at`, `subject` and `status`. A `Redeemed` status
    /// refers to a grant that must be stored already.
    fn update(
        &mut self,
        authorization: &DeviceAuthorization,
    ) -> BoxFuture<'_, Result<(), StoreError>>;
}

pub trait UserCodeAttemptRepository: Send {
    /// Returns the user's row, creating `UserCodeAttempts::new` when there is none, and locks it
    /// until the unit of work ends. A concurrent call for the same user waits.
    fn lock(
        &mut self,
        subject: &Subject,
        now: OffsetDateTime,
    ) -> BoxFuture<'_, Result<UserCodeAttempts, StoreError>>;
    fn update(&mut self, attempts: &UserCodeAttempts) -> BoxFuture<'_, Result<(), StoreError>>;
}

pub trait ConsentRepository: Send {
    fn find(
        &mut self,
        subject: &Subject,
        client_id: &ClientId,
    ) -> BoxFuture<'_, Result<Option<Consent>, StoreError>>;
    fn upsert(&mut self, consent: &Consent) -> BoxFuture<'_, Result<(), StoreError>>;
}

pub trait GrantRepository: Send {
    fn find(&mut self, id: GrantId) -> BoxFuture<'_, Result<Option<Grant>, StoreError>>;
    /// Takes a row lock.
    fn find_for_update(&mut self, id: GrantId) -> BoxFuture<'_, Result<Option<Grant>, StoreError>>;
    fn insert(&mut self, grant: &Grant) -> BoxFuture<'_, Result<(), StoreError>>;
    fn update(&mut self, grant: &Grant) -> BoxFuture<'_, Result<(), StoreError>>;
    /// Takes row locks.
    fn list_active_by_client(
        &mut self,
        client_id: &ClientId,
    ) -> BoxFuture<'_, Result<Vec<Grant>, StoreError>>;
    /// Takes row locks.
    fn list_active_by_subject(
        &mut self,
        subject: &Subject,
    ) -> BoxFuture<'_, Result<Vec<Grant>, StoreError>>;
}

pub trait AccessTokenRepository: Send {
    fn find(&mut self, id: &TokenHash) -> BoxFuture<'_, Result<Option<AccessToken>, StoreError>>;
    fn insert(&mut self, token: &AccessToken) -> BoxFuture<'_, Result<(), StoreError>>;
}

pub trait RefreshTokenRepository: Send {
    fn find_for_update(
        &mut self,
        id: &TokenHash,
    ) -> BoxFuture<'_, Result<Option<RefreshToken>, StoreError>>;
    fn insert(&mut self, token: &RefreshToken) -> BoxFuture<'_, Result<(), StoreError>>;
    fn update(&mut self, token: &RefreshToken) -> BoxFuture<'_, Result<(), StoreError>>;
}

pub trait AuditLogRepository: Send {
    fn append(&mut self, event: &AuditEvent) -> BoxFuture<'_, Result<(), StoreError>>;
}

pub trait PurgeRepository: Send {
    /// Deletes authorization requests, codes, access tokens, refresh tokens and login
    /// sessions with `expires_at <= cutoff`, then grants with `created_at <= cutoff` that no
    /// access token, refresh token or authorization code refers to. Used assertions are
    /// deleted when `expires_at < cutoff` (strictly before). Clients with `status = deleted`
    /// and `deleted_at <= cutoff` are deleted last, together with the rows that refer to them
    /// (authorization requests, deferred errors, codes, tokens, consents and grants); the
    /// audit log is left alone.
    fn purge_expired(
        &mut self,
        cutoff: OffsetDateTime,
    ) -> BoxFuture<'_, Result<PurgeCounts, StoreError>>;
    /// Deletes audit events with `occurred_at <= cutoff`.
    fn purge_audit_events(
        &mut self,
        cutoff: OffsetDateTime,
    ) -> BoxFuture<'_, Result<u64, StoreError>>;
}

pub trait TrustedIssuerRepository: Send {
    fn find(&mut self, id: &IssuerId) -> BoxFuture<'_, Result<Option<TrustedIssuer>, StoreError>>;
    /// Like `find`, but takes a row lock until the unit of work ends.
    fn find_for_update(
        &mut self,
        id: &IssuerId,
    ) -> BoxFuture<'_, Result<Option<TrustedIssuer>, StoreError>>;
    /// Returns `StoreError::Conflict` when the ID is taken.
    fn insert(&mut self, issuer: &TrustedIssuer) -> BoxFuture<'_, Result<(), StoreError>>;
    /// Replaces the issuer, including its allowed clients.
    fn update(&mut self, issuer: &TrustedIssuer) -> BoxFuture<'_, Result<(), StoreError>>;
    /// Issuers ordered by ID ascending.
    fn list(
        &mut self,
        page: &ListPage<IssuerId>,
    ) -> BoxFuture<'_, Result<Vec<TrustedIssuer>, StoreError>>;
}

pub trait SubjectMappingRepository: Send {
    fn find(
        &mut self,
        issuer_id: &IssuerId,
        subject: &ExternalSubject,
    ) -> BoxFuture<'_, Result<Option<SubjectMapping>, StoreError>>;
    /// Inserts the mapping, or overwrites `user_id` and `updated_at` of the existing one.
    fn upsert(&mut self, mapping: &SubjectMapping) -> BoxFuture<'_, Result<(), StoreError>>;
    /// Returns whether a mapping was deleted.
    fn delete(
        &mut self,
        issuer_id: &IssuerId,
        subject: &ExternalSubject,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;
    /// Mappings of one issuer ordered by subject ascending.
    fn list_by_issuer(
        &mut self,
        issuer_id: &IssuerId,
        page: &ListPage<ExternalSubject>,
    ) -> BoxFuture<'_, Result<Vec<SubjectMapping>, StoreError>>;
}

/// The stored claims of one resource owner. `Debug` shows neither claim names nor values.
#[derive(Clone, PartialEq)]
pub struct UserClaimsRecord {
    pub subject: Subject,
    pub claims: serde_json::Map<String, serde_json::Value>,
    pub updated_at: OffsetDateTime,
}

impl std::fmt::Debug for UserClaimsRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserClaimsRecord")
            .field("subject", &self.subject)
            .field("claims", &format_args!("<redacted>"))
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Does not validate the claims; the use case that writes them does.
pub trait UserClaimsRepository: Send {
    fn find(
        &mut self,
        subject: &Subject,
    ) -> BoxFuture<'_, Result<Option<UserClaimsRecord>, StoreError>>;
    /// Inserts the row, or replaces `claims` and `updated_at` of the existing one as a whole.
    fn upsert(&mut self, record: &UserClaimsRecord) -> BoxFuture<'_, Result<(), StoreError>>;
    /// `true` when a row was deleted, `false` when there was none.
    fn delete(&mut self, subject: &Subject) -> BoxFuture<'_, Result<bool, StoreError>>;
}

/// Where an assertion was presented. Part of the replay key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum AssertionKind {
    ClientAuthentication,
    AuthorizationGrant,
    /// A DPoP proof's `jti` (RFC 9449), keyed by the proof key's thumbprint.
    DpopProof,
    /// A `jti` an `ExtensionClientAuth` asked the server to record, keyed by the `client_id`.
    ExtensionClientAuthentication,
}

impl AssertionKind {
    /// The string stored in databases.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ClientAuthentication => "client_authentication",
            Self::AuthorizationGrant => "authorization_grant",
            Self::DpopProof => "dpop_proof",
            Self::ExtensionClientAuthentication => "extension_client_authentication",
        }
    }
}

/// An assertion `jti` to remember until `expires_at`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsedAssertion {
    pub kind: AssertionKind,
    /// The client ID for `ClientAuthentication`, the assertion's `iss` for
    /// `AuthorizationGrant`, the `jkt` of the proof key for `DpopProof`.
    pub issuer: String,
    /// The assertion's `jti` (1 to 255 bytes).
    pub jti: String,
    /// The assertion's `exp` plus `ASSERTION_LEEWAY`.
    pub expires_at: OffsetDateTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordOutcome {
    Recorded,
    Replayed,
}

pub trait UsedAssertionRepository: Send {
    /// Records `(kind, issuer, jti)`. Returns `Replayed` when it is already recorded,
    /// including expired records that are not purged yet. When units of work race on the
    /// same key, exactly one of them gets `Recorded`.
    fn record(
        &mut self,
        assertion: &UsedAssertion,
    ) -> BoxFuture<'_, Result<RecordOutcome, StoreError>>;
}

/// Issuer keys with certificates.
pub trait CredentialSigningKeyRepository: Send {
    /// In ascending `created_at`, `kid` order.
    fn list(&mut self) -> BoxFuture<'_, Result<Vec<CredentialSigningKey>, StoreError>>;
    fn get(
        &mut self,
        kid: &SigningKeyId,
    ) -> BoxFuture<'_, Result<Option<CredentialSigningKey>, StoreError>>;
    /// A duplicate `kid` is `Conflict`.
    fn insert(&mut self, key: &CredentialSigningKey) -> BoxFuture<'_, Result<(), StoreError>>;
    /// Replaces only the certificate. `false` if there is no such row.
    fn set_certificate(
        &mut self,
        kid: &SigningKeyId,
        certificate: &CredentialCertificate,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;
    /// `false` if there is no such row.
    fn delete(&mut self, kid: &SigningKeyId) -> BoxFuture<'_, Result<bool, StoreError>>;
}

pub trait SigningKeyRepository: Send {
    /// Takes the exclusive rotation lock, held until the unit of work ends (commit or
    /// drop). Waits until it is available; there is no timeout (the database's
    /// `statement_timeout` applies).
    fn lock_rotation(&mut self) -> BoxFuture<'_, Result<(), StoreError>>;
    /// All keys in ascending `activates_at` order, then ascending `kid`.
    fn list(&mut self) -> BoxFuture<'_, Result<Vec<ServerSigningKey>, StoreError>>;
    /// A duplicate `kid` is `Conflict`.
    fn insert(&mut self, key: &ServerSigningKey) -> BoxFuture<'_, Result<(), StoreError>>;
    /// Updates only `activates_at`, `retires_at` and `deletes_at`. A missing row is `Other`.
    fn update_schedule(&mut self, key: &ServerSigningKey) -> BoxFuture<'_, Result<(), StoreError>>;
    /// `true` when a row was deleted, `false` when there was none.
    fn delete(&mut self, kid: &SigningKeyId) -> BoxFuture<'_, Result<bool, StoreError>>;
}

pub trait ResourceServerRepository: Send {
    fn find(
        &mut self,
        uri: &ResourceUri,
    ) -> BoxFuture<'_, Result<Option<ResourceServer>, StoreError>>;
    /// Takes a row lock. Use it before `update` and `delete`.
    fn find_for_update(
        &mut self,
        uri: &ResourceUri,
    ) -> BoxFuture<'_, Result<Option<ResourceServer>, StoreError>>;
    /// The registered ones among `uris`, in ascending URI order. Empty when `uris` is empty.
    fn find_many(
        &mut self,
        uris: &[ResourceUri],
    ) -> BoxFuture<'_, Result<Vec<ResourceServer>, StoreError>>;
    /// A duplicate URI is `Conflict`.
    fn insert(&mut self, rs: &ResourceServer) -> BoxFuture<'_, Result<(), StoreError>>;
    /// A missing row is `Other`.
    fn update(&mut self, rs: &ResourceServer) -> BoxFuture<'_, Result<(), StoreError>>;
    /// `true` when a row was deleted, `false` when there was none.
    fn delete(&mut self, uri: &ResourceUri) -> BoxFuture<'_, Result<bool, StoreError>>;
    /// In ascending URI order.
    fn list(
        &mut self,
        page: &ListPage<ResourceUri>,
    ) -> BoxFuture<'_, Result<Vec<ResourceServer>, StoreError>>;
}
