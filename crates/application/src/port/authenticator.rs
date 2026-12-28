use komainu_domain::{Acr, Amr, Secret, Subject};
use time::OffsetDateTime;

use super::{BoxFuture, StoreError, UnitOfWork};

#[derive(Debug)]
pub struct LoginCredentials {
    /// Raw input; the built-in authenticator normalizes it with Username::try_new.
    pub username: String,
    /// Raw input. The built-in authenticator converts it with Password::try_new;
    /// on failure it returns InvalidCredentials (still audited as login.failed).
    pub password: Secret<String>,
}

/// What an authenticating party reports about a signed-in resource owner. komainu checks
/// the values when the login is completed.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AuthenticatedUser {
    pub subject: Subject,
    /// The authentication context class reference.
    pub acr: Option<Acr>,
    /// The authentication methods: at most 10, without duplicates.
    pub amr: Vec<Amr>,
    /// When the user really authenticated. Required with `LoginMode::External`; on komainu's
    /// own screen, `None` means komainu's current time.
    pub auth_time: Option<OffsetDateTime>,
}

impl AuthenticatedUser {
    /// A user with no `acr`, no `amr` and no `auth_time`.
    pub fn new(subject: Subject) -> Self {
        Self {
            subject,
            acr: None,
            amr: Vec::new(),
            auth_time: None,
        }
    }

    /// Sets `acr`.
    pub fn with_acr(mut self, acr: Acr) -> Self {
        self.acr = Some(acr);
        self
    }

    /// Sets `amr`.
    pub fn with_amr(mut self, amr: Vec<Amr>) -> Self {
        self.amr = amr;
        self
    }

    /// Sets `auth_time`.
    pub fn with_auth_time(mut self, auth_time: OffsetDateTime) -> Self {
        self.auth_time = Some(auth_time);
        self
    }
}

#[derive(Debug)]
pub enum AuthenticationOutcome {
    Authenticated(AuthenticatedUser),
    InvalidCredentials,
    Disabled,
}

pub trait ResourceOwnerAuthenticator: Send + Sync + 'static {
    /// The uow is the caller's transaction. Implementations that do not use the store may ignore it.
    fn authenticate<'a>(
        &'a self,
        uow: &'a mut dyn UnitOfWork,
        credentials: &'a LoginCredentials,
    ) -> BoxFuture<'a, Result<AuthenticationOutcome, StoreError>>;
    /// Whether the subject may still use the server (checked on every session use).
    fn is_active<'a>(
        &'a self,
        uow: &'a mut dyn UnitOfWork,
        subject: &'a Subject,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;
}
