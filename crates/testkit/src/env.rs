use std::sync::Arc;

use komainu_application::client_metadata::ClientMetadataDocumentResolver;
use komainu_application::{
    ApplicationConfig, AssertionSubjectResolver, BuiltinAuthenticator,
    ConfiguredAuthorizationDetailsPolicy, Dependencies, EncryptionKeyResolver, JwksFetcher,
    JwksResolver, MappingTableSubjectResolver, MetadataDocumentFetcher, SigningConfig,
    SigningKeyService, StoredUserClaims, UserClaims,
};
use time::{Date, Month};

use crate::{
    FixedClock, InMemoryUnitOfWorkFactory, PlainPasswordHasher, SequenceRandom, TestKeySealer,
};

/// Dependencies wired with the in-memory adapters, FixedClock at 2026-01-01T00:00:00Z,
/// SequenceRandom, PlainPasswordHasher and BuiltinAuthenticator.
pub struct TestEnv {
    pub deps: Dependencies,
    pub store: InMemoryUnitOfWorkFactory,
    pub clock: FixedClock,
}

impl TestEnv {
    pub fn new(config: ApplicationConfig) -> Self {
        let store = InMemoryUnitOfWorkFactory::new();
        let start = Date::from_calendar_date(2026, Month::January, 1)
            .expect("valid date")
            .midnight()
            .assume_utc();
        let clock = FixedClock::new(start);
        let hasher = Arc::new(PlainPasswordHasher);
        let authorization_details = Arc::new(ConfiguredAuthorizationDetailsPolicy::new(
            config.authorization_details_types.clone(),
        ));
        let deps = Dependencies {
            store: Arc::new(store.clone()),
            clock: Arc::new(clock.clone()),
            random: Arc::new(SequenceRandom::default()),
            password_hasher: hasher.clone(),
            authenticator: Arc::new(BuiltinAuthenticator::new(hasher)),
            config: Arc::new(config),
            jwks: Arc::new(JwksResolver::new(None, Arc::new(clock.clone()))),
            encryption_keys: Arc::new(EncryptionKeyResolver::new(None, Arc::new(clock.clone()))),
            client_metadata_documents: Arc::new(ClientMetadataDocumentResolver::new(
                None,
                Arc::new(clock.clone()),
            )),
            subject_resolver: Arc::new(MappingTableSubjectResolver),
            authorization_details,
            signing_keys: None,
            extension_grants: Vec::new(),
            extension_client_auths: Vec::new(),
            credential_datasets: None,
            user_claims: Arc::new(StoredUserClaims),
        };
        Self { deps, store, clock }
    }

    /// Replaces the JWKS resolver with one that fetches through `fetcher`
    /// (sharing this env's clock).
    pub fn with_jwks_fetcher(mut self, fetcher: Arc<dyn JwksFetcher>) -> Self {
        self.deps.jwks = Arc::new(JwksResolver::new(
            Some(fetcher.clone()),
            Arc::new(self.clock.clone()),
        ));
        self.deps.encryption_keys = Arc::new(EncryptionKeyResolver::new(
            Some(fetcher),
            Arc::new(self.clock.clone()),
        ));
        self
    }

    /// Replaces the client metadata document resolver with one that fetches through `fetcher`
    /// (sharing this env's clock). Enable the policy in the config as well.
    pub fn with_metadata_document_fetcher(
        mut self,
        fetcher: Arc<dyn MetadataDocumentFetcher>,
    ) -> Self {
        self.deps.client_metadata_documents = Arc::new(ClientMetadataDocumentResolver::new(
            Some(fetcher),
            Arc::new(self.clock.clone()),
        ));
        self
    }

    /// Enables signing keys: sets `config.signing` and wires a `SigningKeyService` that uses
    /// [`TestKeySealer`] and this env's store, clock and random.
    pub fn with_signing(mut self, config: SigningConfig) -> Self {
        self.deps.config = Arc::new((*self.deps.config).clone().with_signing(config.clone()));
        self.deps.signing_keys = Some(Arc::new(SigningKeyService::new(
            self.deps.store.clone(),
            Arc::new(TestKeySealer),
            self.deps.clock.clone(),
            self.deps.random.clone(),
            config,
        )));
        self
    }

    /// Registers an extension grant. Build the services after this call.
    pub fn with_extension_grant(
        mut self,
        grant: Arc<dyn komainu_application::ExtensionGrant>,
    ) -> Self {
        self.deps.extension_grants.push(grant);
        self
    }

    /// Registers an extension client authentication method. Build the services after this call.
    pub fn with_extension_client_auth(
        mut self,
        method: Arc<dyn komainu_application::ExtensionClientAuth>,
    ) -> Self {
        self.deps.extension_client_auths.push(method);
        self
    }

    /// Sets `Dependencies::credential_datasets` and adds the `openid_credential` type to the
    /// `authorization_details` policy, as `KomainuBuilder::credential_datasets` does. Build the
    /// services after this call.
    pub fn with_credential_datasets(
        mut self,
        datasets: Arc<dyn komainu_application::CredentialDatasets>,
    ) -> Self {
        self.deps.authorization_details =
            Arc::new(komainu_application::CredentialDetailsPolicy::new(
                self.deps.authorization_details.clone(),
                datasets.clone(),
            ));
        self.deps.credential_datasets = Some(datasets);
        self
    }

    /// Replaces the source of user claims. Build the services after this call.
    pub fn with_user_claims(mut self, user_claims: Arc<dyn UserClaims>) -> Self {
        self.deps.user_claims = user_claims;
        self
    }

    /// Replaces the assertion subject resolver.
    pub fn with_subject_resolver(mut self, resolver: Arc<dyn AssertionSubjectResolver>) -> Self {
        self.deps.subject_resolver = resolver;
        self
    }
}

#[cfg(test)]
mod tests {
    use komainu_application::{
        AuthenticationOutcome, LoginCredentials, new_opaque_token, new_uuid_v7,
    };
    use komainu_domain::{PasswordHash, Secret, User, UserId};

    use super::*;
    use crate::test_util::block_on;

    fn credentials(name: &str, password: &str) -> LoginCredentials {
        LoginCredentials {
            username: name.to_owned(),
            password: Secret::new(password.to_owned()),
        }
    }

    fn env_with_user() -> (TestEnv, User) {
        let env = TestEnv::new(ApplicationConfig::new("https://as.example.com"));
        let user = User::create(
            UserId::new(uuid::Uuid::from_u128(7)),
            komainu_domain::Username::try_new("alice".to_owned()).unwrap(),
            PasswordHash::try_new("plain$pw".to_owned()).unwrap(),
            env.deps.clock.now(),
        );
        block_on(async {
            let mut uow = env.deps.store.begin().await.unwrap();
            uow.users().insert(&user).await.unwrap();
            uow.commit().await.unwrap();
        });
        (env, user)
    }

    #[test]
    fn wiring_uses_fixed_clock() {
        let env = TestEnv::new(ApplicationConfig::new("https://as.example.com"));
        assert_eq!(env.deps.clock.now().unix_timestamp(), 1_767_225_600);
        env.clock.advance(time::Duration::seconds(5));
        assert_eq!(env.deps.clock.now().unix_timestamp(), 1_767_225_605);
    }

    #[test]
    fn uuid_v7_and_tokens_are_well_formed_and_distinct() {
        let env = TestEnv::new(ApplicationConfig::new("https://as.example.com"));
        let (clock, random) = (env.deps.clock.as_ref(), env.deps.random.as_ref());
        let a = new_uuid_v7(clock, random);
        let b = new_uuid_v7(clock, random);
        assert_ne!(a, b);
        assert_eq!(a.get_version_num(), 7);
        let ts = a.get_timestamp().unwrap().to_unix();
        assert_eq!(ts.0, 1_767_225_600);

        let t = new_opaque_token(random);
        assert_eq!(t.expose().len(), 43);
        assert!(
            t.expose()
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        );
        assert_ne!(t.expose(), new_opaque_token(random).expose());
    }

    #[test]
    fn builtin_authenticator() {
        let (env, user) = env_with_user();
        let auth = &env.deps.authenticator;
        block_on(async {
            let mut uow = env.deps.store.begin().await.unwrap();
            let ok = auth
                .authenticate(uow.as_mut(), &credentials("Alice", "pw"))
                .await
                .unwrap();
            assert!(matches!(
                &ok,
                AuthenticationOutcome::Authenticated(authenticated)
                    if authenticated.subject == user.subject()
                        && authenticated.amr.iter().map(|a| a.as_str()).eq(["pwd"])
            ));
            for (name, pw) in [
                ("alice", "bad"),
                ("nobody", "pw"),
                ("a", "pw"),
                ("alice", ""),
                ("alice", &"x".repeat(129)[..]),
            ] {
                let out = auth
                    .authenticate(uow.as_mut(), &credentials(name, pw))
                    .await
                    .unwrap();
                assert!(
                    matches!(out, AuthenticationOutcome::InvalidCredentials),
                    "{name}/{pw}"
                );
            }
            assert!(auth.is_active(uow.as_mut(), &user.subject()).await.unwrap());
            let unknown = komainu_domain::Subject::from(UserId::new(uuid::Uuid::from_u128(8)));
            assert!(!auth.is_active(uow.as_mut(), &unknown).await.unwrap());
            let not_uuid = komainu_domain::Subject::try_new("alice".to_owned()).unwrap();
            assert!(!auth.is_active(uow.as_mut(), &not_uuid).await.unwrap());

            // Disabled: the correct password gives Disabled, and is_active is false.
            let mut disabled = uow.users().find(*user.id()).await.unwrap().unwrap();
            disabled.disable(env.deps.clock.now());
            uow.users().update(&disabled).await.unwrap();
            let out = auth
                .authenticate(uow.as_mut(), &credentials("alice", "pw"))
                .await
                .unwrap();
            assert!(matches!(out, AuthenticationOutcome::Disabled));
            let out = auth
                .authenticate(uow.as_mut(), &credentials("alice", "bad"))
                .await
                .unwrap();
            assert!(matches!(out, AuthenticationOutcome::InvalidCredentials));
            assert!(!auth.is_active(uow.as_mut(), &user.subject()).await.unwrap());
        });
    }

    /// Counts `verify_dummy` calls and delegates everything else to the plain hasher.
    struct CountingHasher {
        dummy_calls: std::sync::atomic::AtomicUsize,
    }

    impl komainu_application::PasswordHasher for CountingHasher {
        fn hash<'a>(
            &'a self,
            password: &'a komainu_domain::Password,
        ) -> komainu_application::BoxFuture<
            'a,
            Result<PasswordHash, komainu_application::PasswordHashError>,
        > {
            crate::PlainPasswordHasher.hash(password)
        }

        fn verify<'a>(
            &'a self,
            password: &'a komainu_domain::Password,
            hash: &'a PasswordHash,
        ) -> komainu_application::BoxFuture<'a, bool> {
            crate::PlainPasswordHasher.verify(password, hash)
        }

        fn verify_dummy<'a>(
            &'a self,
            _password: &'a komainu_domain::Password,
        ) -> komainu_application::BoxFuture<'a, ()> {
            self.dummy_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Box::pin(std::future::ready(()))
        }
    }

    #[test]
    fn unknown_user_runs_verify_dummy_only_when_the_password_is_valid() {
        use komainu_application::{BuiltinAuthenticator, ResourceOwnerAuthenticator};
        use std::sync::atomic::Ordering;

        let (env, _user) = env_with_user();
        let hasher = std::sync::Arc::new(CountingHasher {
            dummy_calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let auth = BuiltinAuthenticator::new(hasher.clone());
        block_on(async {
            let mut uow = env.deps.store.begin().await.unwrap();
            // Known user, wrong password: verify runs, not the dummy.
            auth.authenticate(uow.as_mut(), &credentials("alice", "bad"))
                .await
                .unwrap();
            assert_eq!(hasher.dummy_calls.load(Ordering::Relaxed), 0);
            // Unknown user and a malformed username both take the dummy path.
            auth.authenticate(uow.as_mut(), &credentials("nobody", "pw"))
                .await
                .unwrap();
            auth.authenticate(uow.as_mut(), &credentials("a", "pw"))
                .await
                .unwrap();
            assert_eq!(hasher.dummy_calls.load(Ordering::Relaxed), 2);
            // An invalid password is rejected before any hashing (design: length rule).
            auth.authenticate(uow.as_mut(), &credentials("nobody", ""))
                .await
                .unwrap();
            assert_eq!(hasher.dummy_calls.load(Ordering::Relaxed), 2);
        });
    }
}
