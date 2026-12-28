#![cfg(feature = "pg-tests")]

mod common;

use komainu_domain::AuthorizationDetails;
use std::borrow::Cow;
use std::collections::BTreeMap;

use common::*;
use komainu_adapter_postgres::{PgStoreConfig, PgUnitOfWorkFactory, connect, migrate};
use komainu_application::*;
use komainu_application::{
    ApplicationConfig, BuiltinAuthenticator, ClientAuthentication, Dependencies, RequestContext,
    TokenError, TokenRequest, TokenService,
};
use komainu_domain::*;
use sqlx::migrate::{Migration, MigrationType, Migrator};
use sqlx::{Row, SqlSafeStr};

async fn commit_with<F>(db: &TestDb, f: F)
where
    F: for<'a> FnOnce(&'a mut dyn UnitOfWork) -> BoxFuture<'a, ()>,
{
    let mut uow = db.factory.begin().await.unwrap();
    f(&mut *uow).await;
    uow.commit().await.unwrap();
}

#[tokio::test]
async fn migrate_twice_succeeds() {
    let db = start_raw().await;
    migrate(&db.pool).await.unwrap();
    migrate(&db.pool).await.unwrap();
    let config = PgStoreConfig::new(Secret::new(db.url.clone()));
    let pool = connect(&config).await.unwrap();
    migrate(&pool).await.unwrap();
    PgUnitOfWorkFactory::new(pool).ping().await.unwrap();
}

#[tokio::test]
async fn migrate_upgrades_from_0001() {
    let db = start_raw().await;
    let init = Migration::new(
        1,
        Cow::Borrowed("init"),
        MigrationType::Simple,
        include_str!("../migrations/0001_init.sql").into_sql_str(),
        false,
    );
    Migrator::with_migrations(vec![init])
        .run(&db.pool)
        .await
        .unwrap();
    migrate(&db.pool).await.unwrap();
    migrate(&db.pool).await.unwrap();
    seed_client(&db, "c1").await;
    commit_with(&db, |uow| {
        Box::pin(async move {
            let mut grant = Grant::from_record(grant_record(1, "c1"));
            uow.grants().insert(&grant).await.unwrap();
            grant.revoke(RevocationReason::ClientRequest, t(5));
            uow.grants().update(&grant).await.unwrap();
        })
    })
    .await;
}

/// The migrations up to `last`, read from the files (the checksums match `migrate`).
fn migrator_up_to(last: i64) -> Migrator {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/migrations");
    let mut migrations: Vec<Migration> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|entry| {
            let path = entry.unwrap().path();
            let (version, name) = path.file_stem()?.to_str()?.split_once('_')?;
            let version: i64 = version.parse().ok()?;
            (version <= last).then(|| {
                Migration::new(
                    version,
                    Cow::Owned(name.to_owned()),
                    MigrationType::Simple,
                    sqlx::AssertSqlSafe(std::fs::read_to_string(&path).unwrap()).into_sql_str(),
                    false,
                )
            })
        })
        .collect();
    migrations.sort_by_key(|m| m.version);
    Migrator::with_migrations(migrations)
}

#[tokio::test]
async fn migrate_0037_gives_old_sessions_their_creation_time_as_auth_time() {
    let db = start_raw().await;
    migrator_up_to(36).run(&db.pool).await.unwrap();
    sqlx::query(
        "INSERT INTO login_sessions (id, subject, created_at, expires_at) \
         VALUES ($1, 'u1', $2, $3)",
    )
    .bind(hash(1).as_bytes().as_slice())
    .bind(t(0))
    .bind(t(60))
    .execute(&db.pool)
    .await
    .unwrap();
    migrate(&db.pool).await.unwrap();
    let mut uow = db.factory.begin().await.unwrap();
    let session = uow.login_sessions().find(&hash(1)).await.unwrap().unwrap();
    assert_eq!(
        session.authentication(),
        &AuthenticationContext::try_new(t(0), None, Vec::new()).unwrap()
    );
}

#[tokio::test]
async fn migrate_0003_drops_pending_codes_and_requests() {
    let db = start_raw().await;
    let migration = |version, name: &'static str, sql: &'static str| {
        Migration::new(
            version,
            Cow::Borrowed(name),
            MigrationType::Simple,
            sql.into_sql_str(),
            false,
        )
    };
    Migrator::with_migrations(vec![
        migration(1, "init", include_str!("../migrations/0001_init.sql")),
        migration(
            2,
            "client_request_revocation",
            include_str!("../migrations/0002_client_request_revocation.sql"),
        ),
    ])
    .run(&db.pool)
    .await
    .unwrap();
    for sql in [
        "INSERT INTO clients (id, name, client_type, auth_method, redirect_uris, grant_types, \
         allowed_scopes, default_scopes, skip_consent, status, created_at, updated_at) \
         VALUES ('c1', 'n', 'public', 'none', '{}', '{}', '{}', '{}', false, 'active', now(), now())",
        "INSERT INTO grants (id, client_id, scope, origin, origin_code_hash, status, created_at) \
         VALUES ('00000000-0000-0000-0000-000000000001', 'c1', '{}', 'authorization_code', \
         decode(repeat('01', 32), 'hex'), 'active', now())",
        "INSERT INTO authorization_requests (id, client_id, redirect_uri, redirect_uri_provided, \
         scope, csrf_token_hash, status, created_at, updated_at, expires_at) \
         VALUES ('00000000-0000-0000-0000-000000000002', 'c1', 'https://a.example/cb', true, '{}', \
         decode(repeat('02', 32), 'hex'), 'pending', now(), now(), now())",
        "INSERT INTO authorization_codes (id, client_id, subject, redirect_uri, \
         redirect_uri_provided, scope, status, grant_id, redeemed_at, issued_at, expires_at) \
         VALUES (decode(repeat('03', 32), 'hex'), 'c1', 'alice', 'https://a.example/cb', true, \
         '{}', 'redeemed', '00000000-0000-0000-0000-000000000001', now(), now(), now())",
    ] {
        sqlx::query(sql).execute(&db.pool).await.unwrap();
    }
    migrate(&db.pool).await.unwrap();
    for (table, sql, expected) in [
        (
            "authorization_requests",
            "SELECT count(*) AS n FROM authorization_requests",
            0,
        ),
        (
            "authorization_codes",
            "SELECT count(*) AS n FROM authorization_codes",
            0,
        ),
        ("clients", "SELECT count(*) AS n FROM clients", 1),
        ("grants", "SELECT count(*) AS n FROM grants", 1),
    ] {
        let count: i64 = sqlx::query(sql).fetch_one(&db.pool).await.unwrap().get("n");
        assert_eq!(count, expected, "{table}");
    }
}

#[tokio::test]
async fn audit_append_is_stored() {
    let db = start().await;
    let event = AuditEvent {
        id: uuid::Uuid::from_u128(1),
        occurred_at: t(0),
        kind: AuditKind::ClientRegistered,
        outcome: AuditOutcome::Success,
        actor: AuditActor::Admin,
        request_id: "req-1".to_owned(),
        client_ip: Some("192.0.2.1".parse().unwrap()),
        client_id: None,
        subject: None,
        details: BTreeMap::from([("k", "v".to_owned())]),
    };
    let kind = event.kind.as_str();
    commit_with(&db, |uow| {
        Box::pin(async move {
            uow.audit_log().append(&event).await.unwrap();
        })
    })
    .await;
    let count: i64 = sqlx::query("SELECT count(*) AS n FROM audit_events WHERE kind = $1")
        .bind(kind)
        .fetch_one(&db.pool)
        .await
        .unwrap()
        .get("n");
    assert_eq!(count, 1);
}

#[tokio::test]
async fn corrupted_enum_value_is_other() {
    let db = start().await;
    seed_client(&db, "c1").await;
    // Bypass the CHECK constraint to simulate a corrupted row.
    sqlx::query("ALTER TABLE clients DROP CONSTRAINT clients_status_check")
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE clients SET status = 'bogus'")
        .execute(&db.pool)
        .await
        .unwrap();
    let mut uow = db.factory.begin().await.unwrap();
    assert!(matches!(
        uow.clients().find(&cid("c1")).await,
        Err(StoreError::Other(m)) if m.contains("clients.status")
    ));
}

#[tokio::test]
async fn non_object_user_claims_is_other() {
    let db = start().await;
    sqlx::query(
        "INSERT INTO user_claims (subject, claims, updated_at) VALUES ('alice', '[\"a\"]', now())",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let mut uow = db.factory.begin().await.unwrap();
    let subject = Subject::try_new("alice".to_owned()).unwrap();
    assert!(matches!(
        uow.user_claims().find(&subject).await,
        Err(StoreError::Other(m)) if m.contains("user_claims.claims")
    ));
}

#[tokio::test]
async fn corrupted_amr_value_is_other() {
    let db = start().await;
    // A space is not allowed in `amr`; no CHECK constraint covers the values.
    sqlx::query(
        "INSERT INTO login_sessions (id, subject, created_at, expires_at, auth_time, amr) \
         VALUES ($1, 'u1', $2, $3, $2, '{\"a b\"}')",
    )
    .bind(hash(1).as_bytes().as_slice())
    .bind(t(0))
    .bind(t(60))
    .execute(&db.pool)
    .await
    .unwrap();
    let mut uow = db.factory.begin().await.unwrap();
    assert!(matches!(
        uow.login_sessions().find(&hash(1)).await,
        Err(StoreError::Other(m)) if m.contains("login_sessions.amr")
    ));
}

#[tokio::test]
async fn security_profile_is_stored_read_back_and_null_is_none() {
    let db = start().await;
    seed_client(&db, "plain").await;
    let mut fapi2 = client_record("fapi2");
    fapi2.security_profile = Some(SecurityProfile::Fapi2);
    let mut uow = db.factory.begin().await.unwrap();
    uow.clients()
        .insert(&Client::from_record(fapi2))
        .await
        .unwrap();
    uow.commit().await.unwrap();

    let mut uow = db.factory.begin().await.unwrap();
    let read = |c: Option<Client>| c.unwrap().security_profile();
    assert_eq!(
        read(uow.clients().find(&cid("fapi2")).await.unwrap()),
        Some(SecurityProfile::Fapi2)
    );
    assert_eq!(read(uow.clients().find(&cid("plain")).await.unwrap()), None);
    let (null,): (bool,) =
        sqlx::query_as("SELECT security_profile IS NULL FROM clients WHERE id = 'plain'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(null);

    // The profile is rewritten by an update, and the column accepts nothing else.
    let mut client = uow.clients().find(&cid("fapi2")).await.unwrap().unwrap();
    client
        .update(
            ClientUpdate {
                security_profile: Some(None),
                ..Default::default()
            },
            time::OffsetDateTime::now_utc(),
        )
        .unwrap();
    uow.clients().update(&client).await.unwrap();
    assert_eq!(read(uow.clients().find(&cid("fapi2")).await.unwrap()), None);
    assert!(
        sqlx::query("UPDATE clients SET security_profile = 'fapi3'")
            .execute(&db.pool)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn require_signed_request_object_is_stored_and_defaults_to_false() {
    let db = start().await;
    seed_client(&db, "plain").await;
    let mut on = client_record("on");
    on.authorization.require_signed_request_object = true;
    let mut uow = db.factory.begin().await.unwrap();
    uow.clients()
        .insert(&Client::from_record(on))
        .await
        .unwrap();
    uow.commit().await.unwrap();

    let mut uow = db.factory.begin().await.unwrap();
    let read = |c: Option<Client>| c.unwrap().require_signed_request_object();
    assert!(read(uow.clients().find(&cid("on")).await.unwrap()));
    assert!(!read(uow.clients().find(&cid("plain")).await.unwrap()));

    let mut client = uow.clients().find(&cid("on")).await.unwrap().unwrap();
    client
        .update(
            ClientUpdate {
                authorization: AuthorizationUpdate {
                    require_signed_request_object: Some(false),
                    ..Default::default()
                },
                ..Default::default()
            },
            time::OffsetDateTime::now_utc(),
        )
        .unwrap();
    uow.clients().update(&client).await.unwrap();
    assert!(!read(uow.clients().find(&cid("on")).await.unwrap()));
}

#[tokio::test]
async fn response_modes_and_authorization_signed_response_alg_round_trip() {
    use komainu_domain::ResponseMode::{Jwt, Query};
    let db = start().await;
    seed_client(&db, "plain").await;
    let mut signed = client_record("signed");
    signed.authorization.response_modes = Some(vec![Query, Jwt]);
    signed.authorization.signed_response_alg = SigningAlgorithm::Rs256;
    let mut uow = db.factory.begin().await.unwrap();
    uow.clients()
        .insert(&Client::from_record(signed))
        .await
        .unwrap();
    uow.commit().await.unwrap();

    let mut uow = db.factory.begin().await.unwrap();
    let signed = uow.clients().find(&cid("signed")).await.unwrap().unwrap();
    assert_eq!(signed.response_modes(), Some(&[Query, Jwt][..]));
    assert_eq!(
        signed.authorization_signed_response_alg(),
        SigningAlgorithm::Rs256
    );
    let plain = uow.clients().find(&cid("plain")).await.unwrap().unwrap();
    assert_eq!(plain.response_modes(), None);
    assert_eq!(
        plain.authorization_signed_response_alg(),
        SigningAlgorithm::Es256
    );

    // An update rewrites both, and the columns accept nothing else.
    let mut client = signed;
    client
        .update(
            ClientUpdate {
                authorization: AuthorizationUpdate {
                    response_modes: Some(None),
                    signed_response_alg: Some(SigningAlgorithm::Es256),
                    ..Default::default()
                },
                ..Default::default()
            },
            time::OffsetDateTime::now_utc(),
        )
        .unwrap();
    uow.clients().update(&client).await.unwrap();
    let client = uow.clients().find(&cid("signed")).await.unwrap().unwrap();
    assert_eq!(client.response_modes(), None);
    assert_eq!(
        client.authorization_signed_response_alg(),
        SigningAlgorithm::Es256
    );
    for bad in [
        "UPDATE clients SET response_modes = '{fragment}'",
        "UPDATE clients SET authorization_signed_response_alg = 'none'",
    ] {
        assert!(sqlx::query(bad).execute(&db.pool).await.is_err(), "{bad}");
    }
}

#[tokio::test]
async fn a_token_bound_to_a_key_and_a_certificate_is_refused() {
    let db = start().await;
    seed_client(&db, "c1").await;
    let jkt = Jkt::parse("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs").unwrap();
    let x5t = X5tS256::of_der(b"certificate");
    let mut uow = db.factory.begin().await.unwrap();
    uow.grants()
        .insert(&Grant::from_record(grant_record(1, "c1")))
        .await
        .unwrap();
    uow.commit().await.unwrap();

    let access = |n: u8, dpop_jkt: Option<Jkt>, x5t_s256: Option<X5tS256>| {
        AccessToken::from_record(AccessTokenRecord {
            dpop_jkt,
            x5t_s256,
            id: hash(n),
            grant_id: gid(1),
            client_id: cid("c1"),
            subject: None,
            scope: scope("read"),
            audiences: Vec::new(),
            authorization_details: AuthorizationDetails::none(),
            issued_at: t(0),
            expires_at: t(3600),
            jti: None,
        })
    };
    let refresh = |n: u8, dpop_jkt: Option<Jkt>, x5t_s256: Option<X5tS256>| {
        RefreshToken::from_record(RefreshTokenRecord {
            dpop_jkt,
            x5t_s256,
            instance_jkt: None,
            id: hash(n),
            grant_id: gid(1),
            client_id: cid("c1"),
            status: RefreshTokenStatus::Active,
            issued_at: t(0),
            expires_at: t(7200),
        })
    };
    // One binding is stored.
    let mut uow = db.factory.begin().await.unwrap();
    uow.access_tokens()
        .insert(&access(1, Some(jkt.clone()), None))
        .await
        .unwrap();
    uow.access_tokens()
        .insert(&access(2, None, Some(x5t.clone())))
        .await
        .unwrap();
    uow.refresh_tokens()
        .insert(&refresh(3, None, Some(x5t.clone())))
        .await
        .unwrap();
    uow.commit().await.unwrap();

    // Both are not: the CHECK fails in each table.
    let mut uow = db.factory.begin().await.unwrap();
    assert!(
        uow.access_tokens()
            .insert(&access(4, Some(jkt.clone()), Some(x5t.clone())))
            .await
            .is_err()
    );
    drop(uow);
    let mut uow = db.factory.begin().await.unwrap();
    assert!(
        uow.refresh_tokens()
            .insert(&refresh(5, Some(jkt), Some(x5t)))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn tls_client_auth_subject_is_stored_and_defaults_to_none() {
    let db = start().await;
    seed_client(&db, "plain").await;
    let subjects = [
        ("tls_client_auth_subject_dn", "CN=app,O=Example"),
        ("tls_client_auth_san_dns", "app.example.com"),
        ("tls_client_auth_san_uri", "spiffe://example.org/app"),
        ("tls_client_auth_san_ip", "2001:db8::1"),
        ("tls_client_auth_san_email", "app@example.com"),
    ];
    let mut uow = db.factory.begin().await.unwrap();
    for (i, (member, value)) in subjects.iter().enumerate() {
        let mut record = client_record(&format!("mtls{i}"));
        record.auth_method = TokenEndpointAuthMethod::TlsClientAuth;
        record.secret_hash = None;
        record.tls_client_auth_subject = Some(TlsClientAuthSubject::new(member, value).unwrap());
        uow.clients()
            .insert(&Client::from_record(record))
            .await
            .unwrap();
    }
    uow.commit().await.unwrap();

    let mut uow = db.factory.begin().await.unwrap();
    for (i, (member, value)) in subjects.iter().enumerate() {
        let client = uow
            .clients()
            .find(&cid(&format!("mtls{i}")))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            client.tls_client_auth_subject(),
            Some(&TlsClientAuthSubject::new(member, value).unwrap())
        );
    }
    let plain = uow.clients().find(&cid("plain")).await.unwrap().unwrap();
    assert_eq!(plain.tls_client_auth_subject(), None);

    // Update: switching to private_key_jwt drops the subject.
    let mut client = uow.clients().find(&cid("mtls0")).await.unwrap().unwrap();
    client
        .update(
            ClientUpdate {
                auth_method: Some(TokenEndpointAuthMethod::PrivateKeyJwt),
                keys: Some(ClientKeys::Jwks(
                    JwksDocument::try_new("{\"keys\":[]}".to_owned()).unwrap(),
                )),
                ..Default::default()
            },
            time::OffsetDateTime::now_utc(),
        )
        .unwrap();
    uow.clients().update(&client).await.unwrap();
    let read = uow.clients().find(&cid("mtls0")).await.unwrap().unwrap();
    assert_eq!(read.tls_client_auth_subject(), None);
    uow.commit().await.unwrap();

    // The pair CHECK: a kind without a value.
    assert!(
        sqlx::query(
            "UPDATE clients SET tls_client_auth_subject_kind = 'san_dns' WHERE id = 'plain'"
        )
        .execute(&db.pool)
        .await
        .is_err()
    );
    // The kind CHECK: an unknown kind with a value.
    assert!(
        sqlx::query(
            "UPDATE clients SET tls_client_auth_subject_kind = 'bogus', \
             tls_client_auth_subject_value = 'x' WHERE id = 'plain'"
        )
        .execute(&db.pool)
        .await
        .is_err()
    );
}

fn service(db: &TestDb) -> komainu_application::TokenService {
    service_with(db, ApplicationConfig::new("https://as.example.com"))
}

fn service_with(db: &TestDb, config: ApplicationConfig) -> komainu_application::TokenService {
    TokenService::new(deps_with(db, config))
}

fn deps_with(db: &TestDb, config: ApplicationConfig) -> Dependencies {
    use std::sync::Arc;
    let hasher = Arc::new(komainu_testkit::PlainPasswordHasher);
    let clock: Arc<dyn komainu_application::Clock> = Arc::new(komainu_adapter_std::SystemClock);
    Dependencies {
        store: Arc::new(db.factory.clone()),
        clock: clock.clone(),
        client_metadata_documents: Arc::new(
            komainu_application::client_metadata::ClientMetadataDocumentResolver::new(
                None,
                clock.clone(),
            ),
        ),
        jwks: Arc::new(komainu_application::JwksResolver::new(None, clock.clone())),
        encryption_keys: Arc::new(komainu_application::EncryptionKeyResolver::new(None, clock)),
        subject_resolver: Arc::new(komainu_application::MappingTableSubjectResolver),
        user_claims: Arc::new(komainu_application::StoredUserClaims),
        authorization_details: Arc::new(
            komainu_application::ConfiguredAuthorizationDetailsPolicy::default(),
        ),
        signing_keys: None,
        extension_grants: Vec::new(),
        extension_client_auths: Vec::new(),
        credential_datasets: None,
        random: Arc::new(komainu_adapter_std::OsSecureRandom),
        password_hasher: hasher.clone(),
        authenticator: Arc::new(BuiltinAuthenticator::new(hasher)),
        config: Arc::new(config),
    }
}

fn pkce() -> PkceChallenge {
    PkceChallenge::new(
        CodeChallenge::try_new("ZtNPunH49FD35FWYhT5Tv8I7vRKQJ8uxMaL0_9eHjNA".to_owned()).unwrap(),
        CodeChallengeMethod::S256,
    )
}

fn opaque(s: &str) -> OpaqueToken {
    OpaqueToken::try_new(Secret::new(s.to_owned())).unwrap()
}

async fn seed_code_and_client(db: &TestDb) {
    let mut client = client_record("c1");
    client.secret_hash = Some(opaque("client-secret").hash());
    seed_code_and(db, client).await;
}

/// A public client with the authentication method `none` and no secret.
async fn seed_public_code_and_client(db: &TestDb) {
    let mut client = client_record("c1");
    client.client_type = ClientType::Public;
    client.auth_method = TokenEndpointAuthMethod::None;
    client.secret_hash = None;
    seed_code_and(db, client).await;
}

async fn seed_code_and(db: &TestDb, client: ClientRecord) {
    let now = time::OffsetDateTime::now_utc();
    let code = AuthorizationCodeRecord {
        authentication: None,
        dpop_jkt: None,
        issuer_state: None,
        id: opaque("the-code").hash(),
        client_id: cid("c1"),
        subject: subject("alice"),
        redirect_uri: uri("https://a.example/cb"),
        redirect_uri_provided: true,
        scope: scope("read"),
        resources: Vec::new(),
        authorization_details: AuthorizationDetails::none(),
        pkce: pkce(),
        status: AuthorizationCodeStatus::Issued,
        issued_at: now,
        expires_at: now + time::Duration::minutes(10),
    };
    commit_with(db, |uow| {
        Box::pin(async move {
            uow.clients()
                .insert(&Client::from_record(client))
                .await
                .unwrap();
            uow.authorization_codes()
                .insert(&AuthorizationCode::from_record(code))
                .await
                .unwrap();
        })
    })
    .await;
}

fn ctx() -> RequestContext {
    RequestContext {
        request_id: "r".to_owned(),
        client_ip: None,
        client_certificate: None,
    }
}

fn basic() -> ClientAuthentication {
    ClientAuthentication::Basic {
        client_id: "c1".to_owned(),
        secret: Secret::new("client-secret".to_owned()),
    }
}

/// Real `TokenService` on PostgreSQL: ten concurrent exchanges of one code yield exactly one
/// token response, the rest get `invalid_grant`, and the token tables hold one grant.
#[tokio::test]
async fn concurrent_code_exchange_issues_tokens_once() {
    let db = start().await;
    seed_code_and_client(&db).await;
    let svc = service(&db);
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let svc = svc.clone();
        tasks.push(tokio::spawn(async move {
            svc.exchange(
                &ctx(),
                basic(),
                TokenRequest {
                    grant_type: Some("authorization_code".to_owned()),
                    code: Some("the-code".to_owned()),
                    redirect_uri: Some("https://a.example/cb".to_owned()),
                    code_verifier: Some("a".repeat(43)),
                    ..TokenRequest::default()
                },
            )
            .await
        }));
    }
    let (mut ok, mut invalid) = (0, 0);
    for task in tasks {
        match task.await.unwrap() {
            Ok(_) => ok += 1,
            Err(TokenError::InvalidGrant) => invalid += 1,
            Err(other) => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!((ok, invalid), (1, 9));
    let grants: i64 = sqlx::query("SELECT count(*) AS n FROM grants")
        .fetch_one(&db.pool)
        .await
        .unwrap()
        .get("n");
    assert_eq!(grants, 1);
    let row = sqlx::query("SELECT status, revocation_reason FROM grants")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(row.get::<String, _>("status"), "revoked");
    assert_eq!(row.get::<String, _>("revocation_reason"), "code_replay");
}

/// Counts rows of `table` whose `column` equals the SHA-256 `hash`.
async fn count_hash(db: &TestDb, table: &str, column: &str, hash: &TokenHash) -> i64 {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) AS n FROM {table} WHERE {column} = $1"
    )))
    .bind(hash.as_bytes().to_vec())
    .fetch_one(&db.pool)
    .await
    .unwrap()
    .get("n")
}

/// Runs the whole flow (client registration, login, code, tokens) on PostgreSQL and checks that
/// tokens, codes, secrets and session ids are stored only as their SHA-256, that no plaintext
/// appears in any column, and that passwords are Argon2id PHC strings.
#[tokio::test]
async fn tokens_are_stored_hashed_only() {
    use std::sync::Arc;
    let db = start().await;
    let hasher = Arc::new(komainu_adapter_std::Argon2PasswordHasher::new().unwrap());
    let config =
        ApplicationConfig::new("https://as.example.com").with_scopes(vec![ScopeDefinition {
            name: ScopeToken::try_new("read".to_owned()).unwrap(),
            description: "read".to_owned(),
        }]);
    let clock: Arc<dyn komainu_application::Clock> = Arc::new(komainu_adapter_std::SystemClock);
    let deps = Dependencies {
        store: Arc::new(db.factory.clone()),
        clock: clock.clone(),
        client_metadata_documents: Arc::new(
            komainu_application::client_metadata::ClientMetadataDocumentResolver::new(
                None,
                clock.clone(),
            ),
        ),
        jwks: Arc::new(komainu_application::JwksResolver::new(None, clock.clone())),
        encryption_keys: Arc::new(komainu_application::EncryptionKeyResolver::new(None, clock)),
        subject_resolver: Arc::new(komainu_application::MappingTableSubjectResolver),
        user_claims: Arc::new(komainu_application::StoredUserClaims),
        authorization_details: Arc::new(
            komainu_application::ConfiguredAuthorizationDetailsPolicy::default(),
        ),
        signing_keys: None,
        extension_grants: Vec::new(),
        extension_client_auths: Vec::new(),
        credential_datasets: None,
        random: Arc::new(komainu_adapter_std::OsSecureRandom),
        password_hasher: hasher.clone(),
        authenticator: Arc::new(BuiltinAuthenticator::new(hasher)),
        config: Arc::new(config),
    };
    let admin = AdminService::new(deps.clone());
    let registered = admin
        .register_client(
            &ctx(),
            RegisterClient {
                client_id: None,
                authorization_details_types: Vec::new(),
                name: ClientName::try_new("App".to_owned()).unwrap(),
                client_type: ClientType::Confidential,
                auth_method: TokenEndpointAuthMethod::ClientSecretBasic,
                redirect_uris: vec![uri("https://a.example/cb")],
                grant_types: std::collections::BTreeSet::from([
                    GrantType::AuthorizationCode,
                    GrantType::RefreshToken,
                ]),
                allowed_scopes: scope("read"),
                default_scopes: scope("read"),
                skip_consent: true,
                keys: None,
                allowed_origins: Vec::new(),
                frame_ancestors: Vec::new(),
                tls_client_auth_subject: None,
                security_profile: None,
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
        )
        .await
        .unwrap();
    let client_id = registered.client.id.as_inner().to_owned();
    let client_secret = registered.secret.unwrap();
    admin
        .create_user(
            &ctx(),
            Username::try_new("bob".to_owned()).unwrap(),
            NewPassword::try_new(Secret::new("correct horse".to_owned())).unwrap(),
        )
        .await
        .unwrap();

    let authz = AuthorizationService::new(deps.clone());
    let started = authz
        .start(
            &ctx(),
            AuthorizeParams {
                response_type: Some("code".to_owned()),
                client_id: Some(client_id.clone()),
                redirect_uri: Some("https://a.example/cb".to_owned()),
                scope: Some("read".to_owned()),
                code_challenge: Some(pkce().challenge().as_inner().to_owned()),
                code_challenge_method: Some("S256".to_owned()),
                ..AuthorizeParams::default()
            },
            None,
        )
        .await
        .unwrap();
    let AuthorizeOutcome::LoginRequired { request_id } = started.outcome else {
        panic!("login expected");
    };
    let csrf = started.csrf_token.unwrap();
    let logged_in = authz
        .login(
            &ctx(),
            request_id,
            &csrf,
            LoginCredentials {
                username: "bob".to_owned(),
                password: Secret::new("correct horse".to_owned()),
            },
        )
        .await
        .unwrap();
    let session = logged_in.session_token;
    let location = match authz
        .resume(&ctx(), request_id, Some(&session))
        .await
        .unwrap()
    {
        AuthorizeOutcome::Redirect { location } => location,
        AuthorizeOutcome::ConsentRequired { .. } => match authz
            .decide(&ctx(), request_id, &csrf, Some(&session), true)
            .await
            .unwrap()
        {
            AuthorizeOutcome::Redirect { location } => location,
            other => panic!("unexpected {other:?}"),
        },
        other => panic!("unexpected {other:?}"),
    };
    let code = location
        .split(['?', '&'])
        .find_map(|p| p.strip_prefix("code="))
        .expect("code in redirect")
        .to_owned();

    let response = TokenService::new(deps)
        .exchange(
            &ctx(),
            ClientAuthentication::Basic {
                client_id: client_id.clone(),
                secret: Secret::new(client_secret.expose().to_owned()),
            },
            TokenRequest {
                grant_type: Some("authorization_code".to_owned()),
                code: Some(code.clone()),
                redirect_uri: Some("https://a.example/cb".to_owned()),
                code_verifier: Some("a".repeat(43)),
                ..TokenRequest::default()
            },
        )
        .await
        .unwrap();
    let access = response.access_token;
    let refresh = response.refresh_token.unwrap();

    // Every stored identifier is the SHA-256 of the plaintext.
    let code_hash = opaque(&code).hash();
    for (table, column, token) in [
        ("access_tokens", "id", &access.hash()),
        ("refresh_tokens", "id", &refresh.hash()),
        ("authorization_codes", "id", &code_hash),
        ("clients", "secret_hash", &client_secret.hash()),
        ("login_sessions", "id", &session.hash()),
        ("authorization_requests", "csrf_token_hash", &csrf.hash()),
    ] {
        assert_eq!(
            count_hash(&db, table, column, token).await,
            1,
            "{table}.{column}"
        );
    }

    // No plaintext in any text, bytea, array or json column of any table.
    let columns = sqlx::query(
        "SELECT table_name, column_name, udt_name FROM information_schema.columns \
         WHERE table_schema = 'public' AND table_name NOT LIKE '\\_%'",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert!(!columns.is_empty());
    let plains = [
        access.expose().to_owned(),
        refresh.expose().to_owned(),
        session.expose().to_owned(),
        client_secret.expose().to_owned(),
        csrf.expose().to_owned(),
        code,
        "correct horse".to_owned(),
    ];
    for row in &columns {
        let (table, column, udt): (String, String, String) = (
            row.get("table_name"),
            row.get("column_name"),
            row.get("udt_name"),
        );
        let predicate = if udt == "bytea" {
            format!("position(convert_to($1, 'UTF8') in \"{column}\") > 0")
        } else {
            format!("strpos(\"{column}\"::text, $1) > 0")
        };
        for plain in &plains {
            let n: i64 = sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT count(*) AS n FROM \"{table}\" WHERE {predicate}"
            )))
            .bind(plain)
            .fetch_one(&db.pool)
            .await
            .unwrap()
            .get("n");
            assert_eq!(n, 0, "plaintext found in {table}.{column}");
        }
    }

    let phc: String = sqlx::query("SELECT password_hash FROM users")
        .fetch_one(&db.pool)
        .await
        .unwrap()
        .get("password_hash");
    assert!(phc.starts_with("$argon2id$"));
}

fn public_auth() -> ClientAuthentication {
    ClientAuthentication::PublicId {
        client_id: "c1".to_owned(),
    }
}

/// Ten concurrent refreshes with one refresh token of a public client without a binding: exactly
/// one rotation succeeds, the rest get `invalid_grant` and the replay revokes the grant.
#[tokio::test]
async fn concurrent_refresh_rotates_once() {
    let db = start().await;
    seed_public_code_and_client(&db).await;
    let svc = service_with(
        &db,
        ApplicationConfig::new("https://as.example.com").with_allow_public_clients(true),
    );
    let first = svc
        .exchange(
            &ctx(),
            public_auth(),
            TokenRequest {
                grant_type: Some("authorization_code".to_owned()),
                code: Some("the-code".to_owned()),
                redirect_uri: Some("https://a.example/cb".to_owned()),
                code_verifier: Some("a".repeat(43)),
                ..TokenRequest::default()
            },
        )
        .await
        .unwrap();
    let refresh = first.refresh_token.unwrap().expose().to_owned();
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let (svc, refresh) = (svc.clone(), refresh.clone());
        tasks.push(tokio::spawn(async move {
            svc.exchange(
                &ctx(),
                public_auth(),
                TokenRequest {
                    grant_type: Some("refresh_token".to_owned()),
                    refresh_token: Some(refresh),
                    ..TokenRequest::default()
                },
            )
            .await
        }));
    }
    let (mut ok, mut invalid) = (0, 0);
    for task in tasks {
        match task.await.unwrap() {
            Ok(_) => ok += 1,
            Err(TokenError::InvalidGrant) => invalid += 1,
            Err(other) => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!((ok, invalid), (1, 9));
    // The replayed token revokes the grant; the original is rotated and one successor exists.
    let row = sqlx::query("SELECT status, revocation_reason FROM grants")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(row.get::<String, _>("status"), "revoked");
    assert_eq!(
        row.get::<String, _>("revocation_reason"),
        "refresh_token_replay"
    );
    let rows = sqlx::query("SELECT status FROM refresh_tokens ORDER BY status")
        .fetch_all(&db.pool)
        .await
        .unwrap();
    let statuses: Vec<String> = rows.iter().map(|r| r.get("status")).collect();
    assert_eq!(statuses, ["active", "rotated"]);
}

/// Ten concurrent refreshes with one refresh token of a confidential client: the token is not
/// rotated, so all of them succeed and the grant stays active.
#[tokio::test]
async fn concurrent_refresh_without_rotation_all_succeed() {
    let db = start().await;
    seed_code_and_client(&db).await;
    let svc = service(&db);
    let first = svc
        .exchange(
            &ctx(),
            basic(),
            TokenRequest {
                grant_type: Some("authorization_code".to_owned()),
                code: Some("the-code".to_owned()),
                redirect_uri: Some("https://a.example/cb".to_owned()),
                code_verifier: Some("a".repeat(43)),
                ..TokenRequest::default()
            },
        )
        .await
        .unwrap();
    let refresh = first.refresh_token.unwrap().expose().to_owned();
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let (svc, refresh) = (svc.clone(), refresh.clone());
        tasks.push(tokio::spawn(async move {
            svc.exchange(
                &ctx(),
                basic(),
                TokenRequest {
                    grant_type: Some("refresh_token".to_owned()),
                    refresh_token: Some(refresh),
                    ..TokenRequest::default()
                },
            )
            .await
        }));
    }
    for task in tasks {
        assert!(task.await.unwrap().unwrap().refresh_token.is_none());
    }
    let row = sqlx::query("SELECT status FROM grants")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(row.get::<String, _>("status"), "active");
    let rows = sqlx::query("SELECT status FROM refresh_tokens")
        .fetch_all(&db.pool)
        .await
        .unwrap();
    let statuses: Vec<String> = rows.iter().map(|r| r.get("status")).collect();
    assert_eq!(statuses, ["active"]);
}

#[tokio::test]
async fn migrate_0004_keeps_existing_clients_and_checks_keys() {
    let db = start_raw().await;
    let migration = |version, name: &'static str, sql: &'static str| {
        Migration::new(
            version,
            Cow::Borrowed(name),
            MigrationType::Simple,
            sql.into_sql_str(),
            false,
        )
    };
    Migrator::with_migrations(vec![
        migration(1, "init", include_str!("../migrations/0001_init.sql")),
        migration(
            2,
            "client_request_revocation",
            include_str!("../migrations/0002_client_request_revocation.sql"),
        ),
        migration(3, "pkce", include_str!("../migrations/0003_pkce.sql")),
    ])
    .run(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO clients (id, name, client_type, auth_method, redirect_uris, grant_types, \
         allowed_scopes, default_scopes, skip_consent, status, created_at, updated_at) \
         VALUES ('c1', 'n', 'public', 'client_secret_basic', '{}', '{}', '{}', '{}', false, \
         'active', now(), now())",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    migrate(&db.pool).await.unwrap();
    let mut uow = db.factory.begin().await.unwrap();
    let client = uow.clients().find(&cid("c1")).await.unwrap().unwrap();
    assert_eq!(
        client.to_record().auth_method,
        TokenEndpointAuthMethod::ClientSecretBasic
    );
    assert!(client.to_record().keys.is_none());
    drop(uow);

    // private_key_jwt without keys violates clients_keys_check.
    let result = sqlx::query(
        "INSERT INTO clients (id, name, client_type, auth_method, redirect_uris, grant_types, \
         allowed_scopes, default_scopes, skip_consent, status, created_at, updated_at) \
         VALUES ('c2', 'n', 'confidential', 'private_key_jwt', '{}', '{}', '{}', '{}', false, \
         'active', now(), now())",
    )
    .execute(&db.pool)
    .await;
    let error = result.unwrap_err();
    let db_error = error.as_database_error().expect("database error");
    assert_eq!(db_error.code().as_deref(), Some("23514"));
    assert_eq!(db_error.constraint(), Some("clients_keys_check"));
}

#[tokio::test]
async fn migrate_0008_defaults_introspection_allowed_to_false() {
    let db = start_raw().await;
    let migration = |version, name: &'static str, sql: &'static str| {
        Migration::new(
            version,
            Cow::Borrowed(name),
            MigrationType::Simple,
            sql.into_sql_str(),
            false,
        )
    };
    Migrator::with_migrations(vec![
        migration(1, "init", include_str!("../migrations/0001_init.sql")),
        migration(
            2,
            "client_request_revocation",
            include_str!("../migrations/0002_client_request_revocation.sql"),
        ),
        migration(3, "pkce", include_str!("../migrations/0003_pkce.sql")),
        migration(
            4,
            "assertion",
            include_str!("../migrations/0004_assertion.sql"),
        ),
        migration(
            5,
            "signing_keys",
            include_str!("../migrations/0005_signing_keys.sql"),
        ),
        migration(
            6,
            "client_allowed_origins",
            include_str!("../migrations/0006_client_allowed_origins.sql"),
        ),
        migration(
            7,
            "client_access_token_format",
            include_str!("../migrations/0007_client_access_token_format.sql"),
        ),
    ])
    .run(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO clients (id, name, client_type, auth_method, redirect_uris, grant_types, \
         allowed_scopes, default_scopes, skip_consent, status, created_at, updated_at) \
         VALUES ('c1', 'n', 'confidential', 'client_secret_basic', '{}', '{}', '{}', '{}', false, \
         'active', now(), now())",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    migrate(&db.pool).await.unwrap();
    let mut uow = db.factory.begin().await.unwrap();
    let client = uow.clients().find(&cid("c1")).await.unwrap().unwrap();
    assert!(!client.introspection_allowed());
}

#[tokio::test]
async fn migrate_0009_defaults_introspection_signed_response_alg_to_rs256() {
    let db = start_raw().await;
    let migration = |version, name: &'static str, sql: &'static str| {
        Migration::new(
            version,
            Cow::Borrowed(name),
            MigrationType::Simple,
            sql.into_sql_str(),
            false,
        )
    };
    Migrator::with_migrations(vec![
        migration(1, "init", include_str!("../migrations/0001_init.sql")),
        migration(
            2,
            "client_request_revocation",
            include_str!("../migrations/0002_client_request_revocation.sql"),
        ),
        migration(3, "pkce", include_str!("../migrations/0003_pkce.sql")),
        migration(
            4,
            "assertion",
            include_str!("../migrations/0004_assertion.sql"),
        ),
        migration(
            5,
            "signing_keys",
            include_str!("../migrations/0005_signing_keys.sql"),
        ),
        migration(
            6,
            "client_allowed_origins",
            include_str!("../migrations/0006_client_allowed_origins.sql"),
        ),
        migration(
            7,
            "client_access_token_format",
            include_str!("../migrations/0007_client_access_token_format.sql"),
        ),
        migration(
            8,
            "client_introspection",
            include_str!("../migrations/0008_client_introspection.sql"),
        ),
    ])
    .run(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO clients (id, name, client_type, auth_method, redirect_uris, grant_types, \
         allowed_scopes, default_scopes, skip_consent, status, created_at, updated_at) \
         VALUES ('c1', 'n', 'confidential', 'client_secret_basic', '{}', '{}', '{}', '{}', false, \
         'active', now(), now())",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    migrate(&db.pool).await.unwrap();
    let mut uow = db.factory.begin().await.unwrap();
    let client = uow.clients().find(&cid("c1")).await.unwrap().unwrap();
    assert_eq!(
        client.introspection_signed_response_alg(),
        SigningAlgorithm::Rs256
    );
}

#[tokio::test]
async fn migrate_0010_backfills_grant_resources_from_client_audiences() {
    let db = start_raw().await;
    let migration = |version, name: &'static str, sql: &'static str| {
        Migration::new(
            version,
            Cow::Borrowed(name),
            MigrationType::Simple,
            sql.into_sql_str(),
            false,
        )
    };
    Migrator::with_migrations(vec![
        migration(1, "init", include_str!("../migrations/0001_init.sql")),
        migration(
            2,
            "client_request_revocation",
            include_str!("../migrations/0002_client_request_revocation.sql"),
        ),
        migration(3, "pkce", include_str!("../migrations/0003_pkce.sql")),
        migration(
            4,
            "assertion",
            include_str!("../migrations/0004_assertion.sql"),
        ),
        migration(
            5,
            "signing_keys",
            include_str!("../migrations/0005_signing_keys.sql"),
        ),
        migration(
            6,
            "client_allowed_origins",
            include_str!("../migrations/0006_client_allowed_origins.sql"),
        ),
        migration(
            7,
            "client_access_token_format",
            include_str!("../migrations/0007_client_access_token_format.sql"),
        ),
        migration(
            8,
            "client_introspection",
            include_str!("../migrations/0008_client_introspection.sql"),
        ),
        migration(
            9,
            "client_introspection_signed_response_alg",
            include_str!("../migrations/0009_client_introspection_signed_response_alg.sql"),
        ),
    ])
    .run(&db.pool)
    .await
    .unwrap();
    let challenge = "A".repeat(43);
    let statements = [
        "INSERT INTO clients (id, name, client_type, auth_method, redirect_uris, grant_types, \
         allowed_scopes, default_scopes, skip_consent, status, created_at, updated_at, \
         access_token_audiences) \
         VALUES ('c1', 'n', 'confidential', 'client_secret_basic', '{}', '{}', '{}', '{}', false, \
         'active', now(), now(), '{https://a.example,https://b.example}')"
            .to_owned(),
        "INSERT INTO grants (id, client_id, scope, origin, status, created_at) VALUES \
         ('00000000-0000-0000-0000-000000000001', 'c1', '{read}', 'client_credentials', \
         'active', now())"
            .to_owned(),
        format!(
            "INSERT INTO authorization_codes (id, client_id, subject, redirect_uri, \
             redirect_uri_provided, scope, status, issued_at, expires_at, code_challenge, \
             code_challenge_method) \
             VALUES (decode(repeat('01', 32), 'hex'), 'c1', 'alice', 'https://a.example/cb', true, \
             '{{read}}', 'issued', now(), now(), '{challenge}', 'S256')"
        ),
        format!(
            "INSERT INTO authorization_requests (id, client_id, redirect_uri, \
             redirect_uri_provided, scope, csrf_token_hash, status, created_at, updated_at, \
             expires_at, code_challenge, code_challenge_method) \
             VALUES ('00000000-0000-0000-0000-000000000002', 'c1', 'https://a.example/cb', true, \
             '{{read}}', decode(repeat('02', 32), 'hex'), 'pending', now(), now(), now(), \
             '{challenge}', 'S256')"
        ),
        "INSERT INTO consents (subject, client_id, scope, created_at, updated_at) VALUES \
         ('alice', 'c1', '{read}', now(), now())"
            .to_owned(),
        "INSERT INTO access_tokens (id, grant_id, client_id, scope, issued_at, expires_at) VALUES \
         (decode(repeat('03', 32), 'hex'), '00000000-0000-0000-0000-000000000001', 'c1', \
         '{read}', now(), now())"
            .to_owned(),
    ];
    for statement in statements {
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(&db.pool)
            .await
            .unwrap();
    }
    migrate(&db.pool).await.unwrap();
    let audiences = vec![
        "https://a.example".to_owned(),
        "https://b.example".to_owned(),
    ];
    for (table, column) in [
        ("grants", "resources"),
        ("authorization_codes", "resources"),
        ("authorization_requests", "resources"),
    ] {
        let values: Vec<String> =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {column} FROM {table}")))
                .fetch_one(&db.pool)
                .await
                .unwrap();
        assert_eq!(values, audiences, "{table}.{column}");
    }
    for (table, column) in [
        ("consents", "resources"),
        ("access_tokens", "audiences"),
        ("clients", "introspection_resources"),
    ] {
        let values: Vec<String> =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {column} FROM {table}")))
                .fetch_one(&db.pool)
                .await
                .unwrap();
        assert!(values.is_empty(), "{table}.{column}");
    }
}

#[tokio::test]
async fn concurrent_used_assertion_record_has_one_winner() {
    let db = start().await;
    let assertion = UsedAssertion {
        kind: AssertionKind::AuthorizationGrant,
        issuer: "https://idp.example.com".to_owned(),
        jti: "j1".to_owned(),
        expires_at: t(100),
    };
    let mut first = db.factory.begin().await.unwrap();
    let mut second = db.factory.begin().await.unwrap();
    assert_eq!(
        first.used_assertions().record(&assertion).await.unwrap(),
        RecordOutcome::Recorded
    );
    // The second insert waits for the first unit of work to finish.
    let racing = tokio::spawn(async move {
        let outcome = second.used_assertions().record(&assertion).await.unwrap();
        second.commit().await.unwrap();
        outcome
    });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    first.commit().await.unwrap();
    assert_eq!(racing.await.unwrap(), RecordOutcome::Replayed);
}

struct OfferDatasets;

impl CredentialDatasets for OfferDatasets {
    fn credential_configuration_ids(&self) -> Vec<String> {
        vec!["identity_sd_jwt".to_owned()]
    }

    fn credential_identifiers<'a>(
        &'a self,
        _request: CredentialDatasetRequest<'a>,
    ) -> BoxFuture<'a, Result<Vec<String>, CredentialDatasetError>> {
        Box::pin(async { Ok(vec!["ds-1".to_owned()]) })
    }

    fn accept_issuer_state<'a>(
        &'a self,
        _request: IssuerStateRequest<'a>,
    ) -> BoxFuture<'a, Result<bool, CredentialDatasetError>> {
        Box::pin(async { Ok(true) })
    }
}

/// A token service and a pre-authorization service on PostgreSQL, and a client that may
/// redeem pre-authorized codes.
async fn offer_services(db: &TestDb) -> (TokenService, PreAuthorizationService) {
    use std::sync::Arc;
    let mut client = client_record("c1");
    client.secret_hash = Some(opaque("client-secret").hash());
    client.grant_types = [GrantType::AuthorizationCode, GrantType::PreAuthorizedCode].into();
    client.authorization_details_types =
        vec![AuthorizationDetailType::try_new("openid_credential").unwrap()];
    commit_with(db, |uow| {
        Box::pin(async move {
            uow.clients()
                .insert(&Client::from_record(client))
                .await
                .unwrap();
        })
    })
    .await;
    let hasher = Arc::new(komainu_testkit::PlainPasswordHasher);
    let clock: Arc<dyn komainu_application::Clock> = Arc::new(komainu_adapter_std::SystemClock);
    let deps = Dependencies {
        store: Arc::new(db.factory.clone()),
        clock: clock.clone(),
        client_metadata_documents: Arc::new(
            komainu_application::client_metadata::ClientMetadataDocumentResolver::new(
                None,
                clock.clone(),
            ),
        ),
        jwks: Arc::new(komainu_application::JwksResolver::new(None, clock.clone())),
        encryption_keys: Arc::new(komainu_application::EncryptionKeyResolver::new(None, clock)),
        subject_resolver: Arc::new(komainu_application::MappingTableSubjectResolver),
        user_claims: Arc::new(komainu_application::StoredUserClaims),
        authorization_details: Arc::new(
            komainu_application::ConfiguredAuthorizationDetailsPolicy::default(),
        ),
        signing_keys: None,
        extension_grants: Vec::new(),
        extension_client_auths: Vec::new(),
        credential_datasets: Some(Arc::new(OfferDatasets)),
        random: Arc::new(komainu_adapter_std::OsSecureRandom),
        password_hasher: hasher.clone(),
        authenticator: Arc::new(BuiltinAuthenticator::new(hasher)),
        config: Arc::new(ApplicationConfig::new("https://as.example.com")),
    };
    (
        TokenService::new(deps.clone()),
        PreAuthorizationService::new(deps),
    )
}

fn offer_request(code: &str, tx_code: Option<&str>) -> TokenRequest {
    TokenRequest {
        grant_type: Some("urn:ietf:params:oauth:grant-type:pre-authorized_code".to_owned()),
        pre_authorized_code: Some(code.to_owned()),
        tx_code: tx_code.map(str::to_owned),
        ..TokenRequest::default()
    }
}

/// N-4: two concurrent redemptions of one code. Exactly one issues tokens; the other is a
/// replay (`invalid_grant`) that revokes the grant.
#[tokio::test]
async fn concurrent_pre_authorized_code_redemption_issues_tokens_once() {
    let db = start().await;
    let (token, pre) = offer_services(&db).await;
    let issued = pre
        .issue(
            &ctx(),
            PreAuthorizedCodeRequest::new(subject("alice"), vec!["identity_sd_jwt".to_owned()]),
        )
        .await
        .unwrap();
    let code = issued.code.expose_secret_ref().clone();
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let (token, code) = (token.clone(), code.clone());
        tasks.push(tokio::spawn(async move {
            token
                .exchange(&ctx(), basic(), offer_request(&code, None))
                .await
        }));
    }
    let (mut ok, mut invalid) = (0, 0);
    for task in tasks {
        match task.await.unwrap() {
            Ok(_) => ok += 1,
            Err(TokenError::InvalidGrant) => invalid += 1,
            Err(other) => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!((ok, invalid), (1, 1));
    let row = sqlx::query("SELECT status, revocation_reason FROM grants")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(row.get::<String, _>("status"), "revoked");
    assert_eq!(row.get::<String, _>("revocation_reason"), "code_replay");
    let status: String = sqlx::query("SELECT status FROM pre_authorized_codes")
        .fetch_one(&db.pool)
        .await
        .unwrap()
        .get("status");
    assert_eq!(status, "redeemed");
}

/// N-3: ten concurrent wrong `tx_code` attempts. Failures are counted exactly (no lost
/// updates), the code locks after five, and the right `tx_code` no longer works.
#[tokio::test]
async fn concurrent_wrong_tx_codes_lock_the_code() {
    let db = start().await;
    let (token, pre) = offer_services(&db).await;
    let issued = pre
        .issue(
            &ctx(),
            PreAuthorizedCodeRequest::new(subject("alice"), vec!["identity_sd_jwt".to_owned()])
                .with_tx_code(TxCodeSpec::numeric(6)),
        )
        .await
        .unwrap();
    let code = issued.code.expose_secret_ref().clone();
    let right = issued.tx_code.as_ref().unwrap().expose_secret_ref().clone();
    let wrong = if right == "000000" {
        "000001"
    } else {
        "000000"
    };
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let (token, code) = (token.clone(), code.clone());
        tasks.push(tokio::spawn(async move {
            token
                .exchange(&ctx(), basic(), offer_request(&code, Some(wrong)))
                .await
        }));
    }
    for task in tasks {
        assert!(matches!(task.await.unwrap(), Err(TokenError::InvalidGrant)));
    }
    let row = sqlx::query("SELECT status, tx_code_failures FROM pre_authorized_codes")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(row.get::<String, _>("status"), "locked");
    assert_eq!(row.get::<i16, _>("tx_code_failures"), 5);
    assert!(matches!(
        token
            .exchange(&ctx(), basic(), offer_request(&code, Some(&right)))
            .await,
        Err(TokenError::InvalidGrant)
    ));
    let grants: i64 = sqlx::query("SELECT count(*) AS n FROM grants")
        .fetch_one(&db.pool)
        .await
        .unwrap()
        .get("n");
    assert_eq!(grants, 0);
}

/// N-3: a second unit of work that locks the same user's attempts waits for the first, even
/// when there is no row yet.
#[tokio::test]
async fn user_code_attempt_locks_are_serialized() {
    let db = start().await;
    let alice = subject("alice");
    // The first round has no row, the second has the row committed by the first.
    for failures in [1, 2] {
        let mut first = db.factory.begin().await.unwrap();
        let mut attempts = first.user_code_attempts().lock(&alice, t(0)).await.unwrap();
        let factory = db.factory.clone();
        let user = alice.clone();
        let mut second = tokio::spawn(async move {
            let mut uow = factory.begin().await.unwrap();
            uow.user_code_attempts().lock(&user, t(0)).await.unwrap()
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(500), &mut second)
                .await
                .is_err(),
            "the second lock did not wait"
        );
        attempts.record_failure(t(0));
        first.user_code_attempts().update(&attempts).await.unwrap();
        first.commit().await.unwrap();
        assert_eq!(second.await.unwrap().failures, failures);
    }
}

/// The device flow on PostgreSQL: a client `c1` allowed to use `device_code` and a signed-in
/// user.
async fn device_services(db: &TestDb) -> (TokenService, DeviceAuthorizationService, OpaqueToken) {
    let mut client = client_record("c1");
    client.secret_hash = Some(opaque("client-secret").hash());
    client.grant_types = [GrantType::DeviceCode].into();
    client.redirect_uris = Vec::new();
    commit_with(db, |uow| {
        Box::pin(async move {
            uow.clients()
                .insert(&Client::from_record(client))
                .await
                .unwrap();
        })
    })
    .await;
    let mut config = ApplicationConfig::new("https://as.example.com");
    config.device_authorization = Some(DeviceAuthorizationConfig::new());
    let deps = deps_with(db, config);
    let password = "correct horse";
    AdminService::new(deps.clone())
        .create_user(
            &ctx(),
            Username::try_new("alice".to_owned()).unwrap(),
            NewPassword::try_new(Secret::new(password.to_owned())).unwrap(),
        )
        .await
        .unwrap();
    let token = TokenService::new(deps.clone());
    let service = DeviceAuthorizationService::new(AuthorizationService::new(deps), token.clone());
    let session = service
        .login(
            &ctx(),
            LoginCredentials {
                username: "alice".to_owned(),
                password: Secret::new(password.to_owned()),
            },
        )
        .await
        .unwrap()
        .session_token;
    (token, service, session)
}

/// N-3: ten concurrent exchanges of one approved `device_code` issue tokens once.
#[tokio::test]
async fn concurrent_device_code_exchange_issues_tokens_once() {
    let db = start().await;
    let (token, service, session) = device_services(&db).await;
    let response = service
        .authorize(&ctx(), basic(), DeviceAuthorizationRequest::default())
        .await
        .unwrap();
    service
        .verify(&ctx(), Some(&session), &response.user_code)
        .await
        .unwrap();
    service
        .decide(&ctx(), Some(&session), &response.user_code, true)
        .await
        .unwrap();
    let device_code = response.device_code.expose().to_owned();
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let (token, device_code) = (token.clone(), device_code.clone());
        tasks.push(tokio::spawn(async move {
            let request = TokenRequest {
                grant_type: Some(GrantType::DeviceCode.as_str().to_owned()),
                device_code: Some(device_code),
                ..TokenRequest::default()
            };
            token.exchange(&ctx(), basic(), request).await
        }));
    }
    let (mut ok, mut invalid) = (0, 0);
    for task in tasks {
        match task.await.unwrap() {
            Ok(_) => ok += 1,
            Err(TokenError::InvalidGrant) => invalid += 1,
            Err(other) => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!((ok, invalid), (1, 9));
    let grants: i64 = sqlx::query("SELECT count(*) AS n FROM grants")
        .fetch_one(&db.pool)
        .await
        .unwrap()
        .get("n");
    assert_eq!(grants, 1);
}

/// N-3: ten concurrent wrong codes of one user are all serialized: five are counted, and the
/// rest get `TooManyAttempts` without an error.
#[tokio::test]
async fn concurrent_wrong_user_codes_are_all_counted() {
    let db = start().await;
    let (_, service, session) = device_services(&db).await;
    let session = std::sync::Arc::new(session);
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let (service, session) = (service.clone(), session.clone());
        tasks.push(tokio::spawn(async move {
            service.verify(&ctx(), Some(&session), "BBBB-BBBB").await
        }));
    }
    let (mut invalid, mut locked) = (0, 0);
    for task in tasks {
        match task.await.unwrap() {
            Err(DeviceVerificationError::InvalidCode) => invalid += 1,
            Err(DeviceVerificationError::TooManyAttempts { .. }) => locked += 1,
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!((invalid, locked), (5, 5));
    let failures: i16 = sqlx::query("SELECT failures FROM user_code_attempts")
        .fetch_one(&db.pool)
        .await
        .unwrap()
        .get("failures");
    assert_eq!(failures, 5);
}
