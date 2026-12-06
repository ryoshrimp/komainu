#![cfg(feature = "pg-tests")]

mod common;

use std::sync::Arc;

use komainu_adapter_std::OsSecureRandom;
use komainu_application::{
    AuditActor, CredentialKeyConfig, CredentialKeyError, CredentialKeyService,
};
use komainu_domain::{CredentialKeyStatus, CredentialKeyUsage};
use komainu_jose::x509::test_util::{DsOptions, TestCa, TestCurve};
use komainu_testkit::{FixedClock, TestKeySealer};
use time::{Date, Month};

/// create, attach, current and revoke through PostgreSQL.
#[tokio::test]
async fn create_attach_current_revoke() {
    let db = common::start().await;
    let now = Date::from_calendar_date(2026, Month::January, 1)
        .unwrap()
        .midnight()
        .assume_utc();
    let ca = TestCa::iaca(TestCurve::P256, now);
    let usage = CredentialKeyUsage::Mdoc;
    let service = CredentialKeyService::new(
        Arc::new(db.factory.clone()),
        Arc::new(TestKeySealer),
        Arc::new(FixedClock::new(now)),
        Arc::new(OsSecureRandom),
        CredentialKeyConfig::default().trust_anchors(usage, ca.trust_anchors()),
    );

    let created = service
        .create(usage, "CN=Test Document Signer,C=JP", AuditActor::Admin)
        .await
        .unwrap();
    assert!(matches!(
        service.current(usage).await,
        Err(CredentialKeyError::NoActiveKey(_))
    ));
    let pem = ca.issue_csr(&created.csr_pem, &DsOptions::default(), now);
    let summary = service
        .attach_certificate(&created.kid, &pem, AuditActor::Admin)
        .await
        .unwrap();
    assert_eq!(summary.status, CredentialKeyStatus::Active);

    let listed = service.list().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].not_after, summary.not_after);
    let current = service.current(usage).await.unwrap();
    assert_eq!(current.key.kid().unwrap().as_inner(), &created.kid);
    assert_eq!(current.chain.leaf_key().thumbprint(), created.kid);

    service
        .revoke(&created.kid, AuditActor::Admin)
        .await
        .unwrap();
    assert!(service.list().await.unwrap().is_empty());
    assert!(matches!(
        service.revoke(&created.kid, AuditActor::Admin).await,
        Err(CredentialKeyError::NotFound)
    ));
}

/// A `status-list` key: 0027 lets the row in, and it has a certificate like the other signing
/// usages.
#[tokio::test]
async fn status_list_key_is_stored_with_its_certificate() {
    let db = common::start().await;
    let now = Date::from_calendar_date(2026, Month::January, 1)
        .unwrap()
        .midnight()
        .assume_utc();
    let ca = TestCa::iaca(TestCurve::P256, now);
    let usage = CredentialKeyUsage::StatusList;
    let service = CredentialKeyService::new(
        Arc::new(db.factory.clone()),
        Arc::new(TestKeySealer),
        Arc::new(FixedClock::new(now)),
        Arc::new(OsSecureRandom),
        CredentialKeyConfig::default().trust_anchors(usage, ca.trust_anchors()),
    );
    let created = service
        .create(usage, "CN=Test Status List,C=JP", AuditActor::Admin)
        .await
        .unwrap();
    let stored: String =
        sqlx::query_scalar("SELECT usage FROM credential_signing_keys WHERE kid = $1")
            .bind(&created.kid)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(stored, "status-list");
    let basic = DsOptions {
        basic: true,
        ..Default::default()
    };
    let pem = ca.issue_csr(&created.csr_pem, &basic, now);
    let summary = service
        .attach_certificate(&created.kid, &pem, AuditActor::Admin)
        .await
        .unwrap();
    assert_eq!(summary.status, CredentialKeyStatus::Active);
    assert_eq!(summary.usage, usage);
    assert_eq!(
        service
            .current(usage)
            .await
            .unwrap()
            .chain
            .leaf_key()
            .thumbprint(),
        created.kid
    );
}

/// create_request_encryption_key and decryption_keys through PostgreSQL, and the CHECK that
/// keeps a certificate off a `request-encryption` row.
#[tokio::test]
async fn request_encryption_key_and_its_constraints() {
    let db = common::start().await;
    let now = Date::from_calendar_date(2026, Month::January, 1)
        .unwrap()
        .midnight()
        .assume_utc();
    let service = CredentialKeyService::new(
        Arc::new(db.factory.clone()),
        Arc::new(TestKeySealer),
        Arc::new(FixedClock::new(now)),
        Arc::new(OsSecureRandom),
        CredentialKeyConfig::default(),
    );
    let kid = service
        .create_request_encryption_key(AuditActor::Admin)
        .await
        .unwrap();
    let keys = service.decryption_keys().await.unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].kid().unwrap().as_inner(), &kid);
    let listed = service.list().await.unwrap();
    assert_eq!(listed[0].usage, CredentialKeyUsage::RequestEncryption);
    assert_eq!(listed[0].status, CredentialKeyStatus::Active);

    let update = sqlx::query(
        "UPDATE credential_signing_keys SET certificate_chain = ARRAY['\\x01'::bytea], \
         not_before = now(), not_after = now() + interval '1 day' WHERE kid = $1",
    )
    .bind(&kid)
    .execute(&db.pool)
    .await;
    let error = update.expect_err("a certificate on a request-encryption row");
    assert_eq!(
        error
            .as_database_error()
            .and_then(|e| e.constraint())
            .map(str::to_owned)
            .as_deref(),
        Some("credential_signing_keys_request_encryption_no_cert")
    );
    service.revoke(&kid, AuditActor::Admin).await.unwrap();
}
