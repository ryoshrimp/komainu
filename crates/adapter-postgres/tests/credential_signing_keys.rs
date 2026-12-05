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
