//! CredentialKeyService acceptance tests (mdoc-mso §5.5).

mod common;

use std::sync::Arc;

use common::block_on;
use komainu_application::{
    AuditActor, Clock, CredentialKeyConfig, CredentialKeyError, CredentialKeyService,
};
use komainu_domain::{CredentialKeyStatus, CredentialKeyUsage};
use komainu_jose::x509::X509Error;
use komainu_jose::x509::test_util::{DsOptions, DsViolation, TestCa, TestCurve};
use komainu_testkit::{FixedClock, InMemoryUnitOfWorkFactory, SequenceRandom, TestKeySealer};
use time::{Date, Duration, Month, OffsetDateTime};

const SUBJECT: &str = "CN=Test Document Signer,O=Komainu Test,C=JP";
const MDOC: CredentialKeyUsage = CredentialKeyUsage::Mdoc;

struct Env {
    store: InMemoryUnitOfWorkFactory,
    clock: FixedClock,
    service: CredentialKeyService,
}

fn start() -> OffsetDateTime {
    Date::from_calendar_date(2026, Month::January, 1)
        .unwrap()
        .midnight()
        .assume_utc()
}

fn env(config: CredentialKeyConfig) -> Env {
    let store = InMemoryUnitOfWorkFactory::new();
    let clock = FixedClock::new(start());
    let service = CredentialKeyService::new(
        Arc::new(store.clone()),
        Arc::new(TestKeySealer),
        Arc::new(clock.clone()),
        Arc::new(SequenceRandom::default()),
        config,
    );
    Env {
        store,
        clock,
        service,
    }
}

fn mdoc_env(ca: &TestCa) -> Env {
    env(CredentialKeyConfig::default().trust_anchors(MDOC, ca.trust_anchors()))
}

fn iaca() -> TestCa {
    TestCa::iaca(TestCurve::P256, start())
}

fn create(env: &Env) -> (String, String) {
    let created = block_on(env.service.create(MDOC, SUBJECT, AuditActor::Admin)).unwrap();
    (created.kid, created.csr_pem)
}

fn issued(ca: &TestCa, csr: &str, now: OffsetDateTime) -> String {
    ca.issue_csr(csr, &DsOptions::default(), now)
}

#[test]
fn create_attach_current_revoke() {
    let ca = iaca();
    let env = mdoc_env(&ca);
    let (kid, csr) = create(&env);
    assert_eq!(kid.len(), 43);
    assert!(csr.contains("CERTIFICATE REQUEST"));

    assert!(matches!(
        block_on(env.service.current(MDOC)),
        Err(CredentialKeyError::NoActiveKey(MDOC))
    ));
    let listed = block_on(env.service.list()).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].status, CredentialKeyStatus::PendingCertificate);

    let summary = block_on(env.service.attach_certificate(
        &kid,
        &issued(&ca, &csr, start()),
        AuditActor::Admin,
    ))
    .unwrap();
    assert_eq!(summary.status, CredentialKeyStatus::Active);
    assert!(summary.subject.unwrap().contains("Test Document Signer"));
    assert!(summary.issuer.unwrap().contains("Test IACA"));

    let current = block_on(env.service.current(MDOC)).unwrap();
    assert_eq!(current.key.kid().unwrap().as_inner(), &kid);
    assert_eq!(current.chain.leaf_key().thumbprint(), kid);
    let listed = block_on(env.service.list()).unwrap();
    assert_eq!(listed[0].status, CredentialKeyStatus::Active);
    assert!(listed[0].not_after.is_some());
    assert!(
        listed[0]
            .subject
            .as_deref()
            .unwrap()
            .contains("Test Document Signer")
    );
    assert!(listed[0].issuer.as_deref().unwrap().contains("Test IACA"));

    block_on(env.service.revoke(&kid, AuditActor::Admin)).unwrap();
    assert!(matches!(
        block_on(env.service.current(MDOC)),
        Err(CredentialKeyError::NoActiveKey(_))
    ));
    assert!(matches!(
        block_on(env.service.revoke(&kid, AuditActor::Admin)),
        Err(CredentialKeyError::NotFound)
    ));
    let kinds: Vec<_> = env
        .store
        .audit_events()
        .iter()
        .map(|e| e.kind.as_str())
        .collect();
    assert_eq!(
        kinds,
        [
            "credential_key.created",
            "credential_key.certificate_attached",
            "credential_key.revoked"
        ]
    );
}

#[test]
fn create_without_trust_anchors_and_with_a_bad_subject() {
    let env = env(CredentialKeyConfig::default());
    let (kid, csr) = create(&env);
    let ca = iaca();
    assert!(matches!(
        block_on(env.service.attach_certificate(
            &kid,
            &issued(&ca, &csr, start()),
            AuditActor::Admin
        )),
        Err(CredentialKeyError::TrustAnchorsNotConfigured(MDOC))
    ));
    assert!(matches!(
        block_on(env.service.create(MDOC, "not a name", AuditActor::Admin)),
        Err(CredentialKeyError::InvalidSubject(_))
    ));
    assert_eq!(block_on(env.service.list()).unwrap().len(), 1);
}

#[test]
fn certificates_that_do_not_fit_are_rejected() {
    let ca = iaca();
    let env = mdoc_env(&ca);
    let (kid, csr) = create(&env);
    let (_, other_csr) = create(&env);

    // The certificate of another key.
    assert!(matches!(
        block_on(env.service.attach_certificate(
            &kid,
            &issued(&ca, &other_csr, start()),
            AuditActor::Admin
        )),
        Err(CredentialKeyError::CertificateKeyMismatch)
    ));
    // Not a certificate.
    assert!(matches!(
        block_on(
            env.service
                .attach_certificate(&kid, "nonsense", AuditActor::Admin)
        ),
        Err(CredentialKeyError::CertificateRejected(
            X509Error::Malformed(_)
        ))
    ));
    // Unknown key.
    assert!(matches!(
        block_on(env.service.attach_certificate(
            &"A".repeat(43),
            &issued(&ca, &csr, start()),
            AuditActor::Admin
        )),
        Err(CredentialKeyError::NotFound)
    ));
    // A Document Signer of another IACA.
    let other_ca = iaca();
    assert!(matches!(
        block_on(env.service.attach_certificate(
            &kid,
            &issued(&other_ca, &csr, start()),
            AuditActor::Admin
        )),
        Err(CredentialKeyError::CertificateRejected(
            X509Error::InvalidSignature(0)
        ))
    ));
    // A violation of the Annex B profile.
    let violating = ca.issue_csr(
        &csr,
        &DsOptions {
            violation: Some(DsViolation::NoCrlDistributionPoints),
            ..DsOptions::default()
        },
        start(),
    );
    assert!(matches!(
        block_on(
            env.service
                .attach_certificate(&kid, &violating, AuditActor::Admin)
        ),
        Err(CredentialKeyError::CertificateRejected(X509Error::Profile(
            ..
        )))
    ));
    assert!(
        block_on(env.service.list())
            .unwrap()
            .iter()
            .all(|k| k.status == CredentialKeyStatus::PendingCertificate)
    );
}

#[test]
fn the_newer_certificate_is_used_from_its_not_before() {
    let ca = iaca();
    let env = mdoc_env(&ca);
    let (old, old_csr) = create(&env);
    block_on(env.service.attach_certificate(
        &old,
        &issued(&ca, &old_csr, start()),
        AuditActor::Admin,
    ))
    .unwrap();

    // Valid from `now + 10 days - 1 day`; attached in advance.
    let later = start() + Duration::days(10);
    let (new, new_csr) = create(&env);
    let summary = block_on(env.service.attach_certificate(
        &new,
        &issued(&ca, &new_csr, later),
        AuditActor::Admin,
    ))
    .unwrap();
    assert_eq!(summary.status, CredentialKeyStatus::NotYetValid);
    let kid = |env: &Env| {
        block_on(env.service.current(MDOC))
            .unwrap()
            .key
            .kid()
            .unwrap()
            .as_inner()
            .clone()
    };
    assert_eq!(kid(&env), old);
    env.clock
        .set(later - Duration::days(1) + Duration::minutes(2));
    assert_eq!(kid(&env), new);
}

#[test]
fn an_expired_certificate_is_not_selected() {
    let ca = iaca();
    let env = mdoc_env(&ca);
    let (kid, csr) = create(&env);
    block_on(
        env.service
            .attach_certificate(&kid, &issued(&ca, &csr, start()), AuditActor::Admin),
    )
    .unwrap();
    block_on(env.service.current(MDOC)).unwrap();

    // The certificate is valid for 365 days from `start - 1 day`. The cached key is dropped
    // when it expires, without waiting for the 60 seconds.
    env.clock
        .set(start() + Duration::days(364) + Duration::seconds(30));
    block_on(env.service.current(MDOC)).unwrap();
    env.clock.advance(Duration::days(2));
    assert!(matches!(
        block_on(env.service.current(MDOC)),
        Err(CredentialKeyError::NoActiveKey(MDOC))
    ));
    assert_eq!(
        block_on(env.service.list()).unwrap()[0].status,
        CredentialKeyStatus::Expired
    );
}

#[test]
fn a_key_of_another_usage_is_not_selected_and_sd_jwt_vc_uses_the_basic_profile() {
    let ca = iaca();
    let env = env(CredentialKeyConfig::default()
        .trust_anchors(MDOC, ca.trust_anchors())
        .trust_anchors(CredentialKeyUsage::SdJwtVc, ca.trust_anchors()));
    let created = block_on(env.service.create(
        CredentialKeyUsage::SdJwtVc,
        SUBJECT,
        AuditActor::Admin,
    ))
    .unwrap();
    let basic = ca.issue_csr(
        &created.csr_pem,
        &DsOptions {
            basic: true,
            ..DsOptions::default()
        },
        start(),
    );
    block_on(
        env.service
            .attach_certificate(&created.kid, &basic, AuditActor::Admin),
    )
    .unwrap();
    assert!(block_on(env.service.current(CredentialKeyUsage::SdJwtVc)).is_ok());
    assert!(matches!(
        block_on(env.service.current(MDOC)),
        Err(CredentialKeyError::NoActiveKey(MDOC))
    ));
}

#[test]
fn audit_details_hold_no_secret() {
    let ca = iaca();
    let env = mdoc_env(&ca);
    let (kid, csr) = create(&env);
    block_on(
        env.service
            .attach_certificate(&kid, &issued(&ca, &csr, start()), AuditActor::Admin),
    )
    .unwrap();
    block_on(env.service.revoke(&kid, AuditActor::Admin)).unwrap();
    let allowed = ["kid", "usage", "not_after"];
    for event in env.store.audit_events() {
        assert!(event.details.keys().all(|k| allowed.contains(k)));
        assert!(event.details.values().all(|v| !v.contains("PRIVATE KEY")));
        assert_eq!(event.actor, AuditActor::Admin);
    }
    assert_eq!(Clock::now(&env.clock), start());
}
