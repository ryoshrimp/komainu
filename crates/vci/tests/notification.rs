#![cfg(feature = "credential-endpoint")]
//! The `notification_id` and the Notification Endpoint (design notification.md section 5).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use komainu_jose::{Secret, SigningKey};
use komainu_vci::{
    BoxFuture, CredentialConfiguration, CredentialData, CredentialDataError, CredentialDataRequest,
    CredentialDataSource, CredentialEndpoint, CredentialEndpointError, CredentialIssuance,
    CredentialIssuerMetadata, InMemoryIssuanceStore, KeySigner, NonceIssuer, NonceKey,
    Notification, NotificationError, NotificationHandler, Pending,
};
use serde_json::json;

const ISSUER: &str = "https://issuer.example";
const KEY: &str = include_str!("fixtures/es256.pem");

/// Answers the queued `Pending`s (their count), then `Ready` with a `status` claim.
struct Port(Mutex<VecDeque<()>>);

impl CredentialDataSource for Port {
    fn credential_data<'a>(
        &'a self,
        _request: &'a CredentialDataRequest<'a>,
    ) -> BoxFuture<'a, Result<CredentialIssuance, CredentialDataError>> {
        Box::pin(async move {
            if self.0.lock().unwrap().pop_front().is_some() {
                return Ok(Pending::new(Duration::from_secs(5)).into());
            }
            let data = CredentialData::new(json!({ "a": 1 }).as_object().unwrap().clone())
                .status(json!({ "x": 1 }).as_object().unwrap().clone());
            Ok(data.into())
        })
    }
}

#[derive(Default)]
struct Handler {
    seen: Mutex<Vec<Notification>>,
    fail: AtomicBool,
}

impl NotificationHandler for Handler {
    fn notify<'a>(
        &'a self,
        notification: &'a Notification,
    ) -> BoxFuture<'a, Result<(), NotificationError>> {
        Box::pin(async move {
            self.seen.lock().unwrap().push(notification.clone());
            if self.fail.load(Ordering::SeqCst) {
                return Err(NotificationError("boom".into()));
            }
            Ok(())
        })
    }
}

fn metadata(issuer: &str, notification: bool) -> CredentialIssuerMetadata {
    let mut builder = CredentialIssuerMetadata::builder(issuer)
        .credential_configuration(
            "plain",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/plain").scope("plain"),
        )
        .deferred_credential_endpoint();
    if notification {
        builder = builder.notification_endpoint();
    }
    builder.build().unwrap()
}

fn signer() -> Arc<KeySigner> {
    Arc::new(KeySigner::new(
        SigningKey::from_pkcs8_pem(&Secret::new(KEY.to_owned())).unwrap(),
    ))
}

fn nonces() -> NonceIssuer {
    NonceIssuer::new(NonceKey::from_bytes(&[9u8; 32]).unwrap())
}

#[test]
fn f2_build_checks_the_handler() {
    let handler = || Arc::new(Handler::default());
    let build = |notification: bool, with_handler: bool| {
        let mut b = CredentialEndpoint::builder(
            &metadata(ISSUER, notification),
            nonces(),
            signer(),
            Arc::new(Port(Mutex::new(VecDeque::new()))),
        )
        .issuance_store(Arc::new(InMemoryIssuanceStore::new()));
        if with_handler {
            b = b.notification_handler(handler());
        }
        b.build().err()
    };
    assert!(matches!(
        build(true, false),
        Some(CredentialEndpointError::MissingNotificationHandler)
    ));
    assert!(matches!(
        build(false, true),
        Some(CredentialEndpointError::UnusedNotificationHandler)
    ));
    assert!(build(true, true).is_none());
    assert!(build(false, false).is_none());
}
