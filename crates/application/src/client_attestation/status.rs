//! Checking the `status` claim of an attestation against a Token Status List
//! (draft-ietf-oauth-status-list). See `docs/design/changes/wallet-attestation/status-check.md`.
//! The fetching, verifying and caching is `komainu_status_list::StatusListChecker`; this maps
//! its result to the client authentication outcome and logs.

use std::sync::Arc;
use std::time::Duration;

use komainu_jose::x509::TrustAnchors;
use komainu_status_list::{CheckError, Status, StatusListRef};
use serde_json::Value;

use crate::port::{Clock, StatusListFetcher};
use crate::token::ClientAuthRejection;

/// What the list says about an index.
pub(crate) enum CheckOutcome {
    Valid,
    NotValid,
}

/// Checks attestations against Status Lists, keyed by client.
pub(crate) struct StatusListChecker {
    inner: komainu_status_list::StatusListChecker,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for StatusListChecker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}

/// `status.status_list.{idx, uri}` of an attestation. `None` when malformed.
pub(crate) fn parse_status(status: &Value) -> Option<StatusListRef> {
    StatusListRef::from_claim(status)
}

impl StatusListChecker {
    pub(crate) fn new(
        fetcher: Arc<dyn StatusListFetcher>,
        clock: Arc<dyn Clock>,
        max_cache: Duration,
    ) -> Self {
        Self {
            inner: komainu_status_list::StatusListChecker::new(fetcher, max_cache),
            clock,
        }
    }

    pub(crate) async fn check(
        &self,
        client_id: &str,
        reference: &StatusListRef,
        anchors: &TrustAnchors,
    ) -> Result<CheckOutcome, ClientAuthRejection> {
        match self
            .inner
            .check(client_id, reference, anchors, self.clock.now())
            .await
        {
            Ok(Status::VALID) => Ok(CheckOutcome::Valid),
            Ok(_) => Ok(CheckOutcome::NotValid),
            Err(CheckError::IndexOutOfRange) => Err(ClientAuthRejection::Invalid {
                reason: "attestation_status",
            }),
            // Fail closed: any failure to get a verified list is `status_list_unavailable`.
            Err(error) => {
                let uri = reference.uri();
                match &error {
                    CheckError::Token(why) => {
                        tracing::warn!(uri, why, "status list token rejected");
                    }
                    CheckError::Fetch(e) => {
                        tracing::warn!(uri, error = %e, "status list fetch failed");
                    }
                    _ => tracing::warn!(uri, %error, "status list check failed"),
                }
                Err(ClientAuthRejection::Unavailable {
                    reason: "status_list_unavailable",
                })
            }
        }
    }
}
