use komainu_jose::x509::TrustAnchors;
use serde_json::Value;
use time::OffsetDateTime;

use super::BoxFuture;

/// Where an attestation's status is listed: `status.status_list.{idx, uri}`
/// (draft-ietf-oauth-status-list). `uri` always starts with `https://`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusListReference {
    idx: u32,
    uri: String,
}

impl StatusListReference {
    /// `None` unless `uri` starts with `https://`.
    pub fn new(idx: u32, uri: impl Into<String>) -> Option<Self> {
        let uri = uri.into();
        uri.starts_with("https://").then_some(Self { idx, uri })
    }

    /// Reads `status.status_list.{idx, uri}` of a `status` claim. `None` when malformed.
    pub fn from_claim(status: &Value) -> Option<Self> {
        let list = status.get("status_list")?;
        let idx = u32::try_from(list.get("idx")?.as_u64()?).ok()?;
        Self::new(idx, list.get("uri")?.as_str()?)
    }

    /// The index in the list.
    pub fn idx(&self) -> u32 {
        self.idx
    }

    /// The URI of the list.
    pub fn uri(&self) -> &str {
        &self.uri
    }
}

/// What the list says about the attestation. (Not `AttestationStatus`:
/// `komainu_vci::AttestationStatus` is a status reference of a key attestation.)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestationStatusOutcome {
    /// Status `VALID` (0).
    Valid,
    /// Any other status.
    NotValid,
}

/// Why no status was found.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AttestationStatusError {
    /// The index is outside the list.
    #[error("status index out of range")]
    IndexOutOfRange,
    /// The list could not be fetched or was rejected. The implementation logs the cause.
    #[error("status list unavailable")]
    Unavailable,
}

/// Checks the status of a Client Attestation. Implemented by
/// `komainu_adapter_reqwest::StatusListAttestationCheck`.
pub trait AttestationStatusCheck: Send + Sync + 'static {
    /// Looks `reference` up in a list signed by a certificate chaining to `anchors`, as of `now`.
    /// `client_id` is the key of any cache (a list is trusted per client).
    fn check<'a>(
        &'a self,
        client_id: &'a str,
        reference: &'a StatusListReference,
        anchors: &'a TrustAnchors,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<AttestationStatusOutcome, AttestationStatusError>>;
}
