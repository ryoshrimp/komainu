//! The port that supplies the claims of a Credential.

use komainu_resource_server::VerifiedToken;
use serde_json::{Map, Value};
use std::time::Duration;
use time::OffsetDateTime;

use crate::future::BoxFuture;
use crate::proof::VerifiedProof;

/// Supplies the claims of a Credential.
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
pub trait CredentialDataSource: Send + Sync + 'static {
    /// Called once per Credential Request, after the access token and the proofs are checked, and
    /// again on every Deferred Credential Request of a pending transaction.
    ///
    /// Answer [`CredentialIssuance::Ready`] with the claims, or [`CredentialIssuance::Pending`]
    /// when they are not available yet.
    ///
    /// # Errors
    ///
    /// [`CredentialDataError::Denied`] makes the response `400 credential_request_denied`,
    /// [`CredentialDataError::Unavailable`] `500`.
    fn credential_data<'a>(
        &'a self,
        request: &'a CredentialDataRequest<'a>,
    ) -> BoxFuture<'a, Result<CredentialIssuance, CredentialDataError>>;
}

/// What the data source answers.
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum CredentialIssuance {
    /// Issue now with these claims.
    Ready(CredentialData),
    /// Not yet: the wallet gets a `transaction_id` (needs the Deferred Credential Endpoint).
    Pending(Pending),
}

impl From<CredentialData> for CredentialIssuance {
    fn from(data: CredentialData) -> Self {
        Self::Ready(data)
    }
}

impl From<Pending> for CredentialIssuance {
    fn from(pending: Pending) -> Self {
        Self::Pending(pending)
    }
}

/// A deferred issuance.
///
/// `Debug` does not show the `reference`.
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
#[derive(Clone)]
pub struct Pending {
    pub(crate) interval: Duration,
    pub(crate) reference: Option<String>,
}

impl std::fmt::Debug for Pending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pending")
            .field("interval", &self.interval)
            .field("reference", &self.reference.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl Pending {
    /// `interval`: how long the wallet should wait before asking again. Rounded up to whole
    /// seconds, at least 1.
    pub fn new(interval: Duration) -> Self {
        Self {
            interval,
            reference: None,
        }
    }

    /// An opaque value (at most 1024 bytes) given back in
    /// [`CredentialDataRequest::reference`] on every Deferred Credential Request, for example
    /// the id of a review job.
    #[must_use]
    pub fn reference(mut self, reference: impl Into<String>) -> Self {
        self.reference = Some(reference.into());
        self
    }

    /// `interval` in whole seconds: rounded up, at least 1.
    pub(crate) fn interval_secs(&self) -> u64 {
        self.interval
            .as_secs()
            .saturating_add(u64::from(self.interval.subsec_nanos() > 0))
            .max(1)
    }
}

/// What the endpoint knows about the Credential Request when it asks for the claims.
///
/// `Debug` does not show the `reference`, and shows only the number of `proofs`.
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct CredentialDataRequest<'a> {
    /// The configuration being issued.
    pub credential_configuration_id: &'a str,
    /// `credential_identifier` of the request, when it used one.
    pub credential_identifier: Option<&'a str>,
    /// The verified access token (subject, client, scopes, authorization_details). On a
    /// Deferred Credential Request this is the token of that request, not of the first one.
    pub token: &'a VerifiedToken,
    /// `true` on a Deferred Credential Request.
    pub deferred: bool,
    /// The `reference` of the [`Pending`] that started this transaction (Deferred only).
    pub reference: Option<&'a str>,
    /// The verified proofs, in the order of the request. Empty without key binding and on a
    /// Deferred Credential Request.
    pub proofs: &'a [VerifiedProof],
}

impl std::fmt::Debug for CredentialDataRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialDataRequest")
            .field(
                "credential_configuration_id",
                &self.credential_configuration_id,
            )
            .field("credential_identifier", &self.credential_identifier)
            .field("token", &self.token)
            .field("deferred", &self.deferred)
            .field("reference", &self.reference.map(|_| "<redacted>"))
            .field("proofs", &self.proofs.len())
            .finish()
    }
}

impl<'a> CredentialDataRequest<'a> {
    /// For unit tests of an implementation.
    pub fn new(
        credential_configuration_id: &'a str,
        credential_identifier: Option<&'a str>,
        token: &'a VerifiedToken,
    ) -> Self {
        Self {
            credential_configuration_id,
            credential_identifier,
            token,
            deferred: false,
            reference: None,
            proofs: &[],
        }
    }

    /// The verified proofs of the request.
    #[must_use]
    pub fn proofs(mut self, proofs: &'a [VerifiedProof]) -> Self {
        self.proofs = proofs;
        self
    }

    /// The request of a Deferred Credential Request, with the `reference` of the transaction.
    #[must_use]
    pub fn deferred(mut self, reference: Option<&'a str>) -> Self {
        self.deferred = true;
        self.reference = reference;
        self
    }
}

/// The claims and options of the Credentials to issue. Used for every Credential of a batch.
///
/// `Debug` shows the claim names only, never their values.
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
#[derive(Clone)]
pub struct CredentialData {
    pub(crate) claims: Map<String, Value>,
    pub(crate) disclosable: Vec<String>,
    pub(crate) subject: Option<String>,
    pub(crate) expires_at: Option<OffsetDateTime>,
    pub(crate) not_before: Option<OffsetDateTime>,
    pub(crate) status: Option<Map<String, Value>>,
    /// `(name space, element identifier, value)` in the order given.
    #[cfg(feature = "mso-mdoc")]
    pub(crate) mdoc: Vec<(String, String, komainu_cose::cbor::Value)>,
}

impl std::fmt::Debug for CredentialData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = f.debug_struct("CredentialData");
        debug
            .field("claims", &self.claims.keys().collect::<Vec<_>>())
            .field("disclosable", &self.disclosable.len());
        #[cfg(feature = "mso-mdoc")]
        debug.field(
            "mdoc",
            &self
                .mdoc
                .iter()
                .map(|(ns, id, _)| format!("{ns}/{id}"))
                .collect::<Vec<_>>(),
        );
        debug.finish_non_exhaustive()
    }
}

impl CredentialData {
    /// The claims. Must not have `vct`, `vct#integrity`, `aka_vcts`, `iss`, `sub`, `iat`,
    /// `nbf`, `exp`, `cnf` or `status` at the top level (the endpoint or the setters below set
    /// them); a Credential with one of them fails with `500`.
    pub fn new(claims: Map<String, Value>) -> Self {
        Self {
            claims,
            disclosable: Vec::new(),
            subject: None,
            expires_at: None,
            not_before: None,
            status: None,
            #[cfg(feature = "mso-mdoc")]
            mdoc: Vec::new(),
        }
    }

    /// Data with no JSON claims, for an `mso_mdoc` Credential built from
    /// [`mdoc_namespace`](Self::mdoc_namespace) alone.
    #[cfg(feature = "mso-mdoc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "mso-mdoc")))]
    pub fn mdoc() -> Self {
        Self::new(Map::new())
    }

    /// Adds the data elements of a name space (mdoc), in the order given. May be called more
    /// than once, also for the same name space.
    ///
    /// An `mso_mdoc` Credential needs at least one element, and a `dc+sd-jwt` Credential must
    /// have none; either mismatch makes the request fail with a 500. `Debug` shows the
    /// identifiers only.
    #[cfg(feature = "mso-mdoc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "mso-mdoc")))]
    pub fn mdoc_namespace(
        mut self,
        name_space: impl Into<String>,
        elements: impl IntoIterator<Item = (String, komainu_cose::cbor::Value)>,
    ) -> Self {
        let name_space = name_space.into();
        self.mdoc.extend(
            elements
                .into_iter()
                .map(|(id, value)| (name_space.clone(), id, value)),
        );
        self
    }

    /// Makes the claim at a JSON Pointer (RFC 6901, for example `/family_name`) selectively
    /// disclosable, as `SdJwtVcBuilder::disclosable`.
    pub fn disclosable(mut self, pointer: impl Into<String>) -> Self {
        self.disclosable.push(pointer.into());
        self
    }

    /// Sets `sub`.
    pub fn subject(mut self, sub: impl Into<String>) -> Self {
        self.subject = Some(sub.into());
        self
    }

    /// Sets `exp`. The Credential gets it moved back by the same amount as `iat`
    /// ([`IssuanceTime`](crate::IssuanceTime)), to keep the difference from `iat`.
    pub fn expires_at(mut self, at: OffsetDateTime) -> Self {
        self.expires_at = Some(at);
        self
    }

    /// Sets `nbf`. The Credential gets it moved back by the same amount as `iat`
    /// ([`IssuanceTime`](crate::IssuanceTime)), to keep the difference from `iat`.
    pub fn not_before(mut self, at: OffsetDateTime) -> Self {
        self.not_before = Some(at);
        self
    }

    /// The `status` claim as it is (for example a Token Status List reference).
    ///
    /// Setting it while the endpoint has a `status_list` makes the request fail with a 500.
    pub fn status(mut self, status: Map<String, Value>) -> Self {
        self.status = Some(status);
        self
    }
}

/// Why a [`CredentialDataSource`] gave no data.
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CredentialDataError {
    /// The issuer refuses to issue (`credential_request_denied`).
    #[error("the credential request was denied")]
    Denied,
    /// The data could not be read. `Display` is logged; it must not contain personal data.
    #[error("credential data unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}
