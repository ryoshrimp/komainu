//! The port that supplies the claims of a Credential.

use komainu_resource_server::{BoxFuture, VerifiedToken};
use serde_json::{Map, Value};
use time::OffsetDateTime;

/// Supplies the claims of a Credential.
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
pub trait CredentialDataSource: Send + Sync + 'static {
    /// Called once per Credential Request, after the access token and the proofs are checked.
    ///
    /// # Errors
    ///
    /// [`CredentialDataError::Denied`] makes the response `400 credential_request_denied`,
    /// [`CredentialDataError::Unavailable`] `500`.
    fn credential_data<'a>(
        &'a self,
        request: &'a CredentialDataRequest<'a>,
    ) -> BoxFuture<'a, Result<CredentialData, CredentialDataError>>;
}

/// What the endpoint knows about the Credential Request when it asks for the claims.
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct CredentialDataRequest<'a> {
    /// The configuration being issued.
    pub credential_configuration_id: &'a str,
    /// `credential_identifier` of the request, when it used one.
    pub credential_identifier: Option<&'a str>,
    /// The verified access token (subject, client, scopes, authorization_details).
    pub token: &'a VerifiedToken,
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
        }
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
}

impl std::fmt::Debug for CredentialData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialData")
            .field("claims", &self.claims.keys().collect::<Vec<_>>())
            .field("disclosable", &self.disclosable.len())
            .finish_non_exhaustive()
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
        }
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

    /// Sets `exp`.
    pub fn expires_at(mut self, at: OffsetDateTime) -> Self {
        self.expires_at = Some(at);
        self
    }

    /// Sets `nbf`.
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
