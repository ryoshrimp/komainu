//! The result of verifying a signature.

use time::OffsetDateTime;

use super::component::ComponentId;

/// A signature that was verified.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifiedSignature {
    /// The label in `Signature-Input` and `Signature`.
    pub label: String,
    /// The covered components, in the order of the signature.
    pub components: Vec<ComponentId>,
    /// `created`.
    pub created: OffsetDateTime,
    /// `expires`, if present.
    pub expires: Option<OffsetDateTime>,
    /// `keyid`, if present.
    pub keyid: Option<String>,
    /// `tag`, if present.
    pub tag: Option<String>,
    /// `nonce`, if present.
    pub nonce: Option<String>,
}
