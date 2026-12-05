//! Errors from building and reading mdoc structures.

use komainu_cose::CoseError;
use komainu_cose::cbor::CborError;

/// Errors from building and reading mdoc structures.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MdocError {
    /// There are no data elements.
    #[error("no data elements")]
    Empty,
    /// A name space or an element identifier is empty.
    #[error("empty name space or identifier")]
    EmptyName,
    /// The same element identifier appears twice in a name space.
    #[error("duplicate data element: {0}/{1}")]
    DuplicateElement(String, String),
    /// `signed <= valid_from < valid_until` does not hold.
    #[error("validity is out of order")]
    InvalidValidity,
    /// A structure does not have the required shape.
    #[error("invalid mdoc structure: {0}")]
    Malformed(&'static str),
    /// The digest of an element is not the one in the MSO.
    #[error("digest mismatch for {0}/{1}")]
    DigestMismatch(String, u32),
    /// The `docType` of the MSO is not the expected one.
    #[error("doctype mismatch")]
    DocTypeMismatch,
    /// The operating system's random number generator failed.
    #[error("the random number generator failed")]
    Random,
    /// An error from COSE: a missing or unreadable `x5chain`, or a signature that does not verify.
    #[error(transparent)]
    Cose(#[from] CoseError),
    /// An error from CBOR.
    #[error(transparent)]
    Cbor(#[from] CborError),
}
