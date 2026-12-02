/// Errors from building or signing an SD-JWT. Messages name pointers and claim
/// names, never claim values or salts.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SdJwtError {
    /// The claims are not a JSON object.
    #[error("claims must be a JSON object")]
    ClaimsNotObject,
    /// A claim is named `_sd`, `...` or `_sd_alg`.
    #[error("reserved claim name {name:?} at {pointer:?}")]
    ReservedClaimName {
        /// The JSON Pointer of the offending key.
        pointer: String,
        /// The reserved name.
        name: String,
    },
    /// A holder key was given and the claims already have `cnf`.
    #[error("cnf is already in the claims and a holder key was given")]
    CnfConflict,
    /// A JSON Pointer is malformed.
    #[error("invalid JSON Pointer {pointer:?}")]
    InvalidPointer {
        /// The pointer as given.
        pointer: String,
    },
    /// The empty pointer (the whole document) was given.
    #[error("the root cannot be selectively disclosable")]
    RootPointer,
    /// A JSON Pointer points at nothing in the claims.
    #[error("nothing at JSON Pointer {pointer:?}")]
    PointerNotFound {
        /// The pointer as given.
        pointer: String,
    },
    /// The same location is given twice.
    #[error("JSON Pointer {pointer:?} is given more than once")]
    DuplicatePointer {
        /// The pointer that appeared later.
        pointer: String,
    },
    /// A claim needed for validation was made selectively disclosable. In the `vc` module the
    /// names of draft-ietf-oauth-sd-jwt-vc-28 section 2.2.2.3 (`vct`, `vct#integrity`,
    /// `aka_vcts`, `status`) count too.
    #[error("{name:?} must not be selectively disclosable (RFC 9901 section 9.7)")]
    CriticalClaim {
        /// The top-level claim name.
        name: String,
    },
    /// A claim that an `SdJwtVcBuilder` setter writes is also in the claims.
    #[error("{name:?} is set by the SD-JWT VC builder and must not be in the claims")]
    VcClaimConflict {
        /// The top-level claim name.
        name: String,
    },
    /// An SD-JWT VC claim has a value that is not allowed.
    #[error("invalid SD-JWT VC claim {name:?}")]
    InvalidVcClaim {
        /// The claim name (`vct`, `iss`, `sub`, `vct#integrity`, `aka_vcts` or `status`).
        name: &'static str,
    },
    /// The attached JWS does not have `typ: dc+sd-jwt`.
    #[error("the JWS header typ is not dc+sd-jwt")]
    TypMismatch,
    /// The lower bound of `Decoys::Between` is above the upper bound.
    #[error("decoys: min {min} is greater than max {max}")]
    InvalidDecoys {
        /// The lower bound.
        min: u8,
        /// The upper bound.
        max: u8,
    },
    /// The attached JWS does not match the payload.
    #[error("the JWS does not match the payload")]
    JwsMismatch,
    /// The OS random number generator failed.
    #[error("could not generate random bytes")]
    Random,
    /// Signing failed.
    #[error(transparent)]
    Jose(#[from] komainu_jose::JoseError),
}
