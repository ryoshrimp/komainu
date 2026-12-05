//! COSE algorithms.

/// A COSE algorithm (RFC 9053). Only ES256 is supported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Algorithm {
    /// ECDSA with P-256 and SHA-256, value -7 (RFC 9053 §2.1).
    Es256,
}

impl Algorithm {
    /// The COSE value (`-7`).
    pub const fn value(self) -> i64 {
        match self {
            Algorithm::Es256 => -7,
        }
    }

    /// The algorithm for a COSE value; `None` if not supported.
    pub fn from_value(value: i64) -> Option<Self> {
        match value {
            -7 => Some(Algorithm::Es256),
            _ => None,
        }
    }
}
