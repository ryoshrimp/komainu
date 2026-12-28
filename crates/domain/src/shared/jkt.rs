/// A JWK SHA-256 Thumbprint (RFC 7638): 43 characters of unpadded base64url.
///
/// Accepts the same values as `JwkThumbprint` in komainu-jose and `is_thumbprint` in
/// komainu-resource-server.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Jkt(String);

/// The value is not a canonical SHA-256 thumbprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid jkt: not a canonical 43-character base64url SHA-256 thumbprint")]
pub struct InvalidJkt;

/// 43 base64url characters that decode to 32 bytes, with the unused bits of the last character
/// set to zero (the canonical form of an unpadded SHA-256).
pub(super) fn is_canonical_sha256(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        // The last character carries 4 bits of data and 2 bits that must be zero.
        && value.ends_with(|c| "AEIMQUYcgkosw048".contains(c))
}

impl Jkt {
    /// Accepts 43 base64url characters that decode to 32 bytes, with the unused bits of the
    /// last character set to zero (the canonical form).
    pub fn parse(value: &str) -> Result<Self, InvalidJkt> {
        if is_canonical_sha256(value) {
            Ok(Self(value.to_owned()))
        } else {
            Err(InvalidJkt)
        }
    }

    /// The thumbprint as a base64url string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";

    #[test]
    fn accepts_canonical_thumbprint() {
        assert_eq!(Jkt::parse(SAMPLE).unwrap().as_str(), SAMPLE);
    }

    #[test]
    fn rejects_non_canonical_forms() {
        // Wrong length.
        assert!(Jkt::parse("").is_err());
        assert!(Jkt::parse(&SAMPLE[..42]).is_err());
        assert!(Jkt::parse(&format!("{SAMPLE}A")).is_err());
        // Padding, standard alphabet and other characters.
        assert!(Jkt::parse(&format!("{}=", &SAMPLE[..42])).is_err());
        assert!(Jkt::parse(&format!("{}+", &SAMPLE[..42])).is_err());
        assert!(Jkt::parse(&format!("{}é", &SAMPLE[..41])).is_err());
        // Non-zero unused trailing bits: 'B' is 0b000001, so the unused low bits are set.
        assert!(Jkt::parse(&format!("{}B", &SAMPLE[..42])).is_err());
        assert!(Jkt::parse(&format!("{}A", &SAMPLE[..42])).is_ok());
    }
}
