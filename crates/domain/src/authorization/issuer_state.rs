use crate::error::DomainError;

/// OID4VCI 1.0 §4.1.1 and §5.1.3 `issuer_state`: 1 to 512 bytes, no control characters
/// (U+0000..U+001F, U+007F).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuerState(String);

impl IssuerState {
    pub const MAX_LEN: usize = 512;

    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let value = value.into();
        if value.is_empty() || value.len() > Self::MAX_LEN {
            return Err(DomainError::invalid(
                "issuer_state",
                "must be 1 to 512 bytes",
            ));
        }
        if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(DomainError::invalid(
                "issuer_state",
                "must not contain control characters",
            ));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_1_to_512_bytes() {
        assert!(IssuerState::new("a").is_ok());
        assert!(IssuerState::new("a".repeat(512)).is_ok());
        assert!(IssuerState::new("日本語 state~").is_ok());
        assert_eq!(IssuerState::new("abc").unwrap().as_str(), "abc");
    }

    #[test]
    fn rejects_empty_and_too_long() {
        assert!(IssuerState::new("").is_err());
        assert!(IssuerState::new("a".repeat(513)).is_err());
    }

    #[test]
    fn rejects_control_characters() {
        for c in ['\u{0}', '\u{1f}', '\n', '\t', '\u{7f}'] {
            assert!(IssuerState::new(format!("a{c}b")).is_err(), "{c:?}");
        }
    }
}
