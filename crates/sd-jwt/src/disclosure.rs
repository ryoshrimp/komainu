use sha2::{Digest, Sha256};

use crate::b64;

/// A Disclosure (RFC 9901 §4.2) and its digest.
#[derive(Clone, PartialEq, Eq)]
pub struct Disclosure {
    encoded: String,
    digest: String,
    claim_name: Option<String>,
}

/// The base64url SHA-256 of the ASCII string `encoded` (RFC 9901 §4.2.3).
pub(crate) fn digest_of(encoded: &str) -> String {
    b64(Sha256::digest(encoded.as_bytes()))
}

impl Disclosure {
    fn from_array(items: Vec<serde_json::Value>, claim_name: Option<String>) -> Self {
        let json = serde_json::Value::Array(items).to_string();
        let encoded = b64(json);
        Self {
            digest: digest_of(&encoded),
            encoded,
            claim_name,
        }
    }

    /// `[salt, name, value]` for an object property.
    pub(crate) fn property(salt: String, name: &str, value: serde_json::Value) -> Self {
        Self::from_array(vec![salt.into(), name.into(), value], Some(name.to_owned()))
    }

    /// `[salt, value]` for an array element.
    pub(crate) fn element(salt: String, value: serde_json::Value) -> Self {
        Self::from_array(vec![salt.into(), value], None)
    }

    /// The base64url-encoded Disclosure, as it appears after `~`.
    pub fn as_str(&self) -> &str {
        &self.encoded
    }

    /// The base64url-encoded SHA-256 digest of `as_str()`.
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// The claim name for an object property, `None` for an array element.
    pub fn claim_name(&self) -> Option<&str> {
        self.claim_name.as_deref()
    }
}

impl std::fmt::Debug for Disclosure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Disclosure")
            .field("claim_name", &self.claim_name)
            .field("digest", &self.digest)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_9901_disclosure_without_spaces() {
        let d = Disclosure::property(
            "_26bc4LT-ac6q2KI6cBW5es".to_owned(),
            "family_name",
            "Möbius".into(),
        );
        assert_eq!(
            d.as_str(),
            "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsImZhbWlseV9uYW1lIiwiTcO2Yml1cyJd"
        );
        assert_eq!(d.claim_name(), Some("family_name"));
    }

    #[test]
    fn rfc_9901_digests() {
        assert_eq!(
            digest_of("WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl0"),
            "X9yH0Ajrdm1Oij4tWso9UzzKJvPoDxwmuEcO3XAdRC0"
        );
        assert_eq!(
            digest_of("WyJsa2x4RjVqTVlsR1RQVW92TU5JdkNBIiwgIkZSIl0"),
            "w0I8EKcdCtUPkGCNUrfwVp2xEgNjtoIDlOxc9-PlOhs"
        );
    }

    #[test]
    fn element_has_no_claim_name_and_debug_hides_value() {
        let d = Disclosure::element("saltsaltsaltsaltsalt12".to_owned(), "secretvalue".into());
        assert_eq!(d.claim_name(), None);
        let debug = format!("{d:?}");
        assert!(!debug.contains("secretvalue"));
        assert!(!debug.contains("saltsalt"));
        assert!(!debug.contains(d.as_str()));
    }
}
