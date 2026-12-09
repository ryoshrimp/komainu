use std::fmt;

use url::form_urlencoded;

use super::CredentialOfferError;

const DEFAULT_BASE: &str = "openid-credential-offer://";

/// The URI that hands a Credential Offer to a wallet (OID4VCI 1.0 section 4.1), made by
/// [`CredentialOffer::by_value_uri`](super::CredentialOffer::by_value_uri) or
/// [`CredentialOffer::by_reference_uri`](super::CredentialOffer::by_reference_uri).
///
/// The by value URI carries the whole offer, including the `pre-authorized_code`: do not write it
/// to logs. (`Debug` and `Display` show it as it is.)
///
/// It starts with `openid-credential-offer://`. Change that with [`with_base`](Self::with_base).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferUri {
    uri: String,
    /// Where the `?` is in `uri`.
    query_at: usize,
}

impl OfferUri {
    pub(super) fn new(parameter: &str, value: &str) -> Self {
        let value: String = form_urlencoded::byte_serialize(value.as_bytes()).collect();
        Self {
            uri: format!("{DEFAULT_BASE}?{parameter}={value}"),
            query_at: DEFAULT_BASE.len(),
        }
    }

    /// The URI as a string.
    pub fn as_str(&self) -> &str {
        &self.uri
    }

    /// Replaces the scheme part, for a universal link such as `https://wallet.example/offer` or a
    /// custom scheme. `base` starts with `scheme:` and has no query or fragment; the result is
    /// `<base>?credential_offer=...` (or `credential_offer_uri`).
    ///
    /// # Errors
    ///
    /// [`CredentialOfferError::Malformed`] when `base` does not fit.
    pub fn with_base(mut self, base: &str) -> Result<Self, CredentialOfferError> {
        let valid = base.split_once(':').is_some_and(|(scheme, rest)| {
            let mut chars = scheme.chars();
            chars.next().is_some_and(|c| c.is_ascii_alphabetic())
                && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
                && !rest.is_empty()
        });
        if !valid
            || base.contains(['?', '#'])
            || base.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(CredentialOfferError::Malformed);
        }
        self.uri.replace_range(..self.query_at, base);
        self.query_at = base.len();
        Ok(self)
    }
}

impl fmt::Display for OfferUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.uri)
    }
}
