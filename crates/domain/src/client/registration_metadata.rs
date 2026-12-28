use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::OffsetDateTime;

#[cfg(doc)]
use super::client::Client;
#[cfg(doc)]
use super::input::NewClient;
use crate::error::DomainError;
use crate::{IssuerId, TokenHash};

/// BCP 47 language tag: 1 to 35 ASCII alphanumerics and '-', not starting or ending with '-'.
///
/// Stored lower-cased, so `PartialEq`, `Eq` and `Ord` compare case-insensitively. Serialized as
/// a plain string; deserialization goes through [`LanguageTag::try_new`].
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct LanguageTag(String);

impl LanguageTag {
    pub fn try_new(value: String) -> Result<Self, DomainError> {
        let ok = (1..=35).contains(&value.len())
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !value.starts_with('-')
            && !value.ends_with('-');
        if !ok {
            return Err(DomainError::invalid("language_tag", "not a language tag"));
        }
        Ok(Self(value.to_ascii_lowercase()))
    }

    /// The lower-cased tag.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for LanguageTag {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for LanguageTag {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::try_new(value).map_err(serde::de::Error::custom)
    }
}

/// Absolute `https` URL of at most 2000 bytes, without a fragment.
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct HttpsUrl(String);

impl HttpsUrl {
    pub fn try_new(value: String) -> Result<Self, DomainError> {
        let err = |reason| DomainError::invalid("https_url", reason);
        if value.len() > 2000 {
            return Err(err("longer than 2000 bytes"));
        }
        if value.contains('#') {
            return Err(err("must not contain a fragment"));
        }
        if value.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(err("whitespace or control character"));
        }
        let url = url::Url::parse(&value).map_err(|_| err("not an absolute URL"))?;
        if url.scheme() != "https" || url.host_str().is_none() {
            return Err(err("must be an https URL"));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for HttpsUrl {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for HttpsUrl {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::try_new(value).map_err(serde::de::Error::custom)
    }
}

/// Human-readable value with optional language-tagged variants (RFC 7591 §2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Localized<T> {
    /// Value of the member without a language tag.
    pub default: Option<T>,
    /// Values keyed by the lower-cased BCP 47 tag.
    pub tagged: BTreeMap<LanguageTag, T>,
}

impl<T> Default for Localized<T> {
    fn default() -> Self {
        Self {
            default: None,
            tagged: BTreeMap::new(),
        }
    }
}

/// RFC 7591 metadata that has no dedicated column. Stored as JSON.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RegistrationMetadata {
    /// `default` is always `None`; the default name lives in the `name` column only.
    pub client_name: Localized<String>,
    pub client_uri: Localized<HttpsUrl>,
    pub logo_uri: Localized<HttpsUrl>,
    pub tos_uri: Localized<HttpsUrl>,
    pub policy_uri: Localized<HttpsUrl>,
    /// 0 to 10 entries of 1 to 320 characters.
    pub contacts: Vec<String>,
    /// 1 to 255 characters.
    pub software_id: Option<String>,
    /// 1 to 255 characters.
    pub software_version: Option<String>,
    /// The software statement as received, returned unmodified (RFC 7591 §3.2.1).
    pub software_statement: Option<String>,
    /// `iss` of the verified software statement.
    pub software_statement_issuer: Option<IssuerId>,
}

/// What a dynamically registered client carries in addition to a [`NewClient`].
#[derive(Debug, Clone)]
pub struct DynamicRegistration {
    pub metadata: RegistrationMetadata,
    /// Hash of the registration access token (RFC 7592).
    pub registration_token_hash: TokenHash,
}

/// What a metadata document client carries in addition to a [`NewClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataDocumentState {
    /// The display metadata of the document (`software_statement` is always `None`).
    pub metadata: RegistrationMetadata,
    pub fetched_at: OffsetDateTime,
    /// When the cached document must be fetched again.
    pub expires_at: OffsetDateTime,
}

/// Result of [`Client::refresh_metadata_document`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetadataRefresh {
    /// Some field other than `fetched_at` / `expires_at` changed.
    pub changed: bool,
    /// The authentication method moved between `none` and `private_key_jwt`.
    pub auth_family_changed: bool,
}
