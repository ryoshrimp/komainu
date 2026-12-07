//! Encryption of the Credential Request and Response (OID4VCI 1.0 sections 8.2 and 8.3).

use std::fmt;
use std::sync::Arc;

use komainu_jose::jwe::{
    CompressionAlgorithm, ContentEncryptionAlgorithm, DecryptionKey, KeyManagementAlgorithm,
};
use serde::Serialize;
use serde::Serializer;
use serde::ser::SerializeMap;

#[cfg(feature = "credential-endpoint")]
use crate::credential::{ErrorCode, ResponseEncryptionParams};
use crate::future::BoxFuture;

/// Where the keys that decrypt Credential Requests come from. Also used for the `jwks` of the
/// metadata.
pub trait DecryptionKeySource: Send + Sync + 'static {
    /// The keys that can be used now, the newest first. A key without a `kid` is left out of the
    /// `jwks` of the metadata, so a Wallet cannot name it in the `kid` of a request.
    fn keys(&self) -> BoxFuture<'_, Result<Vec<DecryptionKey>, DecryptionKeyError>>;
}

/// Why a [`DecryptionKeySource`] failed. The metadata and the Credential Endpoint answer 500.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DecryptionKeyError {
    /// The keys could not be read.
    #[error("decryption keys are unavailable: {0}")]
    Unavailable(String),
}

/// Fixed decryption keys.
#[derive(Clone)]
pub struct StaticDecryptionKeys {
    keys: Vec<DecryptionKey>,
}

impl fmt::Debug for StaticDecryptionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kids: Vec<Option<String>> = self
            .keys
            .iter()
            .map(|k| k.kid().map(|kid| kid.to_string()))
            .collect();
        f.debug_struct("StaticDecryptionKeys")
            .field("kids", &kids)
            .finish()
    }
}

impl StaticDecryptionKeys {
    /// Keys in the order they are tried and listed: the newest first.
    pub fn new(keys: Vec<DecryptionKey>) -> Self {
        Self { keys }
    }
}

impl DecryptionKeySource for StaticDecryptionKeys {
    fn keys(&self) -> BoxFuture<'_, Result<Vec<DecryptionKey>, DecryptionKeyError>> {
        Box::pin(async move { Ok(self.keys.clone()) })
    }
}

impl PartialEq for RequestEncryption {
    /// The keys are compared by identity of the `Arc`.
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.keys, &other.keys)
            && self.enc_values == other.enc_values
            && self.zip_values == other.zip_values
            && self.required == other.required
    }
}

impl Serialize for RequestEncryption {
    /// Without `jwks`: the keys are read asynchronously, by
    /// [`CredentialIssuerMetadata::document`](crate::CredentialIssuerMetadata::document).
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(
            2 + usize::from(self.jwks.is_some()) + usize::from(!self.zip_values.is_empty()),
        ))?;
        if let Some(keys) = &self.jwks {
            map.serialize_entry("jwks", &serde_json::json!({ "keys": keys }))?;
        }
        map.serialize_entry("enc_values_supported", &self.enc_values)?;
        if !self.zip_values.is_empty() {
            map.serialize_entry("zip_values_supported", &self.zip_values)?;
        }
        map.serialize_entry("encryption_required", &self.required)?;
        map.end()
    }
}

impl Serialize for ResponseEncryption {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(3 + usize::from(!self.zip_values.is_empty())))?;
        map.serialize_entry("alg_values_supported", &self.alg_values)?;
        map.serialize_entry("enc_values_supported", &self.enc_values)?;
        if !self.zip_values.is_empty() {
            map.serialize_entry("zip_values_supported", &self.zip_values)?;
        }
        map.serialize_entry("encryption_required", &self.required)?;
        map.end()
    }
}

const DEFAULT_ENC: [ContentEncryptionAlgorithm; 2] = ContentEncryptionAlgorithm::ALL;

/// The `credential_request_encryption` of the metadata: the keys a Wallet encrypts its
/// Credential Request to, and the `enc` values accepted.
///
/// The defaults are `A128GCM` and `A256GCM`, and encryption is not required.
#[derive(Clone)]
pub struct RequestEncryption {
    pub(crate) keys: Arc<dyn DecryptionKeySource>,
    pub(crate) enc_values: Vec<ContentEncryptionAlgorithm>,
    pub(crate) zip_values: Vec<CompressionAlgorithm>,
    pub(crate) required: bool,
    /// The public JWKs, only in the copy of the metadata that is served.
    pub(crate) jwks: Option<Vec<serde_json::Value>>,
}

impl fmt::Debug for RequestEncryption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestEncryption")
            .field("keys", &format_args!("<DecryptionKeySource>"))
            .field("enc_values", &self.enc_values)
            .field("zip_values", &self.zip_values)
            .field("required", &self.required)
            .finish()
    }
}

impl RequestEncryption {
    /// Decrypts with `keys`.
    pub fn new(keys: Arc<dyn DecryptionKeySource>) -> Self {
        Self {
            keys,
            enc_values: DEFAULT_ENC.to_vec(),
            zip_values: Vec::new(),
            required: false,
            jwks: None,
        }
    }

    /// The `enc` values a Credential Request may use (default `A128GCM` and `A256GCM`). An empty
    /// list is [`MetadataError::EmptyEncryptionValues`](crate::MetadataError) at build.
    pub fn enc_values(
        mut self,
        values: impl IntoIterator<Item = ContentEncryptionAlgorithm>,
    ) -> Self {
        self.enc_values = values.into_iter().collect();
        self
    }

    /// The `zip` values a Credential Request may be compressed with (`zip_values_supported`).
    /// Empty, the default, refuses compressed requests.
    pub fn zip_values(mut self, values: impl IntoIterator<Item = CompressionAlgorithm>) -> Self {
        self.zip_values = values.into_iter().collect();
        self
    }

    /// Whether a plaintext Credential Request is refused (`encryption_required`).
    pub fn required(mut self, required: bool) -> Self {
        self.required = required;
        self
    }
}

/// The `credential_response_encryption` of the metadata: what a Wallet may ask the Credential
/// Response to be encrypted with.
///
/// The defaults are every `alg` that `komainu_jose::jwe` supports, `A128GCM` and `A256GCM`, and
/// encryption is not required. It needs a [`RequestEncryption`] (OID4VCI 1.0 section 8.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseEncryption {
    pub(crate) alg_values: Vec<KeyManagementAlgorithm>,
    pub(crate) enc_values: Vec<ContentEncryptionAlgorithm>,
    pub(crate) zip_values: Vec<CompressionAlgorithm>,
    pub(crate) required: bool,
}

impl ResponseEncryption {
    /// The defaults.
    pub fn new() -> Self {
        Self {
            alg_values: KeyManagementAlgorithm::ALL.to_vec(),
            enc_values: DEFAULT_ENC.to_vec(),
            zip_values: Vec::new(),
            required: false,
        }
    }

    /// The `alg` values of the Wallet's key. An empty list is
    /// [`MetadataError::EmptyEncryptionValues`](crate::MetadataError) at build.
    pub fn alg_values(mut self, values: impl IntoIterator<Item = KeyManagementAlgorithm>) -> Self {
        self.alg_values = values.into_iter().collect();
        self
    }

    /// The `enc` values. An empty list is
    /// [`MetadataError::EmptyEncryptionValues`](crate::MetadataError) at build.
    pub fn enc_values(
        mut self,
        values: impl IntoIterator<Item = ContentEncryptionAlgorithm>,
    ) -> Self {
        self.enc_values = values.into_iter().collect();
        self
    }

    /// The `zip` values a Wallet may ask the Credential Response to be compressed with
    /// (`zip_values_supported`). Empty, the default, refuses `zip` in
    /// `credential_response_encryption`.
    pub fn zip_values(mut self, values: impl IntoIterator<Item = CompressionAlgorithm>) -> Self {
        self.zip_values = values.into_iter().collect();
        self
    }

    /// Whether a Credential Request without `credential_response_encryption` is refused.
    pub fn required(mut self, required: bool) -> Self {
        self.required = required;
        self
    }
}

impl Default for ResponseEncryption {
    fn default() -> Self {
        Self::new()
    }
}

/// The rules of `credential_response_encryption` that depend on the settings. `Ok(None)` means a
/// plaintext answer.
#[cfg(feature = "credential-endpoint")]
pub(crate) fn response_encryption(
    requested: Option<ResponseEncryptionParams>,
    settings: Option<&ResponseEncryption>,
    request_was_encrypted: bool,
) -> Result<Option<ResponseEncryptionParams>, ErrorCode> {
    const INVALID: ErrorCode = "invalid_encryption_parameters";
    let Some(params) = requested else {
        return if settings.is_some_and(|s| s.required) {
            Err(INVALID)
        } else {
            Ok(None)
        };
    };
    let settings = settings.ok_or(INVALID)?;
    if !request_was_encrypted
        || !settings.alg_values.contains(&params.key.algorithm())
        || !settings.enc_values.contains(&params.enc)
        || params
            .zip
            .is_some_and(|z| !settings.zip_values.contains(&z))
    {
        return Err(INVALID);
    }
    Ok(Some(params))
}
