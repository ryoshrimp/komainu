//! Encryption keys (public) and decryption keys (private) for JWE.

use core::fmt;

use ddd_toolkit::secret::Secret;
use serde_json::{Map, Value};

use super::algorithm::KeyManagementAlgorithm;
use crate::error::JoseError;
use crate::json::{self, Kind};
use crate::key::{SigningInner, SigningKey, VerifyingInner, VerifyingKey};
use crate::kid::Kid;

/// A recipient's public key. It is bound to one key management algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionKey {
    pub(super) key: VerifyingKey,
    alg: KeyManagementAlgorithm,
}

/// A member that must be a string when present.
fn optional_str<'a>(
    map: &'a Map<String, Value>,
    name: &'static str,
) -> Result<Option<&'a str>, JoseError> {
    match map.get(name) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(JoseError::InvalidKey(name)),
    }
}

fn is_rsa(inner: &VerifyingInner) -> bool {
    matches!(inner, VerifyingInner::Rsa(_))
}

impl EncryptionKey {
    /// Reads a public JWK (a JSON object).
    ///
    /// The algorithm is the `alg` of the JWK, or `alg` when the JWK has none. With neither it
    /// is `InvalidKey("alg")`; with both and they differ it is
    /// [`JoseError::AlgorithmMismatch`]. A `use` other than `enc`, private key parameters
    /// (`d` and the like), a `kty` that does not fit the algorithm, a curve other than P-256
    /// and an RSA modulus under 2048 bits are `InvalidKey`.
    pub fn from_jwk(json: &str, alg: Option<KeyManagementAlgorithm>) -> Result<Self, JoseError> {
        let map = json::parse_object(json.as_bytes(), Kind::Jwk)?;
        Self::from_map(&map, alg)
    }

    fn from_map(
        map: &Map<String, Value>,
        alg: Option<KeyManagementAlgorithm>,
    ) -> Result<Self, JoseError> {
        if optional_str(map, "use")?.is_some_and(|u| u != "enc") {
            return Err(JoseError::InvalidKey("use"));
        }
        let jwk_alg = optional_str(map, "alg")?
            .map(str::parse::<KeyManagementAlgorithm>)
            .transpose()?;
        let alg = match (jwk_alg, alg) {
            (Some(a), Some(b)) if a != b => return Err(JoseError::AlgorithmMismatch),
            (Some(a), _) | (None, Some(a)) => a,
            (None, None) => return Err(JoseError::InvalidKey("alg")),
        };
        // `use` and `alg` are about signing in `VerifyingKey`; the rest of the JWK is checked there.
        let mut rest = map.clone();
        rest.remove("use");
        rest.remove("alg");
        let key = VerifyingKey::from_jwk_map(&rest)?;
        if is_rsa(&key.inner) != (alg == KeyManagementAlgorithm::RsaOaep256) {
            return Err(JoseError::InvalidKey("alg"));
        }
        Ok(Self { key, alg })
    }

    /// The key management algorithm this key is used with.
    pub fn algorithm(&self) -> KeyManagementAlgorithm {
        self.alg
    }

    /// The key ID, if any.
    pub fn kid(&self) -> Option<&Kid> {
        self.key.kid()
    }
}

/// The members of a recipient's JWK Set that can be used for encryption.
#[derive(Debug, Clone, Default)]
pub struct EncryptionKeySet {
    keys: Vec<Map<String, Value>>,
}

impl EncryptionKeySet {
    /// Reads `{"keys":[...]}`. A JWK that is unusable (an unsupported `kty`, say) does not
    /// fail the set; it is skipped when a key is selected.
    ///
    /// Only a document that is not a JSON object, or whose `keys` is not an array, is
    /// `Malformed`.
    pub fn from_json(json: &str) -> Result<Self, JoseError> {
        let map = json::parse_object(json.as_bytes(), Kind::Jwks)?;
        let Some(Value::Array(items)) = map.get("keys") else {
            return Err(JoseError::Malformed("jwks: keys"));
        };
        let keys = items
            .iter()
            .filter_map(|item| match item {
                Value::Object(m) => Some(m.clone()),
                _ => None,
            })
            .collect();
        Ok(Self { keys })
    }

    /// Selects the key for `alg`: the first one that may be used for encryption (`use` is
    /// `enc` or absent; `key_ops`, if present, has `encrypt`, `wrapKey` or `deriveKey`) and
    /// whose `alg`, or else whose `kty`, fits `alg`.
    pub fn select(&self, alg: KeyManagementAlgorithm) -> Option<EncryptionKey> {
        self.keys.iter().find_map(|map| {
            if let Some(ops) = map.get("key_ops") {
                let allowed = ops.as_array().is_some_and(|ops| {
                    ops.iter()
                        .any(|op| matches!(op.as_str(), Some("encrypt" | "wrapKey" | "deriveKey")))
                });
                if !allowed {
                    return None;
                }
            }
            EncryptionKey::from_map(map, Some(alg)).ok()
        })
    }

    /// Whether the set holds no JWK at all.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// A private key of the recipient. It is bound to one key management algorithm.
///
/// `Debug` prints no key material.
#[derive(Clone)]
pub struct DecryptionKey {
    pub(super) signing: SigningKey,
    alg: KeyManagementAlgorithm,
}

impl DecryptionKey {
    fn new(signing: SigningKey, alg: KeyManagementAlgorithm) -> Result<Self, JoseError> {
        let rsa = matches!(signing.inner, SigningInner::Rsa(_));
        if rsa != (alg == KeyManagementAlgorithm::RsaOaep256) {
            return Err(JoseError::InvalidKey("alg"));
        }
        Ok(Self { signing, alg })
    }

    /// Generates a P-256 key for one of the `ECDH-ES` algorithms.
    ///
    /// `RsaOaep256` is [`JoseError::UnsupportedAlgorithm`].
    pub fn generate_p256(alg: KeyManagementAlgorithm) -> Result<Self, JoseError> {
        if !alg.is_ecdh() {
            return Err(JoseError::UnsupportedAlgorithm);
        }
        Self::new(SigningKey::generate_es256()?, alg)
    }

    /// Reads a PKCS#8 DER private key (P-256, or RSA of 2048 bits or more). A key type that
    /// does not fit `alg` is `InvalidKey`.
    pub fn from_pkcs8_der(
        der: &Secret<Vec<u8>>,
        alg: KeyManagementAlgorithm,
    ) -> Result<Self, JoseError> {
        Self::new(SigningKey::from_pkcs8_der(der)?, alg)
    }

    /// Reads a PKCS#8 `PRIVATE KEY` PEM block. See [`from_pkcs8_der`](Self::from_pkcs8_der).
    pub fn from_pkcs8_pem(
        pem: &Secret<String>,
        alg: KeyManagementAlgorithm,
    ) -> Result<Self, JoseError> {
        Self::new(SigningKey::from_pkcs8_pem(pem)?, alg)
    }

    /// Writes the key as PKCS#8 DER.
    pub fn to_pkcs8_der(&self) -> Result<Secret<Vec<u8>>, JoseError> {
        self.signing.to_pkcs8_der()
    }

    /// Sets the key ID.
    pub fn with_kid(mut self, kid: Kid) -> Self {
        self.signing = self.signing.with_kid(kid);
        self
    }

    /// Sets the key ID to the RFC 7638 thumbprint of the public key.
    pub fn with_thumbprint_kid(mut self) -> Self {
        self.signing = self.signing.with_thumbprint_kid();
        self
    }

    /// The key ID, if any.
    pub fn kid(&self) -> Option<&Kid> {
        self.signing.kid()
    }

    /// The key management algorithm this key is used with.
    pub fn algorithm(&self) -> KeyManagementAlgorithm {
        self.alg
    }

    /// The public key, with the same key ID and algorithm.
    pub fn encryption_key(&self) -> EncryptionKey {
        EncryptionKey {
            key: self.signing.verifying_key(),
            alg: self.alg,
        }
    }

    /// The public key as a JWK: `kty`, `crv`, `x` and `y` or `n` and `e`, `use: "enc"`, `alg`
    /// and, if the key has one, `kid`.
    pub fn public_jwk(&self) -> Value {
        let mut jwk = serde_json::to_value(self.signing.verifying_key()).unwrap_or(Value::Null);
        if let Value::Object(map) = &mut jwk {
            map.insert("use".to_owned(), Value::from("enc"));
            map.insert("alg".to_owned(), Value::from(self.alg.as_str()));
        }
        jwk
    }
}

impl fmt::Debug for DecryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptionKey")
            .field("alg", &format_args!("{}", self.alg))
            .field("kid", &self.kid().map(Kid::as_inner))
            .finish_non_exhaustive()
    }
}
