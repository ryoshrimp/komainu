//! COSE_Sign1 (RFC 9052 §4.2).

use komainu_jose::{CertificateChain, SigningKey, VerifyingKey};

use crate::COSE_SIGN1_TAG;
use crate::algorithm::Algorithm;
use crate::cbor::Value;
use crate::error::CoseError;
use crate::header::{HeaderMap, Label, label};

const ES256_SIGNATURE_LEN: usize = 64;

/// Builds a COSE_Sign1 (RFC 9052 §4.2).
#[derive(Debug, Clone)]
pub struct Sign1Builder {
    protected: HeaderMap,
    unprotected: HeaderMap,
    payload: Vec<u8>,
    detached: bool,
    external_aad: Vec<u8>,
}

impl Sign1Builder {
    /// Starts with `payload` and empty headers.
    pub fn new(payload: impl Into<Vec<u8>>) -> Self {
        Self {
            protected: HeaderMap::new(),
            unprotected: HeaderMap::new(),
            payload: payload.into(),
            detached: false,
            external_aad: Vec::new(),
        }
    }

    /// Sets the protected header. `alg` is added by `sign` and `unsigned`.
    pub fn protected(mut self, headers: HeaderMap) -> Self {
        self.protected = headers;
        self
    }

    /// Sets the unprotected header.
    pub fn unprotected(mut self, headers: HeaderMap) -> Self {
        self.unprotected = headers;
        self
    }

    /// Sets the externally supplied data (RFC 9052 §4.3). Default: empty.
    pub fn external_aad(mut self, aad: impl Into<Vec<u8>>) -> Self {
        self.external_aad = aad.into();
        self
    }

    /// Leaves the payload out of the COSE_Sign1 (`nil`); it is still signed.
    pub fn detached(mut self) -> Self {
        self.detached = true;
        self
    }

    /// Signs with `key`, which must be an ES256 key.
    ///
    /// Fails with [`CoseError::CertificateKeyMismatch`] if a header has an `x5chain` whose
    /// first certificate does not hold `key`.
    pub fn sign(self, key: &SigningKey) -> Result<CoseSign1, CoseError> {
        if key.algorithm() != komainu_jose::Algorithm::Es256 {
            return Err(CoseError::UnsupportedKey("ES256 only"));
        }
        let unsigned = self.unsigned(Algorithm::Es256)?;
        if let Some(chain) = &unsigned.x5chain
            && chain.leaf_key().to_spki_der()? != key.verifying_key().to_spki_der()?
        {
            return Err(CoseError::CertificateKeyMismatch);
        }
        let signature = key.sign_message(&unsigned.to_be_signed)?;
        Ok(unsigned.into_sign1(signature))
    }

    /// Prepares a COSE_Sign1 to be signed elsewhere with `alg`.
    ///
    /// Fails with [`CoseError::InvalidHeader`] if a header has `alg` (the builder sets it) or
    /// if a label is in both headers.
    pub fn unsigned(self, alg: Algorithm) -> Result<UnsignedSign1, CoseError> {
        let alg_label = Label::Int(label::ALG);
        if self.protected.get(&alg_label).is_some() || self.unprotected.get(&alg_label).is_some() {
            return Err(CoseError::InvalidHeader("alg is set by the builder"));
        }
        if self
            .protected
            .iter()
            .any(|(l, _)| self.unprotected.get(l).is_some())
        {
            return Err(CoseError::InvalidHeader("label in both headers"));
        }
        let mut protected = HeaderMap::new();
        protected.insert(label::ALG, Value::from(alg.value()));
        for (l, v) in self.protected.iter() {
            protected.insert(l.clone(), v.clone());
        }
        let protected_bytes = protected.to_value().to_vec()?;
        // Make sure the unprotected header can be encoded too.
        self.unprotected.to_value().to_vec()?;
        let to_be_signed = sig_structure(&protected_bytes, &self.external_aad, &self.payload)?;
        let x5chain = match protected.x5chain()? {
            Some(chain) => Some(chain),
            None => self.unprotected.x5chain()?,
        };
        Ok(UnsignedSign1 {
            alg,
            protected_bytes,
            protected,
            unprotected: self.unprotected,
            payload: (!self.detached).then_some(self.payload),
            to_be_signed,
            x5chain,
        })
    }
}

/// A COSE_Sign1 whose signature is to be made elsewhere.
#[derive(Debug, Clone)]
pub struct UnsignedSign1 {
    alg: Algorithm,
    protected_bytes: Vec<u8>,
    protected: HeaderMap,
    unprotected: HeaderMap,
    payload: Option<Vec<u8>>,
    to_be_signed: Vec<u8>,
    x5chain: Option<CertificateChain>,
}

impl UnsignedSign1 {
    /// The algorithm the signature must use.
    pub fn algorithm(&self) -> Algorithm {
        self.alg
    }

    /// The encoded `Sig_structure` (RFC 9052 §4.4) to sign.
    pub fn to_be_signed(&self) -> &[u8] {
        &self.to_be_signed
    }

    /// Attaches the signature (64 bytes `r || s` for ES256).
    ///
    /// Fails with [`CoseError::InvalidSignature`] unless the signature is 64 bytes.
    ///
    /// If a header has an `x5chain`, the signature is verified with the key of its first
    /// certificate, and every failure to verify (a signature made with another key as well as
    /// a corrupted one) is [`CoseError::CertificateKeyMismatch`]. Without an `x5chain` only the
    /// length is checked; verify the result with [`CoseSign1::verify`] to be sure the signature
    /// is correct.
    pub fn attach_signature(self, signature: impl Into<Vec<u8>>) -> Result<CoseSign1, CoseError> {
        let signature = signature.into();
        if signature.len() != ES256_SIGNATURE_LEN {
            return Err(CoseError::InvalidSignature);
        }
        if let Some(chain) = &self.x5chain
            && chain
                .leaf_key()
                .verify_message(&self.to_be_signed, &signature)
                .is_err()
        {
            return Err(CoseError::CertificateKeyMismatch);
        }
        Ok(self.into_sign1(signature))
    }

    fn into_sign1(self, signature: Vec<u8>) -> CoseSign1 {
        CoseSign1 {
            protected_bytes: self.protected_bytes,
            protected: self.protected,
            unprotected: self.unprotected,
            payload: self.payload,
            signature,
        }
    }
}

/// A signed COSE_Sign1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoseSign1 {
    protected_bytes: Vec<u8>,
    protected: HeaderMap,
    unprotected: HeaderMap,
    payload: Option<Vec<u8>>,
    signature: Vec<u8>,
}

impl CoseSign1 {
    /// Decodes a COSE_Sign1, tagged (18) or untagged.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CoseError> {
        Self::from_value(&Value::from_slice(bytes)?)
    }

    /// Reads a COSE_Sign1 from a decoded CBOR value, tagged or untagged.
    pub fn from_value(value: &Value) -> Result<Self, CoseError> {
        let value = match value {
            Value::Tag(COSE_SIGN1_TAG, inner) => inner.as_ref(),
            Value::Tag(..) => return Err(CoseError::Malformed("tag")),
            other => other,
        };
        let [protected_bytes, unprotected, payload, signature] = value
            .as_array()
            .ok_or(CoseError::Malformed("not an array of four"))?
        else {
            return Err(CoseError::Malformed("not an array of four"));
        };
        let protected_bytes = protected_bytes
            .as_bytes()
            .ok_or(CoseError::Malformed("protected"))?;
        let protected = if protected_bytes.is_empty() {
            HeaderMap::new()
        } else {
            let decoded = Value::from_slice(protected_bytes)?;
            let entries = decoded.as_map().ok_or(CoseError::Malformed("protected"))?;
            HeaderMap::from_entries(entries)?
        };
        let unprotected = HeaderMap::from_entries(
            unprotected
                .as_map()
                .ok_or(CoseError::Malformed("unprotected"))?,
        )?;
        if protected.iter().any(|(l, _)| unprotected.get(l).is_some()) {
            return Err(CoseError::Malformed("label in both headers"));
        }
        let payload = match payload {
            Value::Bytes(b) => Some(b.clone()),
            Value::Null => None,
            _ => return Err(CoseError::Malformed("payload")),
        };
        let signature = signature
            .as_bytes()
            .ok_or(CoseError::Malformed("signature"))?;
        // Make sure both headers can be encoded, so that `to_vec` and friends cannot fail
        // (for example on duplicate keys inside a header value).
        protected.to_value().to_vec()?;
        unprotected.to_value().to_vec()?;
        Ok(Self {
            protected_bytes: protected_bytes.to_vec(),
            protected,
            unprotected,
            payload,
            signature: signature.to_vec(),
        })
    }

    /// The protected header, decoded.
    pub fn protected(&self) -> &HeaderMap {
        &self.protected
    }

    /// The protected header exactly as it is signed.
    pub fn protected_bytes(&self) -> &[u8] {
        &self.protected_bytes
    }

    /// The unprotected header.
    pub fn unprotected(&self) -> &HeaderMap {
        &self.unprotected
    }

    /// The payload; `None` if detached.
    pub fn payload(&self) -> Option<&[u8]> {
        self.payload.as_deref()
    }

    /// The signature.
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    /// Verifies a COSE_Sign1 that carries its payload.
    ///
    /// Checks `crit` and `alg` (ES256 in the protected header) before the signature. `kid` and
    /// `x5chain` are not used: choosing the key is up to the caller. Fails with
    /// [`CoseError::PayloadMismatch`] if the payload is detached.
    pub fn verify(&self, key: &VerifyingKey, external_aad: &[u8]) -> Result<(), CoseError> {
        let payload = self.payload.as_deref().ok_or(CoseError::PayloadMismatch)?;
        self.verify_payload(key, payload, external_aad)
    }

    /// Verifies a COSE_Sign1 with a detached payload against `payload`.
    ///
    /// Fails with [`CoseError::PayloadMismatch`] if the COSE_Sign1 carries a payload. See
    /// [`CoseSign1::verify`] for the checks.
    pub fn verify_detached(
        &self,
        key: &VerifyingKey,
        payload: &[u8],
        external_aad: &[u8],
    ) -> Result<(), CoseError> {
        if self.payload.is_some() {
            return Err(CoseError::PayloadMismatch);
        }
        self.verify_payload(key, payload, external_aad)
    }

    fn verify_payload(
        &self,
        key: &VerifyingKey,
        payload: &[u8],
        external_aad: &[u8],
    ) -> Result<(), CoseError> {
        self.check_crit()?;
        match self.protected.algorithm()? {
            Some(Algorithm::Es256) => {}
            None if self.unprotected.get(&Label::Int(label::ALG)).is_some() => {
                return Err(CoseError::AlgorithmNotProtected);
            }
            None => return Err(CoseError::MissingAlgorithm),
        }
        if key.algorithm() != komainu_jose::Algorithm::Es256 {
            return Err(CoseError::UnsupportedKey("ES256 only"));
        }
        if self.signature.len() != ES256_SIGNATURE_LEN {
            return Err(CoseError::InvalidSignature);
        }
        let to_be_signed = sig_structure(&self.protected_bytes, external_aad, payload)?;
        key.verify_message(&to_be_signed, &self.signature)
            .map_err(|_| CoseError::InvalidSignature)
    }

    /// Checks `crit` (RFC 9052 §3.1): it must be protected, non-empty, and list only labels that
    /// are in the protected header and that this crate understands.
    fn check_crit(&self) -> Result<(), CoseError> {
        let crit = Label::Int(label::CRIT);
        if self.unprotected.get(&crit).is_some() {
            return Err(CoseError::InvalidHeader("crit must be protected"));
        }
        let Some(value) = self.protected.get(&crit) else {
            return Ok(());
        };
        let items = match value.as_array() {
            Some(items) if !items.is_empty() => items,
            _ => return Err(CoseError::InvalidHeader("crit")),
        };
        for item in items {
            let understood = match item {
                Value::Integer(n) => n.as_i64().is_some_and(|n| {
                    matches!(
                        n,
                        label::ALG
                            | label::CRIT
                            | label::CONTENT_TYPE
                            | label::KID
                            | label::X5CHAIN
                    ) && self.protected.get(&Label::Int(n)).is_some()
                }),
                _ => false,
            };
            if !understood {
                return Err(CoseError::InvalidHeader("crit"));
            }
        }
        Ok(())
    }

    /// The untagged COSE_Sign1 as a CBOR value (an array of four).
    pub fn to_value(&self) -> Value {
        Value::Array(vec![
            Value::Bytes(self.protected_bytes.clone()),
            self.unprotected.to_value(),
            self.payload.clone().map_or(Value::Null, Value::Bytes),
            Value::Bytes(self.signature.clone()),
        ])
    }

    /// The untagged COSE_Sign1, encoded.
    pub fn to_vec(&self) -> Vec<u8> {
        self.to_value()
            .to_vec()
            .expect("the headers were checked to be encodable")
    }

    /// The COSE_Sign1 with tag 18, encoded.
    pub fn to_tagged_vec(&self) -> Vec<u8> {
        Value::Tag(COSE_SIGN1_TAG, Box::new(self.to_value()))
            .to_vec()
            .expect("the headers were checked to be encodable")
    }
}

/// The encoded `Sig_structure` for a COSE_Sign1 (RFC 9052 §4.4).
fn sig_structure(
    protected_bytes: &[u8],
    external_aad: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, CoseError> {
    Ok(Value::Array(vec![
        Value::from("Signature1"),
        Value::Bytes(protected_bytes.to_vec()),
        Value::Bytes(external_aad.to_vec()),
        Value::Bytes(payload.to_vec()),
    ])
    .to_vec()?)
}
