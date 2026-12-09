use komainu_jose::SigningKey;
use komainu_jose::jws::{self, SignOptions};

use crate::{Disclosure, SdJwtError, b64};

/// An SD-JWT whose Issuer-signed JWT is not signed yet.
#[derive(Clone)]
pub struct UnsignedSdJwt {
    pub(crate) payload: Vec<u8>,
    pub(crate) disclosures: Vec<Disclosure>,
}

impl UnsignedSdJwt {
    /// The JWT payload (compact JSON, UTF-8) to sign.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// The Disclosures, in the order they were created (deepest first).
    pub fn disclosures(&self) -> &[Disclosure] {
        &self.disclosures
    }

    /// Signs the payload with `key`. `options` sets `typ`.
    pub fn sign(self, key: &SigningKey, options: &SignOptions) -> Result<SdJwt, SdJwtError> {
        let jws = jws::sign(&self.payload, key, options)?;
        Ok(SdJwt {
            jws,
            disclosures: self.disclosures,
        })
    }

    /// Attaches a JWS Compact Serialization that was made elsewhere from `payload()`.
    ///
    /// The signature is not verified, since this crate has no key.
    pub fn attach(self, jws: impl Into<String>) -> Result<SdJwt, SdJwtError> {
        let jws = jws.into();
        let parts: Vec<&str> = jws.split('.').collect();
        let [_, payload, _] = parts[..] else {
            return Err(SdJwtError::JwsMismatch);
        };
        jws::peek_header(&jws, jws.len()).map_err(|_| SdJwtError::JwsMismatch)?;
        if payload != b64(&self.payload) {
            return Err(SdJwtError::JwsMismatch);
        }
        Ok(SdJwt {
            jws,
            disclosures: self.disclosures,
        })
    }
}

impl std::fmt::Debug for UnsignedSdJwt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnsignedSdJwt")
            .field("disclosures", &self.disclosures.len())
            .finish()
    }
}

/// A signed SD-JWT without a Key Binding JWT.
#[derive(Clone)]
pub struct SdJwt {
    jws: String,
    disclosures: Vec<Disclosure>,
}

impl SdJwt {
    /// The Issuer-signed JWT (JWS Compact Serialization).
    pub fn issuer_signed_jwt(&self) -> &str {
        &self.jws
    }

    /// The Disclosures.
    pub fn disclosures(&self) -> &[Disclosure] {
        &self.disclosures
    }

    /// `<Issuer-signed JWT>~<Disclosure 1>~...~<Disclosure N>~`.
    pub fn to_compact_string(&self) -> String {
        let mut out = self.jws.clone();
        out.push('~');
        for d in &self.disclosures {
            out.push_str(d.as_str());
            out.push('~');
        }
        out
    }
}

impl std::fmt::Debug for SdJwt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SdJwt")
            .field("jws_len", &self.jws.len())
            .field("disclosures", &self.disclosures.len())
            .finish()
    }
}
