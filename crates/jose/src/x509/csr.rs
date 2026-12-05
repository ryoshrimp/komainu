//! PKCS#10 certification requests (RFC 2986).

use std::str::FromStr;

use p256::ecdsa::signature::Signer;
use x509_cert::der::Encode;
use x509_cert::der::asn1::BitString;
use x509_cert::name::Name;
use x509_cert::request::{CertReq, CertReqInfo, Version};
use x509_cert::spki::{AlgorithmIdentifierOwned, ObjectIdentifier, SubjectPublicKeyInfoOwned};

use super::{X509Error, pem_encode};
use crate::key::{SigningInner, SigningKey};

const ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");

/// A PKCS#10 certification request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Csr {
    der: Vec<u8>,
}

impl Csr {
    /// The DER encoding.
    pub fn to_der(&self) -> &[u8] {
        &self.der
    }

    /// The PEM encoding, a `CERTIFICATE REQUEST` block.
    pub fn to_pem(&self) -> String {
        pem_encode("CERTIFICATE REQUEST", &self.der)
    }
}

/// Builds a certification request for `key` with the subject `subject` (an RFC 4514 string
/// such as `CN=Example DS,O=Example,C=JP`), signed with ecdsa-with-SHA256.
///
/// Only ES256 keys are supported: an RSA key is `X509Error::UnsupportedKey`. The request has no
/// attributes, so it asks for no extension; the CA decides them.
pub fn certificate_signing_request(key: &SigningKey, subject: &str) -> Result<Csr, X509Error> {
    let SigningInner::Ec(ec) = &key.inner else {
        return Err(X509Error::UnsupportedKey("ES256 only"));
    };
    let subject = Name::from_str(subject).map_err(|e| X509Error::InvalidName(e.to_string()))?;
    let spki = key
        .verifying_key()
        .to_spki_der()
        .map_err(|_| X509Error::UnsupportedKey("public key"))?;
    let public_key = <SubjectPublicKeyInfoOwned as x509_cert::der::Decode>::from_der(&spki)
        .map_err(|_| X509Error::UnsupportedKey("public key"))?;
    let info = CertReqInfo {
        version: Version::V1,
        subject,
        public_key,
        attributes: Default::default(),
    };
    let info_der = info
        .to_der()
        .map_err(|e| X509Error::Malformed(e.to_string()))?;
    let signature: p256::ecdsa::DerSignature = ec
        .try_sign(&info_der)
        .map_err(|_| X509Error::UnsupportedKey("signing failed"))?;
    let signature = BitString::from_bytes(signature.as_bytes())
        .map_err(|e| X509Error::Malformed(e.to_string()))?;
    let request = CertReq {
        info,
        algorithm: AlgorithmIdentifierOwned {
            oid: ECDSA_WITH_SHA256,
            parameters: None,
        },
        signature,
    };
    let der = request
        .to_der()
        .map_err(|e| X509Error::Malformed(e.to_string()))?;
    Ok(Csr { der })
}
