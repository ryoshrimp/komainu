//! Verifying the signature of a certificate with the key of its issuer.

use p256::ecdsa::signature::hazmat::PrehashVerifier;
use pkcs8::DecodePublicKey;
use rsa::traits::PublicKeyParts;
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode, Header, Reader, SliceReader};
use x509_cert::spki::{ObjectIdentifier, SubjectPublicKeyInfoOwned};

use super::X509Error;
use crate::key::{check_rsa_exponent, check_rsa_modulus};

const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const P521: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");

#[derive(Clone, Copy)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn digest(self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(message).to_vec(),
            Self::Sha384 => Sha384::digest(message).to_vec(),
            Self::Sha512 => Sha512::digest(message).to_vec(),
        }
    }
}

enum Scheme {
    Ecdsa(Hash),
    Rsa(Hash),
}

fn scheme(oid: &ObjectIdentifier) -> Option<Scheme> {
    Some(match oid.to_string().as_str() {
        "1.2.840.10045.4.3.2" => Scheme::Ecdsa(Hash::Sha256),
        "1.2.840.10045.4.3.3" => Scheme::Ecdsa(Hash::Sha384),
        "1.2.840.10045.4.3.4" => Scheme::Ecdsa(Hash::Sha512),
        "1.2.840.113549.1.1.11" => Scheme::Rsa(Hash::Sha256),
        "1.2.840.113549.1.1.12" => Scheme::Rsa(Hash::Sha384),
        "1.2.840.113549.1.1.13" => Scheme::Rsa(Hash::Sha512),
        _ => return None,
    })
}

/// The `tbsCertificate` as it is in `der`, without re-encoding it.
fn raw_tbs(der: &[u8]) -> Option<&[u8]> {
    let mut reader = SliceReader::new(der).ok()?;
    Header::decode(&mut reader).ok()?;
    let start = usize::try_from(u32::from(reader.position())).ok()?;
    let body = der.get(start..)?;
    let mut reader = SliceReader::new(body).ok()?;
    let header = Header::decode(&mut reader).ok()?;
    let total = usize::try_from(u32::from(reader.position()))
        .ok()?
        .checked_add(usize::try_from(u32::from(header.length())).ok()?)?;
    body.get(..total)
}

/// Verifies the signature of `cert` (whose DER is `der`) with `issuer_key`.
///
/// `depth` is only used in the error.
pub(crate) fn verify_certificate(
    cert: &Certificate,
    der: &[u8],
    issuer_key: &SubjectPublicKeyInfoOwned,
    depth: usize,
) -> Result<(), X509Error> {
    if cert.signature_algorithm() != cert.tbs_certificate().signature() {
        return Err(X509Error::Malformed(
            "signatureAlgorithm differs from tbsCertificate.signature".to_owned(),
        ));
    }
    let oid = &cert.signature_algorithm().oid;
    let scheme = scheme(oid).ok_or_else(|| X509Error::UnsupportedAlgorithm(oid.to_string()))?;
    let tbs = raw_tbs(der).ok_or_else(|| X509Error::Malformed("der".to_owned()))?;
    let signature = cert
        .signature()
        .as_bytes()
        .ok_or_else(|| X509Error::Malformed("signature".to_owned()))?;
    let invalid = || X509Error::InvalidSignature(depth);
    let key_oid = issuer_key.algorithm.oid;
    match scheme {
        Scheme::Ecdsa(hash) => {
            if key_oid != EC_PUBLIC_KEY {
                return Err(invalid());
            }
            let curve: ObjectIdentifier = issuer_key
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.decode_as().ok())
                .ok_or(X509Error::UnsupportedKey("elliptic curve"))?;
            let point = issuer_key.subject_public_key.raw_bytes();
            let digest = hash.digest(tbs);
            if curve == P256 {
                let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(point)
                    .map_err(|_| X509Error::UnsupportedKey("elliptic curve point"))?;
                let sig = p256::ecdsa::Signature::from_der(signature).map_err(|_| invalid())?;
                key.verify_prehash(&digest, &sig).map_err(|_| invalid())
            } else if curve == P384 {
                let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(point)
                    .map_err(|_| X509Error::UnsupportedKey("elliptic curve point"))?;
                let sig = p384::ecdsa::Signature::from_der(signature).map_err(|_| invalid())?;
                key.verify_prehash(&digest, &sig).map_err(|_| invalid())
            } else if curve == P521 {
                let key = p521::ecdsa::VerifyingKey::from_sec1_bytes(point)
                    .map_err(|_| X509Error::UnsupportedKey("elliptic curve point"))?;
                let sig = p521::ecdsa::Signature::from_der(signature).map_err(|_| invalid())?;
                key.verify_prehash(&digest, &sig).map_err(|_| invalid())
            } else {
                Err(X509Error::UnsupportedKey("elliptic curve"))
            }
        }
        Scheme::Rsa(hash) => {
            if key_oid != RSA_ENCRYPTION {
                return Err(invalid());
            }
            let spki = issuer_key
                .to_der()
                .map_err(|_| X509Error::UnsupportedKey("public key"))?;
            let key = rsa::PublicKey::from_public_key_der(&spki)
                .map_err(|_| X509Error::UnsupportedKey("rsa public key"))?;
            check_rsa_modulus(key.n())
                .map_err(|_| X509Error::UnsupportedKey("rsa modulus size"))?;
            check_rsa_exponent(key.e()).map_err(|_| X509Error::UnsupportedKey("rsa exponent"))?;
            if signature.len() != key.size() {
                return Err(invalid());
            }
            match hash {
                Hash::Sha256 => key.pkcs1v15_verify::<Sha256>(tbs, signature),
                Hash::Sha384 => key.pkcs1v15_verify::<Sha384>(tbs, signature),
                Hash::Sha512 => key.pkcs1v15_verify::<Sha512>(tbs, signature),
            }
            .map_err(|_| invalid())
        }
    }
}
