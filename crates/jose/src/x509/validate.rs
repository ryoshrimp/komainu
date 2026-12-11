//! Validation of a certificate chain up to a trust anchor (the main points of RFC 5280 §6).

use time::OffsetDateTime;
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages};
use x509_cert::spki::ObjectIdentifier;

use super::profile::check_mdoc_document_signer;
use super::signature::verify_certificate;
use super::{CertificateProfile, TrustAnchors, X509Error, validity_of};
use crate::x5c::CertificateChain;

const CLIENT_AUTH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2");
const ANY_EXTENDED_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37.0");

/// Extensions that are understood (a critical extension not in this list is rejected).
/// `nameConstraints` is deliberately absent: it is not supported, so a critical one is rejected.
const KNOWN_EXTENSIONS: [&str; 9] = [
    "2.5.29.19", // basicConstraints
    "2.5.29.15", // keyUsage
    "2.5.29.37", // extKeyUsage
    "2.5.29.14", // subjectKeyIdentifier
    "2.5.29.35", // authorityKeyIdentifier
    "2.5.29.17", // subjectAltName
    "2.5.29.18", // issuerAltName
    "2.5.29.31", // cRLDistributionPoints
    "2.5.29.32", // certificatePolicies
];

/// A certificate chain that passed [`validate_chain`].
#[derive(Debug, Clone)]
pub struct ValidatedChain {
    chain: CertificateChain,
    subject: String,
    issuer: String,
}

impl ValidatedChain {
    /// The chain without the trailing certificates that are trust anchors; the leaf first.
    pub fn chain(&self) -> &CertificateChain {
        &self.chain
    }

    /// The `notBefore` of the leaf.
    pub fn not_before(&self) -> OffsetDateTime {
        self.chain.not_before()
    }

    /// The `notAfter` of the leaf.
    pub fn not_after(&self) -> OffsetDateTime {
        self.chain.not_after()
    }

    /// The subject of the leaf, as an RFC 4514 string.
    pub fn subject(&self) -> String {
        self.subject.clone()
    }

    /// The issuer of the leaf, as an RFC 4514 string.
    pub fn issuer(&self) -> String {
        self.issuer.clone()
    }
}

pub(crate) fn extension<'a, T>(cert: &'a Certificate) -> Result<Option<(bool, T)>, X509Error>
where
    T: Decode<'a> + x509_cert::der::oid::AssociatedOid,
{
    cert.tbs_certificate()
        .get_extension::<T>()
        .map_err(|_| X509Error::Malformed("extension".to_owned()))
}

pub(crate) fn find_extension<'a>(
    cert: &'a Certificate,
    oid: &str,
) -> Option<&'a x509_cert::ext::Extension> {
    cert.tbs_certificate()
        .extensions()?
        .iter()
        .find(|e| e.extn_id.to_string() == oid)
}

fn name_der(name: &x509_cert::name::Name) -> Result<Vec<u8>, X509Error> {
    name.to_der()
        .map_err(|_| X509Error::Malformed("name".to_owned()))
}

fn check_critical_extensions(cert: &Certificate, depth: usize) -> Result<(), X509Error> {
    let Some(extensions) = cert.tbs_certificate().extensions() else {
        return Ok(());
    };
    for e in extensions {
        if e.critical && !KNOWN_EXTENSIONS.contains(&e.extn_id.to_string().as_str()) {
            return Err(X509Error::Profile(depth, "unknown critical extension"));
        }
    }
    Ok(())
}

fn check_time(cert: &Certificate, depth: usize, now: OffsetDateTime) -> Result<(), X509Error> {
    let (not_before, not_after) =
        validity_of(cert).ok_or_else(|| X509Error::Malformed("validity".to_owned()))?;
    if now < not_before || now > not_after {
        return Err(X509Error::NotValidAtTime(depth));
    }
    Ok(())
}

/// `cas_below` is the number of intermediate CA certificates between the leaf and `cert`.
fn check_ca(cert: &Certificate, depth: usize, cas_below: usize) -> Result<(), X509Error> {
    let Some((_, constraints)) = extension::<BasicConstraints>(cert)? else {
        return Err(X509Error::Profile(depth, "not a CA"));
    };
    if !constraints.ca {
        return Err(X509Error::Profile(depth, "not a CA"));
    }
    if let Some((_, usage)) = extension::<KeyUsage>(cert)?
        && !usage.0.contains(KeyUsages::KeyCertSign)
    {
        return Err(X509Error::Profile(depth, "not a CA"));
    }
    if let Some(max) = constraints.path_len_constraint
        && cas_below > usize::from(max)
    {
        return Err(X509Error::Profile(depth, "path length exceeded"));
    }
    Ok(())
}

fn check_leaf(cert: &Certificate) -> Result<(), X509Error> {
    if let Some((_, constraints)) = extension::<BasicConstraints>(cert)?
        && constraints.ca
    {
        return Err(X509Error::Profile(0, "end-entity is a CA"));
    }
    match extension::<KeyUsage>(cert)? {
        Some((_, usage)) if usage.0.contains(KeyUsages::DigitalSignature) => Ok(()),
        _ => Err(X509Error::Profile(0, "digitalSignature is required")),
    }
}

fn check_tls_client(cert: &Certificate) -> Result<(), X509Error> {
    match extension::<ExtendedKeyUsage>(cert)? {
        Some((_, usage))
            if !usage.0.contains(&CLIENT_AUTH) && !usage.0.contains(&ANY_EXTENDED_KEY_USAGE) =>
        {
            Err(X509Error::Profile(
                0,
                "extKeyUsage does not allow clientAuth",
            ))
        }
        _ => Ok(()),
    }
}

/// Validates `chain` (the leaf first) against `anchors` at `now`.
///
/// Trailing certificates of `chain` that are trust anchors themselves (same DER) are dropped.
/// The remaining ones must each be signed by the next one, the last by a trust anchor;
/// the issuer and subject names must match; every certificate (and the anchor) must be valid at
/// `now`; the certificates above the leaf and the anchor must be CAs (`basicConstraints`,
/// `keyUsage` if present, `pathLenConstraint`); the leaf must not be a CA and must allow
/// `digitalSignature`; no certificate may carry an unknown critical extension.
/// `profile` adds the checks of that profile on the leaf.
///
/// Revocation is not checked.
pub fn validate_chain(
    chain: &CertificateChain,
    anchors: &TrustAnchors,
    profile: CertificateProfile,
    now: OffsetDateTime,
) -> Result<ValidatedChain, X509Error> {
    let ders = chain.certificates();
    let mut count = ders.len();
    while count > 0 && anchors.contains_der(&ders[count - 1]) {
        count -= 1;
    }
    if count == 0 {
        return Err(X509Error::Malformed("no end-entity certificate".to_owned()));
    }
    let certs = ders[..count]
        .iter()
        .map(|der| Certificate::from_der(der).map_err(|_| X509Error::Malformed("der".to_owned())))
        .collect::<Result<Vec<_>, _>>()?;

    // The chain, from the leaf up.
    for i in 0..count - 1 {
        let issuer = &certs[i + 1];
        if name_der(certs[i].tbs_certificate().issuer())?
            != name_der(issuer.tbs_certificate().subject())?
        {
            return Err(X509Error::UntrustedChain);
        }
        verify_certificate(
            &certs[i],
            &ders[i],
            issuer.tbs_certificate().subject_public_key_info(),
            i,
        )?;
    }

    // The anchor that issued the last certificate.
    let last = count - 1;
    let issuer_name = name_der(certs[last].tbs_certificate().issuer())?;
    let mut candidates = Vec::new();
    for anchor in anchors.certificates() {
        if name_der(anchor.tbs_certificate().subject())? == issuer_name {
            candidates.push(anchor);
        }
    }
    if candidates.is_empty() {
        return Err(X509Error::UntrustedChain);
    }
    let mut first_error = None;
    let mut anchor = None;
    for candidate in candidates {
        match verify_certificate(
            &certs[last],
            &ders[last],
            candidate.tbs_certificate().subject_public_key_info(),
            last,
        ) {
            Ok(()) => {
                anchor = Some(candidate);
                break;
            }
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }
    let Some(anchor) = anchor else {
        return Err(first_error.unwrap_or(X509Error::InvalidSignature(last)));
    };

    for (depth, cert) in certs.iter().enumerate() {
        check_time(cert, depth, now)?;
    }
    check_time(anchor, count, now)?;

    for (depth, cert) in certs.iter().enumerate().skip(1) {
        check_ca(cert, depth, depth - 1)?;
    }
    check_ca(anchor, count, count - 1)?;
    check_leaf(&certs[0])?;
    if profile == CertificateProfile::TlsClient {
        check_tls_client(&certs[0])?;
    }
    for (depth, cert) in certs.iter().enumerate() {
        check_critical_extensions(cert, depth)?;
    }
    check_critical_extensions(anchor, count)?;

    if profile == CertificateProfile::MdocDocumentSigner {
        check_mdoc_document_signer(&certs, anchor)?;
    }

    let leaf = &certs[0];
    let kept = CertificateChain::from_der(ders[..count].iter().cloned())
        .map_err(|_| X509Error::Malformed("chain".to_owned()))?;
    Ok(ValidatedChain {
        chain: kept,
        subject: leaf.tbs_certificate().subject().to_string(),
        issuer: leaf.tbs_certificate().issuer().to_string(),
    })
}
