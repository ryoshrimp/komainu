//! The Document Signer certificate profile of ISO/IEC 18013-5 Annex B.1.4.

use time::Duration;
use x509_cert::Certificate;
use x509_cert::certificate::Version;
use x509_cert::der::flagset::FlagSet;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectKeyIdentifier,
};
use x509_cert::name::Name;
use x509_cert::spki::ObjectIdentifier;

use super::validate::{extension, find_extension};
use super::{X509Error, validity_of};

const COUNTRY_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.6");
const MDL_DS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.0.18013.5.1.2");
const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const PRIME256V1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");

fn country(name: &Name) -> Option<Vec<u8>> {
    name.iter()
        .find(|atv| atv.oid == COUNTRY_NAME)
        .map(|atv| atv.value.value().to_vec())
}

/// Whether a serial number is positive and at most 20 bytes.
fn serial_is_valid(cert: &Certificate) -> bool {
    let bytes = cert.tbs_certificate().serial_number().as_bytes();
    let Some(first) = bytes.first() else {
        return false;
    };
    let positive = first & 0x80 == 0 && bytes.iter().any(|b| *b != 0);
    let value_len = if *first == 0 {
        bytes.len() - 1
    } else {
        bytes.len()
    };
    positive && value_len <= 20
}

/// `certs` is the chain without the anchor, the leaf first; `anchor` is the IACA.
pub(crate) fn check_mdoc_document_signer(
    certs: &[Certificate],
    anchor: &Certificate,
) -> Result<(), X509Error> {
    let fail = |reason: &'static str| X509Error::Profile(0, reason);
    if certs.len() != 1 {
        return Err(fail(
            "the document signer must be issued by the IACA directly",
        ));
    }
    let leaf = &certs[0];
    let tbs = leaf.tbs_certificate();
    if tbs.version() != Version::V3 {
        return Err(fail("version must be v3"));
    }
    if !serial_is_valid(leaf) {
        return Err(fail("invalid serial number"));
    }
    let (not_before, not_after) =
        validity_of(leaf).ok_or_else(|| X509Error::Malformed("validity".to_owned()))?;
    if not_after - not_before > Duration::days(457) {
        return Err(fail("validity exceeds 457 days"));
    }
    match (
        country(tbs.subject()),
        country(anchor.tbs_certificate().subject()),
    ) {
        (Some(a), Some(b)) if a == b => {}
        _ => return Err(fail("countryName must match the IACA")),
    }
    let authority =
        extension::<AuthorityKeyIdentifier>(leaf)?.and_then(|(_, aki)| aki.key_identifier);
    let anchor_ski = extension::<SubjectKeyIdentifier>(anchor)?.map(|(_, ski)| ski.0);
    match (authority, anchor_ski) {
        (Some(a), Some(b)) if a.as_bytes() == b.as_bytes() => {}
        _ => return Err(fail("authorityKeyIdentifier must match the IACA")),
    }
    if extension::<SubjectKeyIdentifier>(leaf)?.is_none() {
        return Err(fail("subjectKeyIdentifier is required"));
    }
    match extension::<KeyUsage>(leaf)? {
        Some((true, usage)) if usage.0 == FlagSet::from(KeyUsages::DigitalSignature) => {}
        _ => return Err(fail("keyUsage must be critical digitalSignature only")),
    }
    match extension::<ExtendedKeyUsage>(leaf)? {
        Some((true, usage)) if usage.0.contains(&MDL_DS) => {}
        _ => return Err(fail("extKeyUsage must include mdlDS")),
    }
    if find_extension(leaf, "2.5.29.31").is_none() {
        return Err(fail("cRLDistributionPoints is required"));
    }
    if find_extension(leaf, "2.5.29.18").is_none() {
        return Err(fail("issuerAltName is required"));
    }
    let spki = tbs.subject_public_key_info();
    let is_p256 = spki.algorithm.oid == EC_PUBLIC_KEY
        && spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.decode_as::<ObjectIdentifier>().ok())
            == Some(PRIME256V1);
    if !is_p256 {
        return Err(fail("document signer key must be P-256"));
    }
    Ok(())
}
