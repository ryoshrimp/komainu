//! The subject and subject alternative names of a certificate, and how to compare them with
//! registered values.

use std::net::IpAddr;
use std::str::FromStr;

use x509_cert::Certificate;
use x509_cert::attr::AttributeTypeAndValue;
use x509_cert::der::{Decode, Encode, Tag, Tagged};
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::name::{Name, RelativeDistinguishedName};

use super::X509Error;
use super::validate::extension;
use crate::x5c::CertificateChain;

/// A distinguished name parsed from an RFC 4514 string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistinguishedName(Name);

impl DistinguishedName {
    /// Parses an RFC 4514 string (`CN=client-1,O=Example`). Attribute types are the names
    /// `x509-cert` knows (CN, O, OU, C, L, ST, STREET, DC, UID, SERIALNUMBER, ...) or dotted OIDs.
    /// A space before an attribute type (after `,` or `+`) or between a type and `=` is not
    /// allowed (RFC 4514 §3); spaces inside a value are.
    ///
    /// # Errors
    ///
    /// `X509Error::InvalidName` when the string is not a valid RFC 4514 name or has no RDN.
    pub fn parse(value: &str) -> Result<Self, X509Error> {
        let name = Name::from_str(value).map_err(|e| X509Error::InvalidName(e.to_string()))?;
        if name.is_empty() {
            return Err(X509Error::InvalidName("no RDN".to_owned()));
        }
        Ok(Self(name))
    }
}

/// The subject and subject alternative names of a certificate.
#[derive(Debug, Clone)]
pub struct CertificateIdentity {
    subject: Name,
    dns_names: Vec<String>,
    uris: Vec<String>,
    ips: Vec<IpAddr>,
    emails: Vec<String>,
}

impl CertificateIdentity {
    /// Reads the leaf of `chain`.
    ///
    /// # Errors
    ///
    /// `X509Error::Malformed` when the `subjectAltName` extension cannot be decoded.
    pub fn of_leaf(chain: &CertificateChain) -> Result<Self, X509Error> {
        let der = &chain.certificates()[0];
        let cert =
            Certificate::from_der(der).map_err(|_| X509Error::Malformed("der".to_owned()))?;
        let mut identity = Self {
            subject: cert.tbs_certificate().subject().clone(),
            dns_names: Vec::new(),
            uris: Vec::new(),
            ips: Vec::new(),
            emails: Vec::new(),
        };
        if let Some((_, SubjectAltName(names))) = extension::<SubjectAltName>(&cert)? {
            for name in names {
                match name {
                    GeneralName::DnsName(s) => identity.dns_names.push(s.to_string()),
                    GeneralName::UniformResourceIdentifier(s) => identity.uris.push(s.to_string()),
                    GeneralName::Rfc822Name(s) => identity.emails.push(s.to_string()),
                    GeneralName::IpAddress(octets) => {
                        let bytes = octets.as_bytes();
                        if let Ok(v4) = <[u8; 4]>::try_from(bytes) {
                            identity.ips.push(IpAddr::from(v4));
                        } else if let Ok(v6) = <[u8; 16]>::try_from(bytes) {
                            identity.ips.push(IpAddr::from(v6));
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(identity)
    }

    /// Whether the subject equals `dn`.
    ///
    /// The RDNs must be the same in number and in order (DER order). The attributes of an RDN
    /// match one to one in any order. Values that are both strings (`UTF8String`,
    /// `PrintableString`, `IA5String`, `TeletexString` as Latin-1, `BMPString`) are compared
    /// after trimming spaces, collapsing runs of spaces and lowercasing; other values are
    /// compared by their DER bytes.
    pub fn subject_matches(&self, dn: &DistinguishedName) -> bool {
        let mut left = self.subject.iter_rdn();
        let mut right = dn.0.iter_rdn();
        loop {
            match (left.next(), right.next()) {
                (None, None) => return true,
                (Some(a), Some(b)) if rdn_matches(a, b) => {}
                _ => return false,
            }
        }
    }

    /// Whether a dNSName equals `name`, ASCII case-insensitively. No wildcard matching.
    pub fn has_dns_name(&self, name: &str) -> bool {
        self.dns_names.iter().any(|n| n.eq_ignore_ascii_case(name))
    }

    /// Whether a uniformResourceIdentifier equals `uri` byte for byte.
    pub fn has_uri(&self, uri: &str) -> bool {
        self.uris.iter().any(|u| u == uri)
    }

    /// Whether an iPAddress equals `ip` (IPv4-mapped IPv6 is not unified).
    pub fn has_ip(&self, ip: IpAddr) -> bool {
        self.ips.contains(&ip)
    }

    /// Whether an rfc822Name equals `email`: the local part byte for byte, the domain ASCII
    /// case-insensitively.
    pub fn has_email(&self, email: &str) -> bool {
        let Some((local, domain)) = email.rsplit_once('@') else {
            return self.emails.iter().any(|e| e == email);
        };
        self.emails.iter().any(|e| {
            e.rsplit_once('@')
                .is_some_and(|(l, d)| l == local && d.eq_ignore_ascii_case(domain))
        })
    }
}

fn rdn_matches(a: &RelativeDistinguishedName, b: &RelativeDistinguishedName) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut used = vec![false; b.len()];
    a.iter().all(|x| {
        let found = b
            .iter()
            .enumerate()
            .find(|(i, y)| !used[*i] && attribute_matches(x, y));
        match found {
            Some((i, _)) => {
                used[i] = true;
                true
            }
            None => false,
        }
    })
}

fn attribute_matches(a: &AttributeTypeAndValue, b: &AttributeTypeAndValue) -> bool {
    if a.oid != b.oid {
        return false;
    }
    match (text(a), text(b)) {
        (Some(x), Some(y)) => normalize(&x) == normalize(&y),
        (None, None) => matches!((a.value.to_der(), b.value.to_der()), (Ok(x), Ok(y)) if x == y),
        _ => false,
    }
}

/// The value as a string, when its type is one that can be read as one.
fn text(attribute: &AttributeTypeAndValue) -> Option<String> {
    let value = &attribute.value;
    let bytes = value.value();
    match value.tag() {
        Tag::Utf8String | Tag::PrintableString | Tag::Ia5String => {
            std::str::from_utf8(bytes).ok().map(str::to_owned)
        }
        Tag::TeletexString => Some(bytes.iter().map(|b| char::from(*b)).collect()),
        Tag::BmpString => {
            if !bytes.len().is_multiple_of(2) {
                return None;
            }
            let units = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c));
            char::decode_utf16(units)
                .collect::<Result<String, _>>()
                .ok()
        }
        _ => None,
    }
}

fn normalize(s: &str) -> String {
    s.split(' ')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

#[cfg(test)]
mod tests {
    use x509_cert::der::asn1::Any;

    use super::*;

    fn attribute(tag: Tag, bytes: &[u8]) -> AttributeTypeAndValue {
        AttributeTypeAndValue {
            oid: "2.5.4.3".parse().unwrap(),
            value: Any::new(tag, bytes).unwrap(),
        }
    }

    #[test]
    fn reads_legacy_string_types() {
        assert_eq!(
            text(&attribute(Tag::TeletexString, &[0x63, 0xe9])).as_deref(),
            Some("c\u{e9}")
        );
        assert_eq!(
            text(&attribute(Tag::BmpString, &[0x00, 0x41, 0x00, 0x62])).as_deref(),
            Some("Ab")
        );
        assert_eq!(text(&attribute(Tag::BmpString, &[0x00, 0x41, 0x00])), None);
        assert_eq!(text(&attribute(Tag::OctetString, &[0x41])), None);
    }
}
