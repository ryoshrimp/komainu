//! A test CA that issues certificates at run time. For tests and examples only.
//!
//! Fixed certificates would expire (a Document Signer certificate is valid for at most 457
//! days), so [`TestCa`] makes them from the given time. Every function panics on failure.

use std::net::IpAddr;
use std::str::FromStr;
use std::time::SystemTime;

use p256::ecdsa::signature::{Keypair, Signer};
use rand::{TryRng, rngs::SysRng};
use sha2::Sha256;
use time::{Duration, OffsetDateTime};
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::certificate::TbsCertificate;
use x509_cert::der::asn1::{Ia5String, OctetString};
use x509_cert::der::flagset::FlagSet;
use x509_cert::der::oid::AssociatedOid;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::name::{DistributionPointName, GeneralName};
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, CrlDistributionPoints, ExtendedKeyUsage,
    IssuerAltName, KeyUsage, KeyUsages, SubjectAltName, SubjectKeyIdentifier,
    crl::dp::DistributionPoint,
};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{
    DynSignatureAlgorithmIdentifier, EncodePublicKey, ObjectIdentifier, SignatureBitStringEncoding,
    SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef,
};
use x509_cert::time::{Time, Validity};

use super::TrustAnchors;
use crate::key::{SigningInner, SigningKey, VerifyingKey};
use crate::x5c::CertificateChain;

const MDL_DS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.0.18013.5.1.2");
const UNKNOWN: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.3.4.5");

/// The key type of a [`TestCa`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestCurve {
    /// ECDSA P-256 with SHA-256.
    P256,
    /// ECDSA P-384 with SHA-384.
    P384,
    /// ECDSA P-521 with SHA-512.
    P521,
    /// RSA 3072 bits, PKCS#1 v1.5 with SHA-256.
    Rsa3072,
}

/// What is wrong with a leaf certificate made by [`TestCa::issue`].
///
/// The first group is one violation of each row of the Annex B.1.4 table that
/// `CertificateProfile::MdocDocumentSigner` checks (the other two rows follow from the issuer
/// and the key given to `issue`), the second group violates RFC 5280 checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DsViolation {
    /// Version 2 instead of 3.
    Version,
    /// A negative serial number.
    Serial,
    /// A `countryName` that differs from the one of the IACA.
    CountryMismatch,
    /// An `authorityKeyIdentifier` that is not the key identifier of the issuer.
    AuthorityKeyIdentifier,
    /// No `subjectKeyIdentifier`.
    NoSubjectKeyIdentifier,
    /// A `keyUsage` that is not critical.
    KeyUsageNotCritical,
    /// No `extKeyUsage`.
    NoExtKeyUsage,
    /// No `cRLDistributionPoints`.
    NoCrlDistributionPoints,
    /// No `issuerAltName`.
    NoIssuerAltName,
    /// `basicConstraints cA=TRUE` on the leaf.
    LeafIsCa,
    /// A `keyUsage` without `digitalSignature`.
    NoDigitalSignature,
    /// A `keyUsage` with `nonRepudiation` besides `digitalSignature`.
    ExtraKeyUsage,
    /// A critical extension that nothing knows.
    UnknownCriticalExtension,
}

/// How [`TestCa::issue`] makes a leaf certificate. The default follows Annex B.1.4.
#[derive(Debug, Clone, Default)]
pub struct DsOptions {
    /// Make a plain leaf for a `Basic` chain (as for an SD-JWT VC) instead of a Document
    /// Signer: only `subjectKeyIdentifier`, `authorityKeyIdentifier` and `keyUsage`.
    pub basic: bool,
    /// One thing to get wrong.
    pub violation: Option<DsViolation>,
    /// `notBefore` and `notAfter`, instead of `now - 1 day` and `now + 365 days`.
    pub validity: Option<(OffsetDateTime, OffsetDateTime)>,
}

/// The fields of a TLS client certificate made by [`TestCa::issue_client`] or
/// [`self_signed_client`].
#[derive(Debug, Clone)]
pub struct ClientCertOptions {
    /// RFC 4514, such as `CN=client-1,O=Example`.
    pub subject: String,
    /// dNSName entries of the `subjectAltName`.
    pub dns_names: Vec<String>,
    /// uniformResourceIdentifier entries of the `subjectAltName`.
    pub uris: Vec<String>,
    /// iPAddress entries of the `subjectAltName`.
    pub ips: Vec<IpAddr>,
    /// rfc822Name entries of the `subjectAltName`.
    pub emails: Vec<String>,
    /// `None`: no extKeyUsage. `Some(oids)`: an extKeyUsage with these dotted OIDs.
    pub extended_key_usage: Option<Vec<String>>,
    /// `notBefore` and `notAfter`, instead of `now - 1 day` and `now + 365 days`.
    pub validity: Option<(OffsetDateTime, OffsetDateTime)>,
}

impl ClientCertOptions {
    /// A certificate with this subject, no `subjectAltName` and `extKeyUsage` `clientAuth`.
    pub fn new(subject: &str) -> Self {
        Self {
            subject: subject.to_owned(),
            dns_names: Vec::new(),
            uris: Vec::new(),
            ips: Vec::new(),
            emails: Vec::new(),
            extended_key_usage: Some(vec!["1.3.6.1.5.5.7.3.2".to_owned()]),
            validity: None,
        }
    }
}

enum CaKey {
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    P521(p521::ecdsa::SigningKey),
    Rsa(rsa::pkcs1v15::SigningKey<Sha256>),
}

/// A CA made at run time: an IACA, or an intermediate CA below one.
pub struct TestCa {
    key: CaKey,
    subject: Name,
    spki: SubjectPublicKeyInfoOwned,
    certificate: Vec<u8>,
    /// The certificates to put after a certificate this CA issues (the intermediates, nearest
    /// first; never the IACA).
    above: Vec<Vec<u8>>,
}

struct StaticProfile {
    issuer: Name,
    subject: Name,
    extensions: Vec<Extension>,
}

impl BuilderProfile for StaticProfile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.issuer.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        _tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        Ok(self.extensions.clone())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Patch {
    None,
    VersionV2,
    NegativeSerial,
}

fn name(s: &str) -> Name {
    Name::from_str(s).expect("a valid name")
}

fn time(t: OffsetDateTime) -> Time {
    Time::try_from(SystemTime::from(t)).expect("a time x509 can hold")
}

fn extension<T: Encode + AssociatedOid>(value: &T, critical: bool) -> Extension {
    Extension {
        extn_id: T::OID,
        critical,
        extn_value: OctetString::new(value.to_der().expect("an encodable extension"))
            .expect("an octet string"),
    }
}

fn key_identifier(spki: &SubjectPublicKeyInfoOwned) -> SubjectKeyIdentifier {
    use x509_cert::der::referenced::OwnedToRef;
    SubjectKeyIdentifier::try_from(spki.owned_to_ref()).expect("a key identifier")
}

fn uri(s: &str) -> GeneralName {
    GeneralName::UniformResourceIdentifier(Ia5String::new(s).expect("an IA5 string"))
}

fn random_serial() -> Vec<u8> {
    let mut bytes = [0u8; 16];
    SysRng.try_fill_bytes(&mut bytes).expect("a random serial");
    bytes[0] = (bytes[0] & 0x7f) | 0x01;
    bytes.to_vec()
}

/// Wraps `content` in a DER SEQUENCE.
fn sequence(content: &[u8]) -> Vec<u8> {
    let mut out = vec![0x30];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(content);
    out
}

/// Builds the TBS certificate with the builder, changes it as `patch` says, and signs it.
fn sign<S, Sig>(
    signer: &S,
    profile: StaticProfile,
    serial: &[u8],
    validity: (OffsetDateTime, OffsetDateTime),
    spki: SubjectPublicKeyInfoOwned,
    patch: Patch,
) -> Vec<u8>
where
    S: Signer<Sig> + Keypair + DynSignatureAlgorithmIdentifier,
    S::VerifyingKey: EncodePublicKey,
    Sig: SignatureBitStringEncoding,
{
    let mut builder = CertificateBuilder::new(
        profile,
        SerialNumber::new(serial).expect("a serial number"),
        Validity::new(time(validity.0), time(validity.1)),
        spki,
    )
    .expect("a certificate builder");
    let mut tbs = builder.finalize(signer).expect("a TBS certificate");
    let header = if tbs[1] & 0x80 != 0 {
        2 + usize::from(tbs[1] & 0x7f)
    } else {
        2
    };
    // `A0 03 02 01 02` is the version v3, then the serial `02 01 xx`.
    match patch {
        Patch::None => {}
        Patch::VersionV2 => tbs[header + 4] = 0x01,
        Patch::NegativeSerial => tbs[header + 7] = 0xff,
    }
    let signature = signer
        .try_sign(&tbs)
        .expect("a signature")
        .to_bitstring()
        .expect("a bit string");
    let mut content = tbs;
    content.extend(
        signer
            .signature_algorithm_identifier()
            .expect("an algorithm identifier")
            .to_der()
            .expect("DER"),
    );
    content.extend(signature.to_der().expect("DER"));
    sequence(&content)
}

impl CaKey {
    fn generate(curve: TestCurve) -> Self {
        use p256::elliptic_curve::Generate;
        match curve {
            TestCurve::P256 => Self::P256(
                p256::ecdsa::SigningKey::try_generate_from_rng(&mut SysRng).expect("a key"),
            ),
            TestCurve::P384 => Self::P384(
                p384::ecdsa::SigningKey::try_generate_from_rng(&mut SysRng).expect("a key"),
            ),
            TestCurve::P521 => Self::P521(
                p521::ecdsa::SigningKey::try_generate_from_rng(&mut SysRng).expect("a key"),
            ),
            TestCurve::Rsa3072 => Self::Rsa(rsa::pkcs1v15::SigningKey::new(
                rsa::PrivateKey::new(&mut SysRng, 3072).expect("an RSA key"),
            )),
        }
    }

    fn spki(&self) -> SubjectPublicKeyInfoOwned {
        let der = match self {
            Self::P256(k) => k.verifying_key().to_public_key_der(),
            Self::P384(k) => k.verifying_key().to_public_key_der(),
            Self::P521(k) => k.verifying_key().to_public_key_der(),
            Self::Rsa(k) => k.verifying_key().to_public_key_der(),
        }
        .expect("a public key");
        SubjectPublicKeyInfoOwned::from_der(der.as_bytes()).expect("a public key")
    }

    fn sign(
        &self,
        profile: StaticProfile,
        serial: &[u8],
        validity: (OffsetDateTime, OffsetDateTime),
        spki: SubjectPublicKeyInfoOwned,
        patch: Patch,
    ) -> Vec<u8> {
        match self {
            Self::P256(k) => {
                sign::<_, p256::ecdsa::DerSignature>(k, profile, serial, validity, spki, patch)
            }
            Self::P384(k) => {
                sign::<_, p384::ecdsa::DerSignature>(k, profile, serial, validity, spki, patch)
            }
            Self::P521(k) => {
                sign::<_, p521::ecdsa::DerSignature>(k, profile, serial, validity, spki, patch)
            }
            Self::Rsa(k) => {
                sign::<_, rsa::pkcs1v15::Signature>(k, profile, serial, validity, spki, patch)
            }
        }
    }
}

fn pem(der: &[u8]) -> String {
    super::pem_encode("CERTIFICATE", der)
}

impl TestCa {
    /// An IACA: self-signed, `basicConstraints cA=TRUE`, `keyUsage keyCertSign, cRLSign`, a
    /// `subjectKeyIdentifier` and `countryName=JP`. Valid from `now - 1 day` for 10 years.
    pub fn iaca(curve: TestCurve, now: OffsetDateTime) -> Self {
        let key = CaKey::generate(curve);
        let spki = key.spki();
        let subject = name("CN=Test IACA,O=Komainu Test,C=JP");
        let extensions = vec![
            extension(
                &BasicConstraints {
                    ca: true,
                    path_len_constraint: None,
                },
                true,
            ),
            extension(&KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign), true),
            extension(&key_identifier(&spki), false),
        ];
        let profile = StaticProfile {
            issuer: subject.clone(),
            subject: subject.clone(),
            extensions,
        };
        let certificate = key.sign(
            profile,
            &random_serial(),
            (now - Duration::days(1), now + Duration::days(3650)),
            spki.clone(),
            Patch::None,
        );
        Self {
            key,
            subject,
            spki,
            certificate,
            above: Vec::new(),
        }
    }

    /// An intermediate CA below this one (`pathLenConstraint` 0), with the same key type.
    pub fn intermediate(&self, now: OffsetDateTime) -> Self {
        let curve = match self.key {
            CaKey::P256(_) => TestCurve::P256,
            CaKey::P384(_) => TestCurve::P384,
            CaKey::P521(_) => TestCurve::P521,
            CaKey::Rsa(_) => TestCurve::Rsa3072,
        };
        let key = CaKey::generate(curve);
        let spki = key.spki();
        let subject = name("CN=Test Intermediate CA,O=Komainu Test,C=JP");
        let extensions = vec![
            extension(
                &BasicConstraints {
                    ca: true,
                    path_len_constraint: Some(0),
                },
                true,
            ),
            extension(&KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign), true),
            extension(&key_identifier(&spki), false),
            extension(&self.authority_key_identifier(), false),
        ];
        let profile = StaticProfile {
            issuer: self.subject.clone(),
            subject: subject.clone(),
            extensions,
        };
        let certificate = self.key.sign(
            profile,
            &random_serial(),
            (now - Duration::days(1), now + Duration::days(3650)),
            spki.clone(),
            Patch::None,
        );
        let mut above = vec![certificate.clone()];
        above.extend(self.above.iter().cloned());
        Self {
            key,
            subject,
            spki,
            certificate,
            above,
        }
    }

    fn authority_key_identifier(&self) -> AuthorityKeyIdentifier {
        AuthorityKeyIdentifier {
            key_identifier: Some(key_identifier(&self.spki).0),
            ..Default::default()
        }
    }

    /// The certificate of this CA as a PEM block.
    pub fn certificate_pem(&self) -> String {
        pem(&self.certificate)
    }

    /// This CA as the only trust anchor.
    pub fn trust_anchors(&self) -> TrustAnchors {
        TrustAnchors::from_pem(&self.certificate_pem()).expect("a trust anchor")
    }

    /// A certificate for `key`, followed by the certificates of the intermediate CAs between
    /// this one and the IACA (not the IACA).
    ///
    /// By default (see `DsOptions`) it is a Document Signer certificate as in Annex B.1.4, valid
    /// from `now - 1 day` to `now + 365 days`.
    pub fn issue(
        &self,
        key: &VerifyingKey,
        options: &DsOptions,
        now: OffsetDateTime,
    ) -> CertificateChain {
        let spki = key.to_spki_der().expect("a public key");
        let subject = if options.violation == Some(DsViolation::CountryMismatch) {
            name("CN=Test Document Signer,O=Komainu Test,C=US")
        } else {
            name("CN=Test Document Signer,O=Komainu Test,C=JP")
        };
        self.issue_for(&spki, subject, options, now)
    }

    /// Issues from a certification request (a PEM `CERTIFICATE REQUEST`), taking the subject
    /// and the key from it, and returns the chain as PEM, the leaf first.
    ///
    /// The signature of the request is not checked.
    pub fn issue_csr(&self, csr_pem: &str, options: &DsOptions, now: OffsetDateTime) -> String {
        use x509_cert::der::DecodePem;
        let request = x509_cert::request::CertReq::from_pem(csr_pem.as_bytes())
            .expect("a certification request");
        let spki = request.info.public_key.to_der().expect("a public key");
        let chain = self.issue_for(&spki, request.info.subject, options, now);
        chain.certificates().iter().map(|der| pem(der)).collect()
    }

    /// A TLS client certificate for `key` (keyUsage digitalSignature, a SAN when any name is
    /// given), followed by the intermediate CAs below the IACA.
    pub fn issue_client(
        &self,
        key: &VerifyingKey,
        options: &ClientCertOptions,
        now: OffsetDateTime,
    ) -> CertificateChain {
        let spki = SubjectPublicKeyInfoOwned::from_der(&key.to_spki_der().expect("a public key"))
            .expect("a public key");
        let mut extensions = vec![
            extension(&key_identifier(&spki), false),
            extension(&self.authority_key_identifier(), false),
        ];
        extensions.extend(client_extensions(options));
        let profile = StaticProfile {
            issuer: self.subject.clone(),
            subject: name(&options.subject),
            extensions,
        };
        let leaf = self.key.sign(
            profile,
            &random_serial(),
            client_validity(options, now),
            spki,
            Patch::None,
        );
        let mut certificates = vec![leaf];
        certificates.extend(self.above.iter().cloned());
        CertificateChain::from_der(certificates).expect("a certificate chain")
    }

    fn issue_for(
        &self,
        spki_der: &[u8],
        subject: Name,
        options: &DsOptions,
        now: OffsetDateTime,
    ) -> CertificateChain {
        let spki = SubjectPublicKeyInfoOwned::from_der(spki_der).expect("a public key");
        let violation = options.violation;
        let mdoc = !options.basic;
        let mut extensions = Vec::new();
        if violation != Some(DsViolation::NoSubjectKeyIdentifier) {
            extensions.push(extension(&key_identifier(&spki), false));
        }
        let authority = if violation == Some(DsViolation::AuthorityKeyIdentifier) {
            AuthorityKeyIdentifier {
                key_identifier: Some(OctetString::new([0x42u8; 20]).expect("an octet string")),
                ..Default::default()
            }
        } else {
            self.authority_key_identifier()
        };
        extensions.push(extension(&authority, false));
        let usage = if violation == Some(DsViolation::NoDigitalSignature) {
            KeyUsage(FlagSet::from(KeyUsages::KeyEncipherment))
        } else if violation == Some(DsViolation::ExtraKeyUsage) {
            KeyUsage(KeyUsages::DigitalSignature | KeyUsages::NonRepudiation)
        } else {
            KeyUsage(FlagSet::from(KeyUsages::DigitalSignature))
        };
        extensions.push(extension(
            &usage,
            violation != Some(DsViolation::KeyUsageNotCritical),
        ));
        if mdoc {
            if violation != Some(DsViolation::NoExtKeyUsage) {
                extensions.push(extension(&ExtendedKeyUsage(vec![MDL_DS]), true));
            }
            if violation != Some(DsViolation::NoCrlDistributionPoints) {
                extensions.push(extension(
                    &CrlDistributionPoints(vec![DistributionPoint {
                        distribution_point: Some(DistributionPointName::FullName(vec![uri(
                            "https://example.test/iaca.crl",
                        )])),
                        reasons: None,
                        crl_issuer: None,
                    }]),
                    false,
                ));
            }
            if violation != Some(DsViolation::NoIssuerAltName) {
                extensions.push(extension(
                    &IssuerAltName(vec![uri("https://example.test/iaca")]),
                    false,
                ));
            }
        }
        if violation == Some(DsViolation::LeafIsCa) {
            extensions.push(extension(
                &BasicConstraints {
                    ca: true,
                    path_len_constraint: None,
                },
                true,
            ));
        }
        if violation == Some(DsViolation::UnknownCriticalExtension) {
            extensions.push(Extension {
                extn_id: UNKNOWN,
                critical: true,
                extn_value: OctetString::new([0x05, 0x00]).expect("an octet string"),
            });
        }
        let (serial, patch) = match violation {
            Some(DsViolation::Serial) => (vec![0x01], Patch::NegativeSerial),
            Some(DsViolation::Version) => (random_serial(), Patch::VersionV2),
            _ => (random_serial(), Patch::None),
        };
        let validity = options
            .validity
            .unwrap_or((now - Duration::days(1), now + Duration::days(365)));
        let profile = StaticProfile {
            issuer: self.subject.clone(),
            subject,
            extensions,
        };
        let leaf = self.key.sign(profile, &serial, validity, spki, patch);
        let mut certificates = vec![leaf];
        certificates.extend(self.above.iter().cloned());
        CertificateChain::from_der(certificates).expect("a certificate chain")
    }
}

fn client_validity(
    options: &ClientCertOptions,
    now: OffsetDateTime,
) -> (OffsetDateTime, OffsetDateTime) {
    options
        .validity
        .unwrap_or((now - Duration::days(1), now + Duration::days(365)))
}

/// `keyUsage`, `extKeyUsage` and `subjectAltName` of a TLS client certificate.
fn client_extensions(options: &ClientCertOptions) -> Vec<Extension> {
    let mut extensions = vec![extension(
        &KeyUsage(FlagSet::from(KeyUsages::DigitalSignature)),
        true,
    )];
    if let Some(oids) = &options.extended_key_usage {
        let oids = oids
            .iter()
            .map(|oid| ObjectIdentifier::new(oid).expect("a dotted OID"))
            .collect();
        extensions.push(extension(&ExtendedKeyUsage(oids), false));
    }
    let mut names = Vec::new();
    for dns in &options.dns_names {
        names.push(GeneralName::DnsName(
            Ia5String::new(dns).expect("an IA5 string"),
        ));
    }
    for u in &options.uris {
        names.push(uri(u));
    }
    for ip in &options.ips {
        names.push(GeneralName::from(*ip));
    }
    for email in &options.emails {
        names.push(GeneralName::Rfc822Name(
            Ia5String::new(email).expect("an IA5 string"),
        ));
    }
    if !names.is_empty() {
        extensions.push(extension(&SubjectAltName(names), false));
    }
    extensions
}

/// A self-signed TLS client certificate of `key` (not a CA, keyUsage digitalSignature).
pub fn self_signed_client(
    key: &SigningKey,
    options: &ClientCertOptions,
    now: OffsetDateTime,
) -> Vec<u8> {
    let signer = match &key.inner {
        SigningInner::Ec(k) => CaKey::P256(k.clone()),
        SigningInner::Rsa(k) => CaKey::Rsa(rsa::pkcs1v15::SigningKey::new(k.clone())),
    };
    let spki = signer.spki();
    let subject = name(&options.subject);
    let mut extensions = vec![extension(&key_identifier(&spki), false)];
    extensions.extend(client_extensions(options));
    let profile = StaticProfile {
        issuer: subject.clone(),
        subject,
        extensions,
    };
    signer.sign(
        profile,
        &random_serial(),
        client_validity(options, now),
        spki,
        Patch::None,
    )
}
