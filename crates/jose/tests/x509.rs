//! `x509`: CSR, trust anchors, chain validation and the Document Signer profile.

use komainu_jose::x509::test_util::{
    ClientCertOptions, DsOptions, DsViolation, TestCa, TestCurve, self_signed_client,
};
use komainu_jose::x509::{
    CertificateIdentity, CertificateProfile, DistinguishedName, TrustAnchors, X509Error,
    certificate_signing_request, validate_chain,
};
use komainu_jose::{CertificateChain, SigningKey};
use p256::ecdsa::signature::Verifier;
use proptest::prelude::*;
use time::{Duration, OffsetDateTime};
use x509_cert::der::{Decode, Encode};
use x509_cert::request::CertReq;

const CURVES: [TestCurve; 4] = [
    TestCurve::P256,
    TestCurve::P384,
    TestCurve::P521,
    TestCurve::Rsa3072,
];

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

fn ds_key() -> SigningKey {
    SigningKey::generate_es256().unwrap()
}

#[test]
fn csr_is_signed_by_its_own_key() {
    let key = ds_key();
    let csr = certificate_signing_request(&key, "CN=Example DS,O=Example,C=JP").unwrap();
    assert!(
        csr.to_pem()
            .starts_with("-----BEGIN CERTIFICATE REQUEST-----")
    );
    let request = CertReq::from_der(csr.to_der()).unwrap();
    assert_eq!(
        request.info.subject.to_string(),
        "CN=Example DS,O=Example,C=JP"
    );
    assert!(request.info.attributes.is_empty());
    let spki = request.info.public_key.to_der().unwrap();
    assert_eq!(spki, key.verifying_key().to_spki_der().unwrap());
    let public = p256::ecdsa::VerifyingKey::from_sec1_bytes(
        request.info.public_key.subject_public_key.raw_bytes(),
    )
    .unwrap();
    let signature =
        p256::ecdsa::Signature::from_der(request.signature.as_bytes().unwrap()).unwrap();
    public
        .verify(&request.info.to_der().unwrap(), &signature)
        .unwrap();
}

#[test]
fn csr_rejects_rsa_and_bad_names() {
    let rsa = SigningKey::generate_rsa(komainu_jose::RsaKeySize::Bits2048).unwrap();
    assert!(matches!(
        certificate_signing_request(&rsa, "CN=x"),
        Err(X509Error::UnsupportedKey(_))
    ));
    assert!(matches!(
        certificate_signing_request(&ds_key(), "not a name"),
        Err(X509Error::InvalidName(_))
    ));
}

#[test]
fn trust_anchors_from_pem_and_der() {
    let ca = TestCa::iaca(TestCurve::P256, now());
    let other = TestCa::iaca(TestCurve::P384, now());
    let both = format!("{}{}", ca.certificate_pem(), other.certificate_pem());
    assert_eq!(TrustAnchors::from_pem(&both).unwrap().len(), 2);
    assert!(matches!(
        TrustAnchors::from_pem(""),
        Err(X509Error::Malformed(_))
    ));
    assert!(TrustAnchors::from_der(&[]).is_err());
    assert!(TrustAnchors::from_der(&[vec![1, 2, 3]]).is_err());
}

#[test]
fn every_issuer_key_type_validates() {
    for curve in CURVES {
        let now = now();
        let ca = TestCa::iaca(curve, now);
        let key = ds_key();
        let chain = ca.issue(&key.verifying_key(), &DsOptions::default(), now);
        let validated = validate_chain(
            &chain,
            &ca.trust_anchors(),
            CertificateProfile::MdocDocumentSigner,
            now,
        )
        .unwrap_or_else(|e| panic!("{curve:?}: {e}"));
        assert_eq!(
            validated.subject(),
            "CN=Test Document Signer,O=Komainu Test,C=JP"
        );
        assert_eq!(validated.issuer(), "CN=Test IACA,O=Komainu Test,C=JP");
        assert_eq!(validated.chain().certificates(), chain.certificates());
        assert_eq!(validated.not_before(), chain.not_before());
        assert_eq!(validated.not_after(), chain.not_after());
        assert!(validated.not_before() < now && now < validated.not_after());
        assert_eq!(validated.chain().leaf_key(), &key.verifying_key());
        // Basic accepts the same chain.
        validate_chain(&chain, &ca.trust_anchors(), CertificateProfile::Basic, now).unwrap();
    }
}

#[test]
fn csr_to_certificate_round_trip() {
    let now = now();
    let ca = TestCa::iaca(TestCurve::P256, now);
    let key = ds_key();
    let csr = certificate_signing_request(&key, "CN=Example DS,O=Example,C=JP").unwrap();
    let pem = ca.issue_csr(&csr.to_pem(), &DsOptions::default(), now);
    let chain = CertificateChain::from_pem(&pem).unwrap();
    let validated = validate_chain(
        &chain,
        &ca.trust_anchors(),
        CertificateProfile::MdocDocumentSigner,
        now,
    )
    .unwrap();
    assert_eq!(validated.subject(), "CN=Example DS,O=Example,C=JP");
    assert_eq!(chain.leaf_key(), &key.verifying_key());
}

#[test]
fn intermediate_chain_validates_and_anchor_is_dropped() {
    for curve in CURVES {
        let now = now();
        let root = TestCa::iaca(curve, now);
        let middle = root.intermediate(now);
        let chain = middle.issue(
            &ds_key().verifying_key(),
            &DsOptions {
                basic: true,
                ..Default::default()
            },
            now,
        );
        assert_eq!(chain.certificates().len(), 2);
        let anchors = root.trust_anchors();
        let validated = validate_chain(&chain, &anchors, CertificateProfile::Basic, now).unwrap();
        assert_eq!(validated.chain().certificates().len(), 2);
        // The anchor appended to the chain is dropped.
        let mut with_anchor: Vec<Vec<u8>> = chain.certificates().to_vec();
        with_anchor.push(
            x509_cert::Certificate::load_pem_chain(root.certificate_pem().as_bytes()).unwrap()[0]
                .to_der()
                .unwrap(),
        );
        let validated = validate_chain(
            &CertificateChain::from_der(with_anchor).unwrap(),
            &anchors,
            CertificateProfile::Basic,
            now,
        )
        .unwrap();
        assert_eq!(validated.chain().certificates(), chain.certificates());
        // The mdoc profile wants the DS issued by the IACA directly.
        assert!(matches!(
            validate_chain(
                &chain,
                &anchors,
                CertificateProfile::MdocDocumentSigner,
                now
            ),
            Err(X509Error::Profile(
                0,
                "the document signer must be issued by the IACA directly"
            ))
        ));
    }
}

#[test]
fn an_intermediate_cannot_issue_another_ca() {
    let now = now();
    let root = TestCa::iaca(TestCurve::P256, now);
    let middle = root.intermediate(now);
    let lower = middle.intermediate(now);
    let chain = lower.issue(
        &ds_key().verifying_key(),
        &DsOptions {
            basic: true,
            ..Default::default()
        },
        now,
    );
    assert!(matches!(
        validate_chain(
            &chain,
            &root.trust_anchors(),
            CertificateProfile::Basic,
            now
        ),
        Err(X509Error::Profile(_, "path length exceeded"))
    ));
}

#[test]
fn untrusted_and_tampered_chains_fail() {
    let now = now();
    let ca = TestCa::iaca(TestCurve::P256, now);
    let other = TestCa::iaca(TestCurve::P256, now);
    let chain = ca.issue(&ds_key().verifying_key(), &DsOptions::default(), now);
    // Same name, other key.
    assert!(matches!(
        validate_chain(
            &chain,
            &other.trust_anchors(),
            CertificateProfile::Basic,
            now
        ),
        Err(X509Error::InvalidSignature(0))
    ));
    // Another name.
    let mid = TestCa::iaca(TestCurve::P384, now).intermediate(now);
    assert!(matches!(
        validate_chain(&chain, &mid.trust_anchors(), CertificateProfile::Basic, now),
        Err(X509Error::UntrustedChain)
    ));
    // A flipped bit in the leaf.
    let mut der = chain.certificates()[0].clone();
    let at = der.len() / 2;
    der[at] ^= 0x01;
    if let Ok(tampered) = CertificateChain::from_der([der]) {
        assert!(
            validate_chain(
                &tampered,
                &ca.trust_anchors(),
                CertificateProfile::Basic,
                now
            )
            .is_err()
        );
    }
}

#[test]
fn validity_is_checked_at_the_given_time() {
    let now = now();
    let ca = TestCa::iaca(TestCurve::P256, now - Duration::days(60));
    let options = DsOptions {
        validity: Some((now - Duration::days(30), now - Duration::days(10))),
        ..Default::default()
    };
    let chain = ca.issue(&ds_key().verifying_key(), &options, now);
    let anchors = ca.trust_anchors();
    assert!(matches!(
        validate_chain(&chain, &anchors, CertificateProfile::Basic, now),
        Err(X509Error::NotValidAtTime(0))
    ));
    validate_chain(
        &chain,
        &anchors,
        CertificateProfile::Basic,
        now - Duration::days(20),
    )
    .unwrap();
    assert!(matches!(
        validate_chain(
            &chain,
            &anchors,
            CertificateProfile::Basic,
            now - Duration::days(40)
        ),
        Err(X509Error::NotValidAtTime(0))
    ));
    // The IACA is checked too.
    let far = now + Duration::days(4000);
    let fresh = ca.issue(
        &ds_key().verifying_key(),
        &DsOptions {
            validity: Some((far, far + Duration::days(10))),
            ..Default::default()
        },
        now,
    );
    assert!(matches!(
        validate_chain(
            &fresh,
            &anchors,
            CertificateProfile::Basic,
            far + Duration::days(1)
        ),
        Err(X509Error::NotValidAtTime(1))
    ));
}

#[test]
fn each_profile_violation_is_reported_and_basic_still_passes() {
    let table = [
        (DsViolation::Version, "version must be v3"),
        (DsViolation::Serial, "invalid serial number"),
        (
            DsViolation::CountryMismatch,
            "countryName must match the IACA",
        ),
        (
            DsViolation::AuthorityKeyIdentifier,
            "authorityKeyIdentifier must match the IACA",
        ),
        (
            DsViolation::NoSubjectKeyIdentifier,
            "subjectKeyIdentifier is required",
        ),
        (
            DsViolation::ExtraKeyUsage,
            "keyUsage must be critical digitalSignature only",
        ),
        (
            DsViolation::KeyUsageNotCritical,
            "keyUsage must be critical digitalSignature only",
        ),
        (DsViolation::NoExtKeyUsage, "extKeyUsage must include mdlDS"),
        (
            DsViolation::NoCrlDistributionPoints,
            "cRLDistributionPoints is required",
        ),
        (DsViolation::NoIssuerAltName, "issuerAltName is required"),
    ];
    let now = now();
    let ca = TestCa::iaca(TestCurve::P256, now);
    let anchors = ca.trust_anchors();
    for (violation, message) in table {
        let options = DsOptions {
            violation: Some(violation),
            ..Default::default()
        };
        let chain = ca.issue(&ds_key().verifying_key(), &options, now);
        assert_eq!(
            validate_chain(
                &chain,
                &anchors,
                CertificateProfile::MdocDocumentSigner,
                now
            )
            .unwrap_err(),
            X509Error::Profile(0, message),
            "{violation:?}"
        );
        if !matches!(violation, DsViolation::Version | DsViolation::Serial) {
            validate_chain(&chain, &anchors, CertificateProfile::Basic, now)
                .unwrap_or_else(|e| panic!("{violation:?}: {e}"));
        }
    }
}

#[test]
fn validity_over_457_days_and_non_p256_key_violate_the_profile() {
    let now = now();
    let ca = TestCa::iaca(TestCurve::P256, now);
    let anchors = ca.trust_anchors();
    let long = DsOptions {
        validity: Some((now - Duration::days(1), now + Duration::days(500))),
        ..Default::default()
    };
    let chain = ca.issue(&ds_key().verifying_key(), &long, now);
    assert_eq!(
        validate_chain(
            &chain,
            &anchors,
            CertificateProfile::MdocDocumentSigner,
            now
        )
        .unwrap_err(),
        X509Error::Profile(0, "validity exceeds 457 days")
    );
    validate_chain(&chain, &anchors, CertificateProfile::Basic, now).unwrap();
    // A P-256 key is the only one an mdoc signer may use; the key of the leaf here is RSA.
    let rsa = SigningKey::generate_rsa(komainu_jose::RsaKeySize::Bits2048).unwrap();
    let chain = ca.issue(&rsa.verifying_key(), &DsOptions::default(), now);
    assert_eq!(
        validate_chain(
            &chain,
            &anchors,
            CertificateProfile::MdocDocumentSigner,
            now
        )
        .unwrap_err(),
        X509Error::Profile(0, "document signer key must be P-256")
    );
    validate_chain(&chain, &anchors, CertificateProfile::Basic, now).unwrap();
}

#[test]
fn rfc5280_violations_fail_in_basic_too() {
    let now = now();
    let ca = TestCa::iaca(TestCurve::P256, now);
    let anchors = ca.trust_anchors();
    for (violation, message) in [
        (DsViolation::LeafIsCa, "end-entity is a CA"),
        (
            DsViolation::NoDigitalSignature,
            "digitalSignature is required",
        ),
        (
            DsViolation::UnknownCriticalExtension,
            "unknown critical extension",
        ),
    ] {
        let options = DsOptions {
            violation: Some(violation),
            ..Default::default()
        };
        let chain = ca.issue(&ds_key().verifying_key(), &options, now);
        assert_eq!(
            validate_chain(&chain, &anchors, CertificateProfile::Basic, now).unwrap_err(),
            X509Error::Profile(0, message),
            "{violation:?}"
        );
    }
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        let _ = TrustAnchors::from_der(std::slice::from_ref(&bytes));
        let _ = TrustAnchors::from_pem(&String::from_utf8_lossy(&bytes));
        let now = OffsetDateTime::now_utc();
        let ca = TestCa::iaca(TestCurve::P256, now);
        if let Ok(chain) = CertificateChain::from_der([bytes.clone()]) {
            let _ = validate_chain(&chain, &ca.trust_anchors(), CertificateProfile::MdocDocumentSigner, now);
        }
        if let Ok(anchors) = TrustAnchors::from_der(&[bytes]) {
            let chain = ca.issue(&ds_key().verifying_key(), &DsOptions::default(), now);
            let _ = validate_chain(&chain, &anchors, CertificateProfile::Basic, now);
        }
    }

    #[test]
    fn mutated_certificates_never_panic(position in 0usize..2000, value in any::<u8>()) {
        let now = OffsetDateTime::now_utc();
        let ca = TestCa::iaca(TestCurve::P256, now);
        let chain = ca.issue(&ds_key().verifying_key(), &DsOptions::default(), now);
        let mut der = chain.certificates()[0].clone();
        let at = position % der.len();
        der[at] = value;
        if let Ok(chain) = CertificateChain::from_der([der]) {
            let _ = validate_chain(&chain, &ca.trust_anchors(), CertificateProfile::MdocDocumentSigner, now);
        }
    }
}

fn client_identity(options: &ClientCertOptions) -> CertificateIdentity {
    let now = now();
    let ca = TestCa::iaca(TestCurve::P256, now);
    let chain = ca.issue_client(&ds_key().verifying_key(), options, now);
    CertificateIdentity::of_leaf(&chain).unwrap()
}

fn dn(value: &str) -> DistinguishedName {
    DistinguishedName::parse(value).unwrap()
}

#[test]
fn distinguished_name_parse() {
    assert!(DistinguishedName::parse("CN=client-1,O=Example").is_ok());
    for bad in ["", "CN", "XX=1", "CN=client-1, O=Example", "CN =client-1"] {
        assert!(
            matches!(
                DistinguishedName::parse(bad),
                Err(X509Error::InvalidName(_))
            ),
            "{bad:?}"
        );
    }
}

#[test]
fn subject_matching() {
    let id = client_identity(&ClientCertOptions::new("CN=client-1,O=Example"));
    assert!(id.subject_matches(&dn("cn=Client-1,o=example")));
    assert!(id.subject_matches(&dn("CN=client-1,O=Example")));
    assert!(!id.subject_matches(&dn("CN=client-2,O=Example")));
    assert!(!id.subject_matches(&dn("CN=client-1")));
    assert!(!id.subject_matches(&dn("O=Example,CN=client-1")));

    let multi = client_identity(&ClientCertOptions::new("CN=a+UID=b"));
    assert!(multi.subject_matches(&dn("UID=b+CN=a")));
    assert!(!multi.subject_matches(&dn("CN=a")));
    assert!(!multi.subject_matches(&dn("UID=b+CN=c")));

    let spaced = client_identity(&ClientCertOptions::new("CN=client  1,O=Example"));
    assert!(spaced.subject_matches(&dn("CN=client 1,O=Example")));
}

#[test]
fn san_matching() {
    let mut options = ClientCertOptions::new("CN=c");
    options.dns_names = vec!["client.example.com".to_owned(), "*.example.com".to_owned()];
    options.uris = vec!["https://client.example.com/id".to_owned()];
    options.ips = vec!["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()];
    options.emails = vec!["User@Example.com".to_owned()];
    let id = client_identity(&options);
    assert!(id.has_dns_name("Client.Example.COM"));
    assert!(id.has_dns_name("*.example.com"));
    assert!(!id.has_dns_name("a.example.com"));
    assert!(id.has_uri("https://client.example.com/id"));
    assert!(!id.has_uri("https://CLIENT.example.com/id"));
    assert!(id.has_ip("192.0.2.1".parse().unwrap()));
    assert!(id.has_ip("2001:db8::1".parse().unwrap()));
    assert!(!id.has_ip("::ffff:192.0.2.1".parse().unwrap()));
    assert!(id.has_email("User@example.COM"));
    assert!(!id.has_email("user@example.com"));

    let none = client_identity(&ClientCertOptions::new("CN=c"));
    assert!(!none.has_dns_name("client.example.com"));
}

#[test]
fn tls_client_profile_checks_extended_key_usage() {
    let now = now();
    let ca = TestCa::iaca(TestCurve::P256, now);
    let key = ds_key().verifying_key();
    let check = |eku: Option<Vec<&str>>| {
        let mut options = ClientCertOptions::new("CN=c");
        options.extended_key_usage = eku.map(|v| v.into_iter().map(str::to_owned).collect());
        let chain = ca.issue_client(&key, &options, now);
        validate_chain(
            &chain,
            &ca.trust_anchors(),
            CertificateProfile::TlsClient,
            now,
        )
    };
    assert!(check(None).is_ok());
    assert!(check(Some(vec!["1.3.6.1.5.5.7.3.2"])).is_ok());
    assert!(check(Some(vec!["2.5.29.37.0"])).is_ok());
    assert!(check(Some(vec!["1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2"])).is_ok());
    assert!(matches!(
        check(Some(vec!["1.3.6.1.5.5.7.3.1"])),
        Err(X509Error::Profile(0, _))
    ));
}

#[test]
fn self_signed_client_reads_and_is_not_validated_as_a_chain() {
    let now = now();
    for key in [
        ds_key(),
        SigningKey::generate_rsa(komainu_jose::RsaKeySize::Bits2048).unwrap(),
    ] {
        let der = self_signed_client(&key, &ClientCertOptions::new("CN=self"), now);
        let chain = CertificateChain::from_der([der.clone()]).unwrap();
        let anchors = TrustAnchors::from_der(&[der]).unwrap();
        // The only certificate is the anchor itself, so there is no end-entity left.
        assert!(validate_chain(&chain, &anchors, CertificateProfile::TlsClient, now).is_err());
        assert_eq!(chain.leaf_key(), &key.verifying_key());
        assert!(
            CertificateIdentity::of_leaf(&chain)
                .unwrap()
                .subject_matches(&dn("CN=self"))
        );
    }
}
