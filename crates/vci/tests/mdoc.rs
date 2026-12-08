use std::sync::Arc;

use komainu_cose::cbor::Value;
use komainu_jose::x509::test_util::{DsOptions, TestCa, TestCurve};
use komainu_vci::{
    BoxFuture, CertificateChain, CredentialConfiguration, CredentialData, CredentialDataError,
    CredentialDataRequest, CredentialDataSource, CredentialEndpoint, CredentialEndpointError,
    CredentialIssuance, CredentialIssuerMetadata, CredentialSigningAlg, KeySigner, NonceIssuer,
    NonceKey, SigningKey,
};
use time::{Duration, OffsetDateTime};

const ISSUER: &str = "https://issuer.example";
const DOCTYPE: &str = "org.iso.18013.5.1.mDL";
const NS: &str = "org.iso.18013.5.1";
const NOW: i64 = 1_800_000_000;

fn at(secs: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(secs).unwrap()
}

fn now() -> OffsetDateTime {
    at(NOW)
}

fn nonces() -> NonceIssuer {
    NonceIssuer::new(NonceKey::from_bytes(&[9u8; 32]).unwrap())
}

type MakeData = Box<dyn Fn() -> CredentialData + Send + Sync>;

struct Data(MakeData);

impl CredentialDataSource for Data {
    fn credential_data<'a>(
        &'a self,
        _request: &'a CredentialDataRequest<'a>,
    ) -> BoxFuture<'a, Result<CredentialIssuance, CredentialDataError>> {
        Box::pin(async move { Ok(CredentialIssuance::Ready((self.0)())) })
    }
}

fn mdl_data() -> CredentialData {
    CredentialData::mdoc().mdoc_namespace(
        NS,
        [
            ("family_name".to_owned(), Value::from("Doe")),
            ("given_name".to_owned(), Value::from("Alice")),
        ],
    )
}

struct Ds {
    key: SigningKey,
    chain: CertificateChain,
}

fn ds_with(options: &DsOptions) -> Ds {
    let ca = TestCa::iaca(TestCurve::P256, now());
    let key = SigningKey::generate_es256().unwrap();
    let chain = ca.issue(&key.verifying_key(), options, now());
    Ds { key, chain }
}

fn ds() -> Ds {
    ds_with(&DsOptions::default())
}

fn mdoc_signer(ds: &Ds) -> Arc<KeySigner> {
    Arc::new(KeySigner::new(ds.key.clone()).with_x5c(ds.chain.clone()))
}

fn sd_jwt_signer() -> Arc<KeySigner> {
    Arc::new(KeySigner::new(SigningKey::generate_es256().unwrap()))
}

#[test]
fn f16_build_errors() {
    let ds = ds();
    let build = |metadata: &CredentialIssuerMetadata, signer: Option<Arc<KeySigner>>| {
        let mut b = CredentialEndpoint::builder(
            metadata,
            nonces(),
            sd_jwt_signer(),
            Arc::new(Data(Box::new(mdl_data))),
        );
        if let Some(signer) = signer {
            b = b.mdoc_signer(signer);
        }
        b.build().err()
    };
    let one = |c: CredentialConfiguration| {
        CredentialIssuerMetadata::builder(ISSUER)
            .credential_configuration("mdl", c)
            .build()
            .unwrap()
    };

    // No signer.
    let good = one(CredentialConfiguration::mso_mdoc(DOCTYPE).key_binding(["ES256"]));
    assert!(matches!(
        build(&good, None),
        Some(CredentialEndpointError::MdocSignerMissing(id)) if id == "mdl"
    ));
    assert!(build(&good, Some(mdoc_signer(&ds))).is_none());

    // No key binding.
    let plain = one(CredentialConfiguration::mso_mdoc(DOCTYPE));
    assert!(matches!(
        build(&plain, Some(mdoc_signer(&ds))),
        Some(CredentialEndpointError::MdocKeyBindingRequired(id)) if id == "mdl"
    ));

    // credential_signing_alg_values_supported without -7 and -9.
    let alg = |ids: &[i64]| {
        one(CredentialConfiguration::mso_mdoc(DOCTYPE)
            .credential_signing_algs(ids.iter().map(|i| CredentialSigningAlg::cose(*i)))
            .key_binding(["ES256"]))
    };
    assert!(matches!(
        build(&alg(&[-35]), Some(mdoc_signer(&ds))),
        Some(CredentialEndpointError::SigningAlgorithmNotSupported(id)) if id == "mdl"
    ));
    assert!(build(&alg(&[-9]), Some(mdoc_signer(&ds))).is_none());
    assert!(build(&alg(&[-35, -7]), Some(mdoc_signer(&ds))).is_none());

    // A proof algorithm other than ES256.
    let rs = one(CredentialConfiguration::mso_mdoc(DOCTYPE).key_binding(["ES256", "RS256"]));
    assert!(matches!(
        build(&rs, Some(mdoc_signer(&ds))),
        Some(CredentialEndpointError::MdocProofAlgorithmNotSupported(id)) if id == "mdl"
    ));

    // A signer without mso_mdoc configurations is not an error, and neither is a missing one.
    let sd = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration("pid", CredentialConfiguration::sd_jwt_vc("https://x/pid"))
        .build()
        .unwrap();
    assert!(build(&sd, None).is_none());
    assert!(build(&sd, Some(mdoc_signer(&ds))).is_none());

    // The default validity must be positive.
    let err = CredentialEndpoint::builder(
        &good,
        nonces(),
        sd_jwt_signer(),
        Arc::new(Data(Box::new(mdl_data))),
    )
    .mdoc_signer(mdoc_signer(&ds))
    .mdoc_validity(Duration::ZERO)
    .build()
    .err();
    assert!(matches!(
        err,
        Some(CredentialEndpointError::InvalidMdocValidity)
    ));
}

#[test]
fn credential_data_debug_hides_the_values() {
    let data = CredentialData::mdoc().mdoc_namespace(
        NS,
        [("family_name".to_owned(), Value::from("SECRET-VALUE"))],
    );
    let debug = format!("{data:?}");
    assert!(debug.contains("family_name"));
    assert!(!debug.contains("SECRET"));
}
