//! Issues an `mso_mdoc` Credential (ISO/IEC 18013-5 mdoc) and prints what a wallet receives. No
//! database or network is needed: the Credential Endpoint runs in memory, and a throwaway IACA and
//! Document Signer certificate come from `komainu::jose::x509::test_util`.
//!
//! In production the Document Signer certificate comes from your IACA, and the key lives in the
//! issuer key store (`komainu credential-key create`, then `attach-cert`) and signs through
//! `StoreCredentialSigner::mdoc`.
//!
//! ```text
//! cargo run -p komainu --example mdoc_issuance --features mso-mdoc,test-util
//! ```

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use komainu::application::port::BoxFuture;
use komainu::jose::jws::{self, SignOptions};
use komainu::jose::x509::test_util::{DsOptions, TestCa, TestCurve};
use komainu::resource_server::{
    BearerConfig, BearerLayer, BearerToken, TokenVerifier, VerifiedToken, VerifyError,
};
use komainu::vci::mdoc::{IssuerSigned, Value};
use komainu::vci::{
    CredentialConfiguration, CredentialData, CredentialDataError, CredentialDataRequest,
    CredentialDataSource, CredentialEndpoint, CredentialIssuance, CredentialIssuerMetadata,
    KeySigner, NonceIssuer, NonceKey, SigningKey,
};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;

const ISSUER: &str = "https://issuer.example";
const DOCTYPE: &str = "org.iso.18013.5.1.mDL";
const NAMESPACE: &str = "org.iso.18013.5.1";

/// Accepts the token `wallet` for the `mdl` scope.
struct Tokens;

impl TokenVerifier for Tokens {
    fn verify<'a>(
        &'a self,
        token: &'a BearerToken,
    ) -> BoxFuture<'a, Result<Option<VerifiedToken>, VerifyError>> {
        Box::pin(async move {
            Ok((token.as_str() == "wallet").then(|| {
                VerifiedToken::new(
                    "wallet",
                    BTreeSet::from(["mdl".to_owned()]),
                    vec![format!("{ISSUER}/credential")],
                    OffsetDateTime::now_utc() + Duration::minutes(10),
                )
                .with_subject("alice")
            }))
        })
    }
}

/// The data elements of the mDL.
struct Elements;

impl CredentialDataSource for Elements {
    fn credential_data<'a>(
        &'a self,
        _request: &'a CredentialDataRequest<'a>,
    ) -> BoxFuture<'a, Result<CredentialIssuance, CredentialDataError>> {
        Box::pin(async {
            Ok(CredentialData::mdoc()
                .mdoc_namespace(
                    NAMESPACE,
                    [
                        ("family_name".to_owned(), Value::from("Doe")),
                        ("given_name".to_owned(), Value::from("Alice")),
                    ],
                )
                .into())
        })
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let now = OffsetDateTime::now_utc();

    // The IACA and the Document Signer certificate for a fresh key.
    let iaca = TestCa::iaca(TestCurve::P256, now);
    let ds_key = SigningKey::generate_es256()?;
    let chain = iaca.issue(&ds_key.verifying_key(), &DsOptions::default(), now);
    let signer = KeySigner::new(ds_key).with_x5c(chain);

    let metadata = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "mdl",
            CredentialConfiguration::mso_mdoc(DOCTYPE)
                .scope("mdl")
                .key_binding(["ES256"]),
        )
        .build()?;
    let nonces = NonceIssuer::new(NonceKey::generate()?);
    // The signer for SD-JWT VC is required by the builder, even when only mdocs are issued.
    let endpoint = CredentialEndpoint::builder(
        &metadata,
        nonces.clone(),
        Arc::new(KeySigner::new(SigningKey::generate_es256()?)),
        Arc::new(Elements),
    )
    .mdoc_signer(Arc::new(signer))
    .build()?;
    let app = komainu_vc_http::credential_router(
        &endpoint,
        BearerLayer::new(
            BearerConfig::new(format!("{ISSUER}/credential"))?,
            Arc::new(Tokens),
        ),
    );

    // What a wallet sends: a key proof over a fresh nonce.
    let holder = SigningKey::generate_es256()?;
    let claims = serde_json::json!({
        "aud": ISSUER,
        "iat": now.unix_timestamp(),
        "iss": "wallet",
        "nonce": nonces.issue(now)?,
    });
    let proof = jws::sign(
        &serde_json::to_vec(&claims)?,
        &holder,
        &SignOptions::new().typ("openid4vci-proof+jwt").embed_jwk(),
    )?;
    let body = serde_json::json!({
        "credential_configuration_id": "mdl",
        "proofs": { "jwt": [proof] },
    });
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/credential")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer wallet")
                .body(Body::from(serde_json::to_vec(&body)?))?,
        )
        .await?;
    let status = response.status();
    let bytes = response.into_body().collect().await?.to_bytes();
    if !status.is_success() {
        return Err(format!("the Credential Endpoint answered {status}").into());
    }

    // The Credential is a base64url IssuerSigned. The wallet checks it against the IACA.
    let body: serde_json::Value = serde_json::from_slice(&bytes)?;
    let credential = body["credentials"][0]["credential"]
        .as_str()
        .ok_or("no credential in the response")?;
    let issuer_signed = IssuerSigned::from_slice(&URL_SAFE_NO_PAD.decode(credential)?)?;
    let mso = issuer_signed.verify(DOCTYPE)?;
    println!("docType:     {}", mso.doc_type);
    println!("validFrom:   {}", mso.validity_info.valid_from);
    println!("validUntil:  {}", mso.validity_info.valid_until);
    for (namespace, item) in issuer_signed.items()? {
        println!(
            "element:     {namespace} / {} = {:?}",
            item.element_identifier, item.element_value
        );
    }
    println!("IACA (PEM):\n{}", iaca.certificate_pem());
    Ok(())
}
