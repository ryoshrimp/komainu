//! Building and signing one `mso_mdoc` Credential.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use komainu_cose::CoseKey;
use komainu_cose::cbor::Value;
use komainu_jose::VerifyingKey;
use komainu_mdoc::{IssuerSignedBuilder, ValidityInfo};
use time::{Duration, OffsetDateTime};

use super::data::CredentialData;
use super::signer::MdocSigner;

type Error = Box<dyn std::error::Error + Send + Sync>;

/// Issues the IssuerSigned of one Credential bound to `holder`, as base64url without padding.
///
/// `status` is awaited only after the signer and the validity are checked, so a failure before
/// that does not use up a status list index.
///
/// Every error is a 500 of the endpoint, so none may contain element values.
#[allow(clippy::too_many_arguments)] // one private call site, each argument is a distinct input
pub(super) async fn issue(
    signer: &dyn MdocSigner,
    doctype: &str,
    data: &CredentialData,
    holder: &VerifyingKey,
    now: OffsetDateTime,
    offset: Duration,
    default_validity: Duration,
    status: impl Future<Output = Result<Option<Value>, Error>>,
) -> Result<String, Error> {
    let signing = signer.begin().await?;
    let chain = signing.certificate_chain();
    let (not_before, not_after) = (chain.not_before(), chain.not_after());
    if now < not_before || now >= not_after {
        return Err("the signing certificate is not valid now".into());
    }

    // Never move anything before the certificate's notBefore (`now >= not_before` here).
    let offset = offset.min(now - not_before);
    if data.expires_at.is_some_and(|at| at > not_after) {
        return Err("expires_at is after the signing certificate's notAfter".into());
    }
    let signed = now - offset;
    let valid_from = data.not_before.map_or(now, |at| at.max(now)) - offset;
    let valid_until = match data.expires_at {
        Some(at) => at - offset,
        None => (valid_from + default_validity).min(not_after),
    };
    if valid_until <= valid_from {
        return Err("validUntil is not after validFrom".into());
    }
    let validity = ValidityInfo {
        signed,
        valid_from,
        valid_until,
    };

    let status = status.await?;

    // `CoseKey::from_verifying_key` copies the kid, which the deviceKey must not have.
    let (x, y) = holder
        .p256_coordinates()
        .ok_or("the proof key is not a P-256 key")?;
    let device_key = CoseKey::from_verifying_key(&VerifyingKey::from_p256_coordinates(&x, &y)?)?;

    let mut builder = IssuerSignedBuilder::new(doctype, device_key, validity);
    for (name_space, identifier, value) in &data.mdoc {
        builder = builder.element(name_space.as_str(), identifier.as_str(), value.clone());
    }
    if let Some(status) = status {
        builder = builder.status(status);
    }
    let unsigned = builder.prepare(chain)?;
    let signature = signing.sign(unsigned.to_be_signed()).await?;
    let issuer_signed = unsigned.attach_signature(&signature)?;
    Ok(URL_SAFE_NO_PAD.encode(issuer_signed.to_vec()))
}
