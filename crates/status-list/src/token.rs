//! Status List Tokens as JWTs and CWTs (draft-21 §5).

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use komainu_cose::cbor::Value;
use komainu_cose::{Algorithm as CoseAlgorithm, HeaderMap, Sign1Builder};
use komainu_jose::Algorithm;
use serde_json::{Map, json};
use time::OffsetDateTime;

use crate::StatusList;
use crate::signer::{SignerError, StatusListSigner};

/// The format of a Status List Token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TokenFormat {
    /// `application/statuslist+jwt`
    Jwt,
    /// `application/statuslist+cwt`
    Cwt,
}

impl TokenFormat {
    /// `application/statuslist+jwt` or `application/statuslist+cwt`.
    pub const fn media_type(self) -> &'static str {
        match self {
            TokenFormat::Jwt => "application/statuslist+jwt",
            TokenFormat::Cwt => "application/statuslist+cwt",
        }
    }
}

/// The claims of a Status List Token.
#[derive(Debug, Clone)]
pub struct TokenClaims<'a> {
    /// `sub`: the URI of the list.
    pub uri: &'a str,
    /// `iat`
    pub issued_at: OffsetDateTime,
    /// `exp`. Must be after `issued_at`.
    pub expires_at: OffsetDateTime,
    /// `ttl`, in whole seconds (the fraction is dropped). Must be at least one second.
    pub ttl: Duration,
    /// The list, written as `status_list`.
    pub list: &'a StatusList,
    /// `status_list.aggregation_uri`
    pub aggregation_uri: Option<&'a str>,
}

/// A failure to make a Status List Token.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TokenError {
    /// A CWT was asked of a signer that is not ES256.
    #[error("a status list CWT needs ES256")]
    UnsupportedAlgorithm,
    /// A claim is out of range: `"ttl"` (zero) or `"exp"` (not after `iat`).
    #[error("invalid status list token claim: {0}")]
    InvalidClaims(&'static str),
    /// The signer failed.
    #[error("signing the status list token failed: {0}")]
    Signer(#[from] SignerError),
    /// The header, payload or COSE structure could not be encoded.
    #[error("encoding the status list token failed: {0}")]
    Encoding(&'static str),
}

/// Checks the claims; returns `ttl` in seconds.
fn check(claims: &TokenClaims<'_>) -> Result<u64, TokenError> {
    let ttl = claims.ttl.as_secs();
    if ttl == 0 {
        return Err(TokenError::InvalidClaims("ttl"));
    }
    if claims.expires_at <= claims.issued_at {
        return Err(TokenError::InvalidClaims("exp"));
    }
    Ok(ttl)
}

/// Makes a JWT Status List Token: `typ: statuslist+jwt`, with the signer's `kid` and `x5c`.
///
/// # Errors
///
/// [`TokenError::InvalidClaims`] before signing, [`TokenError::Signer`] when signing fails.
pub async fn build_jwt(
    claims: &TokenClaims<'_>,
    signer: &dyn StatusListSigner,
) -> Result<String, TokenError> {
    let ttl = check(claims)?;
    let owned = signer.for_token().await?;
    let signer = owned.as_deref().unwrap_or(signer);
    let mut header = Map::new();
    header.insert("alg".into(), signer.algorithm().as_str().into());
    header.insert("typ".into(), "statuslist+jwt".into());
    if let Some(kid) = signer.kid() {
        header.insert("kid".into(), kid.into());
    }
    if let Some(chain) = signer.x5c() {
        let certs: Vec<String> = chain
            .certificates()
            .iter()
            .map(|der| STANDARD.encode(der))
            .collect();
        header.insert("x5c".into(), certs.into());
    }
    let mut list = Map::new();
    list.insert("bits".into(), claims.list.bits().get().into());
    list.insert("lst".into(), claims.list.to_lst().into());
    if let Some(uri) = claims.aggregation_uri {
        list.insert("aggregation_uri".into(), uri.into());
    }
    let payload = json!({
        "sub": claims.uri,
        "iat": claims.issued_at.unix_timestamp(),
        "exp": claims.expires_at.unix_timestamp(),
        "ttl": ttl,
        "status_list": list,
    });
    let encode = |value: &serde_json::Value| {
        serde_json::to_vec(value)
            .map(|bytes| URL_SAFE_NO_PAD.encode(bytes))
            .map_err(|_| TokenError::Encoding("json"))
    };
    let signing_input = format!("{}.{}", encode(&header.into())?, encode(&payload)?);
    let signature = signer.sign(signing_input.as_bytes()).await?;
    Ok(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature)
    ))
}

/// Makes a CWT Status List Token: a tagged COSE_Sign1 with content type
/// `application/statuslist+cwt`, and the signer's `kid` and `x5chain`.
///
/// # Errors
///
/// [`TokenError::InvalidClaims`] before signing, [`TokenError::UnsupportedAlgorithm`] unless the
/// signer is ES256, [`TokenError::Signer`] when signing fails.
pub async fn build_cwt(
    claims: &TokenClaims<'_>,
    signer: &dyn StatusListSigner,
) -> Result<Vec<u8>, TokenError> {
    let ttl = check(claims)?;
    let owned = signer.for_token().await?;
    let signer = owned.as_deref().unwrap_or(signer);
    if signer.algorithm() != Algorithm::Es256 {
        return Err(TokenError::UnsupportedAlgorithm);
    }
    let text = |s: &str| Value::from(s);
    let mut list = vec![
        (
            text("bits"),
            Value::from(i64::from(claims.list.bits().get())),
        ),
        (text("lst"), Value::Bytes(claims.list.compress())),
    ];
    if let Some(uri) = claims.aggregation_uri {
        list.push((text("aggregation_uri"), text(uri)));
    }
    let payload = Value::Map(vec![
        (Value::from(2i64), text(claims.uri)),
        (
            Value::from(6i64),
            Value::from(claims.issued_at.unix_timestamp()),
        ),
        (
            Value::from(4i64),
            Value::from(claims.expires_at.unix_timestamp()),
        ),
        (Value::from(65534i64), Value::from(ttl)),
        (Value::from(65533i64), Value::Map(list)),
    ])
    .to_vec()
    .map_err(|_| TokenError::Encoding("cbor"))?;

    let mut protected = HeaderMap::new();
    protected.insert(
        komainu_cose::label::CONTENT_TYPE,
        text(TokenFormat::Cwt.media_type()),
    );
    if let Some(kid) = signer.kid() {
        protected.set_kid(kid.as_bytes());
    }
    if let Some(chain) = signer.x5c() {
        protected.set_x5chain(chain);
    }
    let unsigned = Sign1Builder::new(payload)
        .protected(protected)
        .unsigned(CoseAlgorithm::Es256)
        .map_err(|_| TokenError::Encoding("cose"))?;
    let signature = signer.sign(unsigned.to_be_signed()).await?;
    let sign1 = unsigned
        .attach_signature(signature)
        .map_err(|_| TokenError::Encoding("cose"))?;
    Ok(sign1.to_tagged_vec())
}
