//! The `Location` of an authorization response, plain (RFC 6749, RFC 9207) or signed (JARM).

use std::sync::Arc;

use komainu_domain::{ClientId, RedirectUri, SigningAlgorithm};
use komainu_jose::SigningKey;
use komainu_jose::jwt::{Audience, Claims, RegisteredClaims};
use time::OffsetDateTime;

use super::AuthorizeError;
use crate::signing::SigningKeyService;

/// The lifetime of a signed authorization response (JARM §2.1 recommends at most 10 minutes).
pub(crate) const AUTHORIZATION_RESPONSE_TTL: time::Duration = time::Duration::minutes(5);

type SignerEntry = (SigningAlgorithm, Result<Arc<SigningKey>, String>);

/// Signing keys taken out before the unit of work opens, one entry per algorithm of
/// `SigningConfig::algorithms()` (same shape as `AccessTokenSigners`).
pub(crate) struct ResponseSigners {
    /// `None` when `Dependencies::signing_keys` is `None`.
    entries: Option<Vec<SignerEntry>>,
}

impl ResponseSigners {
    /// Calls `SigningKeyService::signer` for each enabled algorithm. A failure is kept as its
    /// `Display` and only reported when that algorithm is used.
    pub(crate) async fn prepare(signing_keys: Option<&SigningKeyService>) -> ResponseSigners {
        let Some(service) = signing_keys else {
            return ResponseSigners { entries: None };
        };
        let mut entries = Vec::new();
        for &algorithm in service.config().algorithms() {
            let key = service.signer(algorithm).await.map_err(|e| e.to_string());
            entries.push((algorithm, key));
        }
        ResponseSigners {
            entries: Some(entries),
        }
    }

    /// The key of `alg`. `Err` holds the message of `AuthorizeError::ResponseSigning`.
    pub(crate) fn get(&self, alg: SigningAlgorithm) -> Result<&SigningKey, String> {
        let entries = self
            .entries
            .as_ref()
            .ok_or_else(|| "authorization response signing is not configured".to_owned())?;
        match entries.iter().find(|(a, _)| *a == alg) {
            None => Err(format!(
                "signing algorithm is not enabled: {}",
                alg.as_str()
            )),
            Some((_, Err(message))) => Err(message.clone()),
            Some((_, Ok(key))) => Ok(key),
        }
    }
}

/// Where and how an authorization response goes.
pub(crate) struct ResponseTarget<'a> {
    pub issuer: &'a str,
    pub client_id: &'a ClientId,
    /// The client's `authorization_signed_response_alg`.
    pub alg: SigningAlgorithm,
    pub redirect_uri: &'a RedirectUri,
    pub signed: bool,
}

/// The `Location` of an authorization response. No store access.
///
/// `params` are the response parameters in order (`code`, `state` or `error`,
/// `error_description`, `state`), without `iss`.
/// - `signed == false`: `params` followed by `("iss", issuer)` in the query.
/// - `signed == true`: a JWT with `iss`, `aud`, `exp` and `params` as claims; the query
///   carries only `("response", jwt)`.
///
/// # Errors
/// `AuthorizeError::ResponseSigning` when `signed` and the key or the signing fails.
pub(crate) fn location(
    signers: &ResponseSigners,
    target: &ResponseTarget<'_>,
    params: &[(&str, &str)],
    now: OffsetDateTime,
) -> Result<String, AuthorizeError> {
    if !target.signed {
        let mut all = params.to_vec();
        all.push(("iss", target.issuer));
        return Ok(target.redirect_uri.with_query_params(&all));
    }
    let key = signers
        .get(target.alg)
        .map_err(AuthorizeError::ResponseSigning)?;
    let claims = Claims {
        registered: RegisteredClaims {
            iss: Some(target.issuer.to_owned()),
            aud: Some(Audience::One(target.client_id.as_inner().clone())),
            exp: Some(now.saturating_add(AUTHORIZATION_RESPONSE_TTL)),
            ..RegisteredClaims::default()
        },
        custom: params
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).into()))
            .collect::<serde_json::Map<String, serde_json::Value>>(),
    };
    let jwt = SigningKeyService::encode_jwt(key, &claims, None)
        .map_err(|e| AuthorizeError::ResponseSigning(e.to_string()))?;
    Ok(target.redirect_uri.with_query_params(&[("response", &jwt)]))
}
