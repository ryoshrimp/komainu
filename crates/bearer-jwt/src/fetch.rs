//! HTTP fetching of the metadata and the JWKS, and the parsing of both.

use komainu_jose::{Algorithm, JwkSet};
use reqwest::header::ACCEPT;
use serde_json::Value;
use url::Url;

use crate::error::KeyFetchError;
use crate::url_rules;

/// The metadata URL of `issuer` (RFC 8414 §3.1). `issuer` has passed [`url_rules::check`].
pub(crate) fn metadata_url(issuer: &Url) -> String {
    let path = issuer.path().trim_end_matches('/');
    let host = issuer.host_str().unwrap_or_default();
    let port = issuer.port().map(|p| format!(":{p}")).unwrap_or_default();
    format!(
        "{}://{host}{port}/.well-known/oauth-authorization-server{path}",
        issuer.scheme()
    )
}

fn transport(url: &str, e: &reqwest::Error) -> KeyFetchError {
    if e.is_timeout() {
        KeyFetchError::Timeout {
            url: url.to_owned(),
        }
    } else {
        KeyFetchError::Transport {
            url: url.to_owned(),
            message: e.to_string(),
        }
    }
}

/// `GET url` and reads the body, which is at most `max_body_bytes` long.
pub(crate) async fn get(
    client: &reqwest::Client,
    url: &str,
    max_body_bytes: usize,
) -> Result<Vec<u8>, KeyFetchError> {
    let too_large = || KeyFetchError::TooLarge {
        url: url.to_owned(),
        limit: max_body_bytes,
    };
    let mut response = client
        .get(url)
        .header(ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| transport(url, &e))?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(KeyFetchError::Status {
            url: url.to_owned(),
            status,
        });
    }
    let limit = u64::try_from(max_body_bytes).unwrap_or(u64::MAX);
    if response.content_length().is_some_and(|len| len > limit) {
        return Err(too_large());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| transport(url, &e))? {
        if body.len().saturating_add(chunk.len()) > max_body_bytes {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Reads the metadata and returns its `jwks_uri` (§5.5).
pub(crate) fn parse_metadata(
    url: &str,
    body: &[u8],
    issuer: &str,
) -> Result<String, KeyFetchError> {
    let invalid = |reason| KeyFetchError::InvalidMetadata {
        url: url.to_owned(),
        reason,
    };
    let Ok(Value::Object(object)) = serde_json::from_slice::<Value>(body) else {
        return Err(invalid("not a JSON object"));
    };
    if object.get("issuer").and_then(Value::as_str) != Some(issuer) {
        return Err(invalid("issuer does not match"));
    }
    let Some(jwks_uri) = object.get("jwks_uri").and_then(Value::as_str) else {
        return Err(invalid("missing jwks_uri"));
    };
    if url_rules::check(jwks_uri, false).is_err() {
        return Err(invalid("jwks_uri is not allowed"));
    }
    Ok(jwks_uri.to_owned())
}

/// Reads a JWKS that has at least one key of an allowed algorithm.
pub(crate) fn parse_jwks(
    url: &str,
    body: &[u8],
    algorithms: &[Algorithm],
) -> Result<JwkSet, KeyFetchError> {
    let invalid = || KeyFetchError::InvalidJwks {
        url: url.to_owned(),
    };
    let text = std::str::from_utf8(body).map_err(|_| invalid())?;
    let set = JwkSet::from_json(text).map_err(|_| invalid())?;
    if set
        .keys()
        .iter()
        .any(|k| algorithms.contains(&k.algorithm()))
    {
        Ok(set)
    } else {
        Err(invalid())
    }
}
