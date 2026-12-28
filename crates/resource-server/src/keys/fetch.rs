//! Parsing a fetched JWKS.

use komainu_jose::{Algorithm, JwkSet};

use super::error::KeyFetchError;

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
