//! JWT VC Issuer Metadata (draft-ietf-oauth-sd-jwt-vc-28 §4) and its well-known document.

use std::sync::Arc;

use axum::{Router, routing::get};
use komainu_jose::JwkSet;
use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};
use url::Url;

use crate::error::IssuerMetadataError;
use crate::metadata::{json_response, parse_identifier};

const WELL_KNOWN_PREFIX: &str = "/.well-known/jwt-vc-issuer";

/// JWT VC Issuer Metadata (draft-ietf-oauth-sd-jwt-vc-28 §4): how a Verifier finds the keys that
/// sign the SD-JWT VCs of an issuer. It holds either a `jwks_uri` or the `jwks` itself, never
/// both. Built only through [`with_jwks_uri`](Self::with_jwks_uri) and
/// [`with_jwks`](Self::with_jwks), so every value has been checked.
///
/// The `iss` claim of a VC must equal [`issuer`](Self::issuer); this type does not check that.
///
/// ```
/// use axum::Router;
/// use komainu_vci::{JwtVcIssuerMetadata, Url};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let metadata = JwtVcIssuerMetadata::with_jwks_uri(
///     "https://issuer.example/tenant",
///     Url::parse("https://issuer.example/jwks")?,
/// )?;
/// assert_eq!(metadata.well_known_path(), "/.well-known/jwt-vc-issuer/tenant");
///
/// let app: Router = Router::new().merge(metadata.router());
/// # let _ = app;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtVcIssuerMetadata {
    issuer: String,
    keys: Keys,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Keys {
    JwksUri(Url),
    Jwks(serde_json::Value),
}

impl JwtVcIssuerMetadata {
    /// Metadata that points to a JWK Set document. `jwks_uri` must be `https` and have no
    /// fragment or userinfo.
    pub fn with_jwks_uri(
        issuer: impl Into<String>,
        jwks_uri: Url,
    ) -> Result<Self, IssuerMetadataError> {
        let issuer = checked_issuer(issuer.into())?;
        if jwks_uri.scheme() != "https"
            || jwks_uri.fragment().is_some()
            || !jwks_uri.username().is_empty()
            || jwks_uri.password().is_some()
        {
            return Err(IssuerMetadataError::InvalidJwksUri);
        }
        Ok(Self {
            issuer,
            keys: Keys::JwksUri(jwks_uri),
        })
    }

    /// Metadata that carries the JWK Set inline. The set must have at least one key.
    pub fn with_jwks(
        issuer: impl Into<String>,
        jwks: &JwkSet,
    ) -> Result<Self, IssuerMetadataError> {
        let issuer = checked_issuer(issuer.into())?;
        if jwks.keys().is_empty() {
            return Err(IssuerMetadataError::EmptyJwks);
        }
        let json = serde_json::from_str(&jwks.to_json()).expect("a JWK Set is JSON");
        Ok(Self {
            issuer,
            keys: Keys::Jwks(json),
        })
    }

    /// The issuer identifier, as given.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// `/.well-known/jwt-vc-issuer` followed by the issuer's path without a trailing `/`.
    pub fn well_known_path(&self) -> String {
        let url = self.parsed_issuer();
        let path = url.path();
        format!(
            "{WELL_KNOWN_PREFIX}{}",
            path.strip_suffix('/').unwrap_or(path)
        )
    }

    /// The issuer's origin with [`well_known_path`](Self::well_known_path).
    pub fn well_known_url(&self) -> Url {
        let mut url = self.parsed_issuer();
        url.set_path(&self.well_known_path());
        url
    }

    /// A router that answers `GET` (and `HEAD`) at [`well_known_path`](Self::well_known_path) only.
    ///
    /// The answer is 200 with `Content-Type: application/json;charset=UTF-8`,
    /// `Cache-Control: public, max-age=3600` and `Access-Control-Allow-Origin: *`.
    pub fn router<S>(&self) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        let metadata = Arc::new(self.clone());
        Router::new().route(
            &self.well_known_path(),
            get(move || {
                let metadata = Arc::clone(&metadata);
                async move {
                    json_response(
                        serde_json::to_vec(&*metadata).expect("the metadata serializes to JSON"),
                    )
                }
            }),
        )
    }

    fn parsed_issuer(&self) -> Url {
        Url::parse(&self.issuer).expect("validated on construction")
    }
}

/// `issuer` must pass the identifier checks of the Credential Issuer metadata and be `https`:
/// loopback `http` is not accepted here.
fn checked_issuer(issuer: String) -> Result<String, IssuerMetadataError> {
    match parse_identifier(&issuer) {
        Some(url) if url.scheme() == "https" => Ok(issuer),
        _ => Err(IssuerMetadataError::InvalidIssuer),
    }
}

impl Serialize for JwtVcIssuerMetadata {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(2))?;
        map.serialize_entry("issuer", &self.issuer)?;
        match &self.keys {
            Keys::JwksUri(uri) => map.serialize_entry("jwks_uri", uri.as_str())?,
            Keys::Jwks(jwks) => map.serialize_entry("jwks", jwks)?,
        }
        map.end()
    }
}
