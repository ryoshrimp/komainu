//! Verification of JWT assertions (RFC 7521 / 7523) and the cache of `jwks_uri` keys.

pub(crate) mod jwks;
pub(crate) mod verify;

pub use jwks::JwksResolver;

/// The only accepted `client_assertion_type`.
pub const CLIENT_ASSERTION_TYPE_JWT_BEARER: &str =
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// The jwt-bearer `grant_type` (same as `GrantType::JwtBearer.as_str()`).
pub const GRANT_TYPE_JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
/// Clock skew allowed for `exp`, `nbf` and `iat`.
pub const ASSERTION_LEEWAY: time::Duration = time::Duration::seconds(60);
/// The largest allowed `exp - now`.
pub const ASSERTION_MAX_LIFETIME: time::Duration = time::Duration::seconds(300);
/// The longest accepted assertion string, in bytes.
pub const ASSERTION_MAX_LEN: usize = 8192;
/// How long a fetched `jwks_uri` is cached.
pub const JWKS_CACHE_TTL: time::Duration = time::Duration::seconds(3600);
/// The shortest interval between fetches of the same `jwks_uri`.
pub const JWKS_MIN_REFETCH_INTERVAL: time::Duration = time::Duration::seconds(60);

/// The only JWS `alg` a `fapi2` client may use (design §4.2): the JOSE form of
/// `SecurityProfile::FAPI2_SIGNING_ALG`.
pub(crate) fn fapi2_jws_alg() -> komainu_jose::Algorithm {
    match komainu_domain::SecurityProfile::FAPI2_SIGNING_ALG {
        komainu_domain::SigningAlgorithm::Es256 => komainu_jose::Algorithm::Es256,
        komainu_domain::SigningAlgorithm::Rs256 => komainu_jose::Algorithm::Rs256,
    }
}

/// Reads the `alg` of `assertion` before any key is fetched and refuses all but
/// [`fapi2_jws_alg`]. An unreadable header is `malformed`.
pub(crate) fn check_fapi2_assertion_alg(assertion: &str) -> Result<(), verify::AssertionError> {
    let header = komainu_jose::jws::peek_header(assertion, ASSERTION_MAX_LEN)
        .map_err(|_| verify::AssertionError::Malformed)?;
    if header.algorithm() == fapi2_jws_alg() {
        Ok(())
    } else {
        Err(verify::AssertionError::AlgorithmNotAllowed)
    }
}
