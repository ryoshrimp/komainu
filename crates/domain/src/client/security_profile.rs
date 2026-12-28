use std::str::FromStr;

use super::auth_method::TokenEndpointAuthMethod;
use crate::SigningAlgorithm;
use crate::error::DomainError;

/// The security profile of a client (FAPI mode). `None` on a client: no profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SecurityProfile {
    /// FAPI 2.0 Security Profile.
    Fapi2,
}

impl SecurityProfile {
    /// The authentication method of a FAPI client.
    pub const FAPI2_AUTH_METHOD: TokenEndpointAuthMethod = TokenEndpointAuthMethod::PrivateKeyJwt;
    /// The authentication methods a FAPI client may use; `FAPI2_AUTH_METHOD` is the default.
    pub const FAPI2_AUTH_METHODS: [TokenEndpointAuthMethod; 3] = [
        TokenEndpointAuthMethod::PrivateKeyJwt,
        TokenEndpointAuthMethod::TlsClientAuth,
        TokenEndpointAuthMethod::SelfSignedTlsClientAuth,
    ];
    /// `require_pushed_authorization_requests` of a FAPI client.
    pub const FAPI2_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS: bool = true;
    /// The JWS algorithm of the access tokens, introspection responses and authorization
    /// responses of a FAPI client.
    pub const FAPI2_SIGNING_ALG: SigningAlgorithm = SigningAlgorithm::Es256;
    /// The longest lifetime of an authorization code issued to a FAPI client, in seconds.
    pub const FAPI2_MAX_CODE_TTL_SECS: i64 = 60;
    /// The longest `expires_in` of a `request_uri` pushed by a FAPI client, in seconds.
    pub const FAPI2_MAX_REQUEST_URI_TTL_SECS: i64 = 599;
    /// The smallest DPoP proof `iat` leeway applied to a FAPI client, in seconds.
    pub const FAPI2_MIN_DPOP_IAT_LEEWAY_SECS: u64 = 10;
    /// The largest DPoP proof `iat` leeway applied to a FAPI client, in seconds.
    pub const FAPI2_MAX_DPOP_IAT_LEEWAY_SECS: u64 = 60;

    /// `(dpop_bound_access_tokens, tls_client_certificate_bound_access_tokens)` of a FAPI client
    /// that is registered with `method`, filling the omitted values.
    ///
    /// The default is `(false, true)` for a mutual TLS method and `(true, false)` for any other.
    /// Setting one value to `false` while omitting the other keeps the other's default. A result
    /// of `(false, false)` is not rejected here; the client invariants do that.
    pub fn fapi2_sender_constraint(
        method: &TokenEndpointAuthMethod,
        dpop: Option<bool>,
        certificate: Option<bool>,
    ) -> (bool, bool) {
        let mtls = matches!(
            method,
            TokenEndpointAuthMethod::TlsClientAuth
                | TokenEndpointAuthMethod::SelfSignedTlsClientAuth
        );
        let (default_dpop, default_certificate) = (!mtls, mtls);
        match (dpop, certificate) {
            (None, None) => (default_dpop, default_certificate),
            (Some(true), None) => (true, false),
            (None, Some(true)) => (false, true),
            (Some(false), None) => (false, default_certificate),
            (None, Some(false)) => (default_dpop, false),
            (Some(dpop), Some(certificate)) => (dpop, certificate),
        }
    }

    /// "fapi2"
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Fapi2 => "fapi2",
        }
    }
}

impl FromStr for SecurityProfile {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "fapi2" => Ok(Self::Fapi2),
            _ => Err(DomainError::invalid("security_profile", "unknown value")),
        }
    }
}
