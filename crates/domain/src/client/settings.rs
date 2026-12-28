//! The attributes of a [`Client`](super::Client) that belong together: how access tokens are
//! issued, what the client may introspect, and how authorization requests and responses work.
//! Each has an update form whose `None` fields mean "leave unchanged".

use super::kinds::{AccessTokenFormat, ResponseMode};
use crate::{JweSettings, ResourceUri, SigningAlgorithm};

/// How access tokens are issued to the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessTokenSettings {
    /// The format of the issued access tokens.
    pub format: AccessTokenFormat,
    /// The resources the client may request (RFC 8707), whatever the format; for a `jwt` token
    /// they are also its `aud` (RFC 9068). At most 10 entries, no duplicates; the `jwt` format
    /// needs at least 1.
    pub audiences: Vec<ResourceUri>,
    /// The algorithm that signs JWT access tokens.
    pub signing_alg: SigningAlgorithm,
    /// RFC 9449 §5.2 `dpop_bound_access_tokens`: every access token issued to the client is
    /// DPoP-bound.
    pub dpop_bound: bool,
    /// RFC 8705 §3 `tls_client_certificate_bound_access_tokens`: every access token issued to
    /// the client is bound to its certificate.
    pub tls_client_certificate_bound: bool,
}

impl Default for AccessTokenSettings {
    /// Opaque tokens, no audiences, `RS256`, no sender constraint.
    fn default() -> Self {
        Self {
            format: AccessTokenFormat::Opaque,
            audiences: Vec::new(),
            signing_alg: SigningAlgorithm::Rs256,
            dpop_bound: false,
            tls_client_certificate_bound: false,
        }
    }
}

/// What the client may introspect, and how the response is protected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntrospectionSettings {
    /// Whether the client may call the introspection endpoint. Needs a confidential client.
    pub allowed: bool,
    /// The algorithm that signs JWT introspection responses (RFC 9701).
    pub signed_response_alg: SigningAlgorithm,
    /// Encrypts JWT introspection responses to the client's `keys` (RFC 9701 §5). `Some` needs
    /// `keys`.
    pub encryption: Option<JweSettings>,
    /// The resources the client may introspect tokens for; 1 to 10 entries when `allowed`,
    /// empty otherwise.
    pub resources: Vec<ResourceUri>,
}

impl Default for IntrospectionSettings {
    /// Not allowed, `RS256`, no encryption, no resources.
    fn default() -> Self {
        Self {
            allowed: false,
            signed_response_alg: SigningAlgorithm::Rs256,
            encryption: None,
            resources: Vec::new(),
        }
    }
}

/// How the client sends authorization requests and gets the responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationSettings {
    /// Requests to `/authorize` must use a `request_uri` from `/par` (RFC 9126 §6).
    pub require_pushed_requests: bool,
    /// The client must push a signed request object (RFC 9101 §10.5). Needs `keys`.
    pub require_signed_request_object: bool,
    /// FAPI 2.0 Message Signing §5.3.3 `response_modes`. `None`: any mode the server supports.
    /// `Some` is non-empty and has no duplicates.
    pub response_modes: Option<Vec<ResponseMode>>,
    /// JARM §3 `authorization_signed_response_alg`.
    pub signed_response_alg: SigningAlgorithm,
}

impl Default for AuthorizationSettings {
    /// No PAR or request object required, any response mode, `ES256`.
    fn default() -> Self {
        Self {
            require_pushed_requests: false,
            require_signed_request_object: false,
            response_modes: None,
            signed_response_alg: SigningAlgorithm::Es256,
        }
    }
}

/// Input of [`Client::update`](super::Client::update) for [`AccessTokenSettings`]. `None` means
/// "leave unchanged".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccessTokenUpdate {
    /// `Some` replaces the access token format.
    pub format: Option<AccessTokenFormat>,
    /// `Some` replaces the access token audiences.
    pub audiences: Option<Vec<ResourceUri>>,
    /// `Some` replaces the access token signing algorithm.
    pub signing_alg: Option<SigningAlgorithm>,
    /// `Some` replaces `dpop_bound_access_tokens`.
    pub dpop_bound: Option<bool>,
    /// `Some` replaces `tls_client_certificate_bound_access_tokens`.
    pub tls_client_certificate_bound: Option<bool>,
}

/// Input of [`Client::update`](super::Client::update) for [`IntrospectionSettings`]. `None` means
/// "leave unchanged".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IntrospectionUpdate {
    /// `Some` replaces the introspection permission.
    pub allowed: Option<bool>,
    /// `Some` replaces the introspection response signing algorithm.
    pub signed_response_alg: Option<SigningAlgorithm>,
    /// `Some(Some(..))` replaces the introspection response encryption, `Some(None)` removes it.
    /// Removing it also removes the `keys` of a client whose authentication method has none of
    /// its own (a secret-authenticated client); `private_key_jwt`, mutual TLS and extension clients keep them.
    pub encryption: Option<Option<JweSettings>>,
    /// `Some` replaces the resources an introspection client may introspect tokens for.
    pub resources: Option<Vec<ResourceUri>>,
}

/// Input of [`Client::update`](super::Client::update) for [`AuthorizationSettings`]. `None` means
/// "leave unchanged".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthorizationUpdate {
    /// `Some` replaces whether PAR is required.
    pub require_pushed_requests: Option<bool>,
    /// `Some` replaces whether a signed request object is required.
    pub require_signed_request_object: Option<bool>,
    /// `Some(Some(..))` replaces the response modes, `Some(None)` removes the list (any mode).
    pub response_modes: Option<Option<Vec<ResponseMode>>>,
    /// `Some` replaces the authorization response signing algorithm.
    pub signed_response_alg: Option<SigningAlgorithm>,
}
