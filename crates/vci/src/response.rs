//! The requests and answers of the Credential, Deferred Credential and Notification Endpoints,
//! without HTTP.

/// The largest request body the Credential, Deferred Credential and Notification Endpoints
/// read (64 KiB, also the largest decrypted JWE plaintext).
pub const MAX_REQUEST_BYTES: usize = 65_536;

/// A request to the Credential, Deferred Credential or Notification Endpoint.
#[derive(Debug, Clone, Copy)]
pub struct EndpointRequest<'a> {
    /// The `Content-Type` header, when present and `HeaderValue::to_str` succeeds (visible
    /// ASCII only).
    pub content_type: Option<&'a str>,
    /// The body. `None` when it was longer than [`MAX_REQUEST_BYTES`] or could not be read. A
    /// `Some` longer than [`MAX_REQUEST_BYTES`] is treated like `None`.
    pub body: Option<&'a [u8]>,
}

/// What an endpoint answers. The HTTP layer adds `Cache-Control: no-store` to every variant.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EndpointResponse {
    /// 200, 202 or 204 with this body.
    Success {
        /// The status code.
        status: u16,
        /// The body.
        body: ResponseBody,
    },
    /// 400 with `{"error":"<error>"}` (`application/json`).
    BadRequest {
        /// The `error` code.
        error: &'static str,
    },
    /// 403 `insufficient_scope`; the HTTP layer answers as `BearerLayer` does for these scopes
    /// (an empty list for a token whose `authorization_details` select nothing).
    InsufficientScope {
        /// The scopes the request needs.
        scopes: Vec<String>,
    },
    /// 503 with no body: the status list of a key attestation could not be fetched or verified.
    ServiceUnavailable,
    /// 500 with no body. The cause was already logged.
    Internal,
}

/// The body of a successful answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponseBody {
    /// No body (204).
    Empty,
    /// `application/json;charset=UTF-8`.
    Json(String),
    /// `application/jwt`: an encrypted response.
    Jwt(String),
}
