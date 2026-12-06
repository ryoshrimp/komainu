use axum::http::StatusCode;

/// Why a Bearer token could not be used, as defined by RFC 6750 §3.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BearerError {
    /// No token at all (401, no `error` attribute).
    Missing,
    /// 400 `invalid_request`.
    InvalidRequest(InvalidRequestReason),
    /// 401 `invalid_token`: unknown, expired, revoked, or not for this resource.
    InvalidToken,
    /// 403 `insufficient_scope`. `required` goes to the `scope` attribute, in this order.
    InsufficientScope {
        /// The scopes the request needed.
        required: Vec<String>,
    },
    /// 401 `invalid_dpop_proof` (RFC 9449 §7.1): the `DPoP` proof is missing, malformed, does
    /// not match the request or the access token, or was already used.
    InvalidDpopProof,
    /// 401 `use_dpop_nonce` (RFC 9449 §9): the proof must carry a server-provided nonce. The
    /// response has a `DPoP-Nonce` header.
    UseDpopNonce,
}

/// The reason of a [`BearerError::InvalidRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidRequestReason {
    /// Two or more `Authorization` headers.
    MultipleAuthorizationHeaders,
    /// The `Authorization` header is not a valid `Bearer` credential.
    MalformedHeader,
    /// `access_token` in the form is repeated, empty or malformed.
    MalformedForm,
    /// A token in both the header and the form.
    MultipleMethods,
    /// The form body could not be read (other than being too large).
    UnreadableBody,
}

impl BearerError {
    /// The HTTP status of the response: 401, 400, 401, 403 or 401.
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Missing | Self::InvalidToken | Self::InvalidDpopProof | Self::UseDpopNonce => {
                StatusCode::UNAUTHORIZED
            }
            Self::InvalidRequest(_) => StatusCode::BAD_REQUEST,
            Self::InsufficientScope { .. } => StatusCode::FORBIDDEN,
        }
    }

    /// The `error` attribute: `None`, `invalid_request`, `invalid_token`, `insufficient_scope` or
    /// `invalid_dpop_proof`.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::Missing => None,
            Self::InvalidRequest(_) => Some("invalid_request"),
            Self::InvalidToken => Some("invalid_token"),
            Self::InsufficientScope { .. } => Some("insufficient_scope"),
            Self::InvalidDpopProof => Some("invalid_dpop_proof"),
            Self::UseDpopNonce => Some("use_dpop_nonce"),
        }
    }

    /// The fixed `error_description` text (never contains token values).
    pub(crate) fn description(&self) -> Option<&'static str> {
        match self {
            Self::Missing => None,
            Self::InvalidRequest(reason) => Some(match reason {
                InvalidRequestReason::MultipleAuthorizationHeaders => {
                    "Only one Authorization header is allowed."
                }
                InvalidRequestReason::MalformedHeader => {
                    "The Authorization header is not a valid Bearer credential."
                }
                InvalidRequestReason::MalformedForm => {
                    "The access_token form parameter is malformed."
                }
                InvalidRequestReason::MultipleMethods => {
                    "Use only one method to send the access token."
                }
                InvalidRequestReason::UnreadableBody => "The request body could not be read.",
            }),
            Self::InvalidToken => {
                Some("The access token is invalid, expired, revoked, or not for this resource.")
            }
            Self::InsufficientScope { .. } => {
                Some("The access token does not have the required scope.")
            }
            Self::UseDpopNonce => Some("The DPoP proof must contain the server-provided nonce."),
            Self::InvalidDpopProof => Some(
                "The DPoP proof is missing, invalid, already used, or does not match the request or the access token.",
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_code_and_description_of_every_variant() {
        use InvalidRequestReason::*;
        let ir = |r| BearerError::InvalidRequest(r);
        let cases = [
            (BearerError::Missing, 401, None, None),
            (
                ir(MultipleAuthorizationHeaders),
                400,
                Some("invalid_request"),
                Some("Only one Authorization header is allowed."),
            ),
            (
                ir(MalformedHeader),
                400,
                Some("invalid_request"),
                Some("The Authorization header is not a valid Bearer credential."),
            ),
            (
                ir(MalformedForm),
                400,
                Some("invalid_request"),
                Some("The access_token form parameter is malformed."),
            ),
            (
                ir(MultipleMethods),
                400,
                Some("invalid_request"),
                Some("Use only one method to send the access token."),
            ),
            (
                ir(UnreadableBody),
                400,
                Some("invalid_request"),
                Some("The request body could not be read."),
            ),
            (
                BearerError::InvalidToken,
                401,
                Some("invalid_token"),
                Some("The access token is invalid, expired, revoked, or not for this resource."),
            ),
            (
                BearerError::InsufficientScope { required: vec![] },
                403,
                Some("insufficient_scope"),
                Some("The access token does not have the required scope."),
            ),
            (
                BearerError::InvalidDpopProof,
                401,
                Some("invalid_dpop_proof"),
                Some(
                    "The DPoP proof is missing, invalid, already used, or does not match the request or the access token.",
                ),
            ),
        ];
        for (err, status, code, desc) in cases {
            assert_eq!(err.status().as_u16(), status, "{err:?}");
            assert_eq!(err.code(), code, "{err:?}");
            assert_eq!(err.description(), desc, "{err:?}");
        }
    }
}
