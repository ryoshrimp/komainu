//! The checks of `authorization_details` (RFC 9396) shared by the authorization and token
//! endpoints.

use komainu_domain::{AuthorizationDetails, Client, InvalidAuthorizationDetails};

use crate::port::{
    AuthorizationDetailContext, AuthorizationDetailStage, AuthorizationDetailsPolicy,
};

/// Why `authorization_details` was rejected with `invalid_authorization_details`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvalidDetailsReason {
    /// The value or a common field is malformed.
    Malformed(InvalidAuthorizationDetails),
    /// A `type` is not one the server supports.
    UnsupportedType,
    /// A `type` is not allowed for the client.
    TypeNotAllowedForClient,
    /// A `locations` value is not in the client's allow list.
    LocationNotAllowed,
    /// The policy rejected an element.
    Rejected,
    /// The requested elements exceed what was granted.
    NotGranted,
}

impl InvalidDetailsReason {
    /// A fixed `error_description`. It never contains a value of the request.
    pub fn description(&self) -> &'static str {
        match self {
            Self::Malformed(InvalidAuthorizationDetails::TooLarge) => {
                "authorization_details is too large"
            }
            Self::Malformed(
                InvalidAuthorizationDetails::NotJson
                | InvalidAuthorizationDetails::NotArray
                | InvalidAuthorizationDetails::NotObject,
            ) => "authorization_details must be a JSON array of objects",
            Self::Malformed(InvalidAuthorizationDetails::Empty) => {
                "authorization_details must not be empty"
            }
            Self::Malformed(InvalidAuthorizationDetails::TooManyElements) => {
                "authorization_details has too many elements"
            }
            Self::Malformed(InvalidAuthorizationDetails::MissingType) => {
                "an authorization details object has no type"
            }
            Self::Malformed(InvalidAuthorizationDetails::InvalidField { .. }) => {
                "an authorization details object has a malformed common field"
            }
            Self::UnsupportedType => "an authorization details type is not supported",
            Self::TypeNotAllowedForClient => {
                "an authorization details type is not allowed for this client"
            }
            Self::LocationNotAllowed => "a location is not allowed for this client",
            Self::Rejected => "an authorization details object was rejected",
            Self::NotGranted => "the requested authorization details exceed what was granted",
        }
    }
}

/// Checks newly granted elements (steps 1 to 5 of the design).
pub(crate) fn validate_new(
    raw: &str,
    client: &Client,
    policy: &dyn AuthorizationDetailsPolicy,
    stage: AuthorizationDetailStage,
) -> Result<AuthorizationDetails, InvalidDetailsReason> {
    let details = AuthorizationDetails::parse(raw).map_err(InvalidDetailsReason::Malformed)?;
    let supported = policy.supported_types();
    let ctx = AuthorizationDetailContext::new(client.id(), stage);
    for detail in details.iter() {
        if !supported.contains(detail.detail_type()) {
            return Err(InvalidDetailsReason::UnsupportedType);
        }
    }
    for detail in details.iter() {
        if !client
            .authorization_details_types()
            .contains(detail.detail_type())
        {
            return Err(InvalidDetailsReason::TypeNotAllowedForClient);
        }
    }
    for detail in details.iter() {
        if detail
            .locations()
            .iter()
            .any(|l| !client.access_token_audiences().contains(l))
        {
            return Err(InvalidDetailsReason::LocationNotAllowed);
        }
    }
    for detail in details.iter() {
        if policy.validate(detail, &ctx).is_err() {
            return Err(InvalidDetailsReason::Rejected);
        }
    }
    Ok(details)
}
