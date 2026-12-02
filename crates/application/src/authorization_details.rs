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
    let ctx = AuthorizationDetailContext::new(client.id(), stage);
    check_allowed(&details, client, policy)?;
    for detail in details.iter() {
        if policy.validate(detail, &ctx).is_err() {
            return Err(InvalidDetailsReason::Rejected);
        }
    }
    Ok(details)
}

/// Steps 2 to 4: every `type` is supported and allowed for the client, and every `locations`
/// value is in the client's allow list.
fn check_allowed(
    details: &AuthorizationDetails,
    client: &Client,
    policy: &dyn AuthorizationDetailsPolicy,
) -> Result<(), InvalidDetailsReason> {
    let supported = policy.supported_types();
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
    Ok(())
}

/// Decides the elements to issue from the granted ones (design 4.5).
///
/// Without `requested` the granted elements are issued as they are. With it, every requested
/// element must be contained in a granted element of the same `type`. Either way the elements
/// to issue are checked again against the client as it is now (steps 2 to 4), so an element
/// whose `type` was removed after the grant is not issued.
pub(crate) fn narrow(
    requested: Option<&str>,
    granted: &AuthorizationDetails,
    client: &Client,
    policy: &dyn AuthorizationDetailsPolicy,
) -> Result<AuthorizationDetails, InvalidDetailsReason> {
    let issued = match requested {
        None => granted.clone(),
        Some(raw) => {
            let requested =
                AuthorizationDetails::parse(raw).map_err(InvalidDetailsReason::Malformed)?;
            let contained = requested.iter().all(|r| {
                granted
                    .iter()
                    .any(|g| g.detail_type() == r.detail_type() && policy.contains(g, r))
            });
            if !contained {
                return Err(InvalidDetailsReason::NotGranted);
            }
            requested
        }
    };
    check_allowed(&issued, client, policy)?;
    Ok(issued)
}
