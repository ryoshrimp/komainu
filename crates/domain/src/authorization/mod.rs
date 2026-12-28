//! Authorization requests, authorization codes and consents.

mod authentication_requirements;
mod code;
mod consent;
mod deferred_error;
mod device;
mod event;
mod issuer_state;
mod pre_authorized;
mod pushed;
mod request;

pub use authentication_requirements::{AuthenticationRequirements, LoginHint, MaxAge, Prompt};
pub use code::{
    AuthorizationCode, AuthorizationCodeRecord, AuthorizationCodeStatus, RedeemCodeError,
};
pub use consent::{Consent, ConsentId, ConsentRecord};
pub use deferred_error::{
    DeferredAuthorizationError, DeferredAuthorizationErrorRecord, NewDeferredAuthorizationError,
};
pub use device::{
    DeviceAuthorization, DeviceAuthorizationRecord, DeviceAuthorizationStatus,
    DeviceAuthorizationUnavailable, NewDeviceAuthorization, PollOutcome, UserCode,
    UserCodeAttempts,
};
pub use event::{
    AuthorizationCodeEvent, AuthorizationRequestEvent, ConsentEvent, DeviceAuthorizationEvent,
    PreAuthorizedCodeEvent,
};
pub use issuer_state::IssuerState;
pub use pre_authorized::{
    PreAuthorizedCode, PreAuthorizedCodeIssue, PreAuthorizedCodeRecord, PreAuthorizedCodeStatus,
    RedeemOutcome, TxCodeHash, TxCodeInputMode,
};
pub use pushed::{
    NewPushedAuthorizationRequest, PushedAuthorizationRequest, PushedAuthorizationRequestRecord,
};
pub use request::{
    AuthorizationRequest, AuthorizationRequestError, AuthorizationRequestRecord,
    AuthorizationRequestStatus, NewAuthorizationRequest,
};

use crate::{AuthorizationDetails, ResourceUri};

/// `resources` followed by the `locations` of the authorization details, without duplicates.
fn with_locations(resources: &[ResourceUri], details: &AuthorizationDetails) -> Vec<ResourceUri> {
    let mut out = resources.to_vec();
    for location in details.locations() {
        if !out.contains(&location) {
            out.push(location);
        }
    }
    out
}
