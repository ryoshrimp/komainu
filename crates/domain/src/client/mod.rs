//! The `Client` aggregate.

mod accessors;
mod auth_method;
#[allow(clippy::module_inception)]
mod client;
mod event;
mod input;
mod invariants;
mod kinds;
mod registration_metadata;
mod security_profile;
mod settings;
mod update;

mod initial_access_token;

#[cfg(test)]
mod tests;

pub use accessors::{RedirectUriError, ScopeError};
pub use auth_method::{TlsClientAuthSubject, TokenEndpointAuthMethod};
pub use client::Client;
pub use event::ClientEvent;
pub use initial_access_token::{
    InitialAccessToken, InitialAccessTokenId, InitialAccessTokenRecord,
    InitialAccessTokenRejection, InitialAccessTokenStatus, NewInitialAccessToken,
};
pub use input::{ClientRecord, NewClient};
pub use kinds::{
    AccessTokenFormat, ClientOrigin, ClientStatus, ClientType, ExtensionName, GrantType,
    ResponseMode,
};
pub use registration_metadata::{
    DynamicRegistration, HttpsUrl, LanguageTag, Localized, MetadataDocumentState, MetadataRefresh,
    RegistrationMetadata,
};
pub use security_profile::SecurityProfile;
pub use settings::{
    AccessTokenSettings, AccessTokenUpdate, AuthorizationSettings, AuthorizationUpdate,
    IntrospectionSettings, IntrospectionUpdate,
};
pub use update::ClientUpdate;
