//! The `Client` aggregate.

#[allow(clippy::module_inception)]
mod client;
mod event;

mod initial_access_token;

pub use client::{
    AccessTokenFormat, Client, ClientOrigin, ClientRecord, ClientStatus, ClientType, ClientUpdate,
    DynamicRegistration, ExtensionName, GrantType, HttpsUrl, LanguageTag, Localized,
    MetadataDocumentState, MetadataRefresh, NewClient, RedirectUriError, RegistrationMetadata,
    ResponseMode, ScopeError, SecurityProfile, TlsClientAuthSubject, TokenEndpointAuthMethod,
};
pub use event::ClientEvent;
pub use initial_access_token::{
    InitialAccessToken, InitialAccessTokenId, InitialAccessTokenRecord,
    InitialAccessTokenRejection, InitialAccessTokenStatus, NewInitialAccessToken,
};
