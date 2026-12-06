//! The Credential Offer of OID4VCI 1.0 section 4.
//!
//! [`CredentialOffer`] builds and reads the offer, [`OfferUri`] turns it into the URI a wallet
//! opens (by value or by reference). With the `credential-offer` feature,
//! `CredentialOfferEndpoint` serves offers by reference; with the `qr` feature, `qr_svg` draws
//! the URI as a QR code.

#[cfg(feature = "credential-offer")]
mod endpoint;
#[cfg(all(feature = "postgres", feature = "credential-offer"))]
mod postgres;
#[cfg(feature = "qr")]
mod qr;
#[cfg(feature = "credential-offer")]
mod store;
mod uri;

use std::collections::HashSet;
use std::fmt;

use serde::{Deserialize, Serialize, Serializer};

use crate::display::is_plain;
use crate::metadata::{CredentialIssuerMetadata, parse_identifier};

#[cfg(feature = "credential-offer")]
pub use endpoint::{CredentialOfferEndpoint, PublishError};
#[cfg(all(feature = "postgres", feature = "credential-offer"))]
pub use postgres::PostgresCredentialOfferStore;
#[cfg(feature = "qr")]
pub use qr::{QrError, qr_svg};
#[cfg(feature = "credential-offer")]
pub use store::{
    CredentialOfferStore, CredentialOfferStoreError, InMemoryCredentialOfferStore, StoredOffer,
};
pub use uri::OfferUri;

const MAX_ID_BYTES: usize = 255;
const MAX_TX_CODE_LENGTH: u32 = 8;
const MAX_TX_CODE_DESCRIPTION_CHARS: usize = 300;
const MAX_ISSUER_STATE_BYTES: usize = 512;

/// Why a credential offer was not accepted.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CredentialOfferError {
    /// `credential_issuer` is not an https URL without query or fragment.
    #[error("credential_issuer must be an https URL without query or fragment")]
    InvalidCredentialIssuer,
    /// There is no `credential_configuration_id`.
    #[error("no credential_configuration_id")]
    NoConfiguration,
    /// A `credential_configuration_id` is empty, longer than 255 bytes or has a control character.
    #[error("invalid credential_configuration_id")]
    InvalidConfigurationId,
    /// A `credential_configuration_id` appears twice.
    #[error("duplicate credential_configuration_id: {0}")]
    DuplicateConfigurationId(String),
    /// The builder got no grant.
    #[error("no grant")]
    NoGrant,
    /// The `pre-authorized_code` is empty or has a control character.
    #[error("invalid pre-authorized_code")]
    InvalidPreAuthorizedCode,
    /// The `tx_code` has a `length` outside 1 to 8 or a `description` over 300 characters.
    #[error("invalid tx_code")]
    InvalidTxCode,
    /// The `issuer_state` is empty, over 512 bytes or has a control character.
    #[error("invalid issuer_state")]
    InvalidIssuerState,
    /// An `authorization_server` is not an https URL.
    #[error("invalid authorization_server")]
    InvalidAuthorizationServer,
    /// The metadata has no such credential configuration.
    #[error("unknown credential_configuration_id: {0}")]
    UnknownConfigurationId(String),
    /// The offer and the metadata name different issuers.
    #[error("credential_issuer does not match the metadata")]
    IssuerMismatch,
    /// The `authorization_server` is not one of the metadata, or is missing where the metadata
    /// has two or more.
    #[error("authorization_server is not in the metadata")]
    UnknownAuthorizationServer,
    /// The JSON is not a credential offer, or a URI base is not valid.
    #[error("malformed credential offer JSON")]
    Malformed,
}

/// The Credential Offer of OID4VCI 1.0 section 4.1.1.
///
/// Build it with [`CredentialOffer::builder`] or read it with [`from_json`](Self::from_json);
/// both run the same checks, so a value of this type is always valid. `Debug` hides the
/// `pre-authorized_code`.
///
/// ```
/// use komainu_vci::{CredentialOffer, PreAuthorizedCodeGrant, TxCode};
///
/// # fn main() -> Result<(), komainu_vci::CredentialOfferError> {
/// let offer = CredentialOffer::builder("https://issuer.example")
///     .credential_configuration_id("identity_sd_jwt")
///     .pre_authorized_code(PreAuthorizedCodeGrant::new("code").tx_code(TxCode::numeric(6)))
///     .build()?;
/// assert!(offer.by_value_uri().as_str().starts_with("openid-credential-offer://?credential_offer="));
/// # Ok(())
/// # }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialOffer {
    credential_issuer: String,
    credential_configuration_ids: Vec<String>,
    pre_authorized_code: Option<PreAuthorizedCodeGrant>,
    authorization_code: Option<AuthorizationCodeGrant>,
}

impl CredentialOffer {
    /// Starts a builder. `credential_issuer` is checked in
    /// [`build`](CredentialOfferBuilder::build).
    pub fn builder(credential_issuer: impl Into<String>) -> CredentialOfferBuilder {
        CredentialOfferBuilder {
            credential_issuer: credential_issuer.into(),
            ids: Vec::new(),
            pre_authorized_code: None,
            authorization_code: None,
        }
    }

    /// The issuer identifier.
    pub fn credential_issuer(&self) -> &str {
        &self.credential_issuer
    }

    /// The offered configuration ids, in order.
    pub fn credential_configuration_ids(&self) -> &[String] {
        &self.credential_configuration_ids
    }

    /// The Pre-Authorized Code grant, if any.
    pub fn pre_authorized_code(&self) -> Option<&PreAuthorizedCodeGrant> {
        self.pre_authorized_code.as_ref()
    }

    /// The Authorization Code grant, if any.
    pub fn authorization_code(&self) -> Option<&AuthorizationCodeGrant> {
        self.authorization_code.as_ref()
    }

    /// The JSON of the offer. Keys come in the order `credential_issuer`,
    /// `credential_configuration_ids`, `grants`; fields that are not set are left out.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("a credential offer serializes to JSON")
    }

    /// Reads and checks a JSON offer, with the checks of [`build`](CredentialOfferBuilder::build)
    /// except that `grants` may be missing. For wallets and tests.
    ///
    /// # Errors
    ///
    /// [`CredentialOfferError::Malformed`] when the JSON cannot be read, otherwise the first rule
    /// the offer breaks.
    pub fn from_json(json: &str) -> Result<Self, CredentialOfferError> {
        let wire: Wire = serde_json::from_str(json).map_err(|_| CredentialOfferError::Malformed)?;
        let grants = wire.grants.unwrap_or_default();
        let offer = Self {
            credential_issuer: wire.credential_issuer,
            credential_configuration_ids: wire.credential_configuration_ids,
            pre_authorized_code: grants.pre_authorized_code.map(Into::into),
            authorization_code: grants.authorization_code.map(Into::into),
        };
        offer.check()?;
        Ok(offer)
    }

    /// The by value URI of section 4.1: `openid-credential-offer://?credential_offer=<JSON>`.
    pub fn by_value_uri(&self) -> OfferUri {
        OfferUri::new("credential_offer", &self.to_json())
    }

    /// The by reference URI of section 4.1:
    /// `openid-credential-offer://?credential_offer_uri=<URL>`. `offer_uri` should be an https URL
    /// where the offer is served, for instance from `CredentialOfferEndpoint`.
    pub fn by_reference_uri(offer_uri: &url::Url) -> OfferUri {
        OfferUri::new("credential_offer_uri", offer_uri.as_str())
    }

    /// Checks the offer against the issuer metadata: same issuer, only configurations the
    /// metadata has, and only authorization servers the metadata lists. When the metadata lists
    /// none, an `authorization_server` must be the issuer itself; when it lists two or more, a
    /// grant must name one.
    ///
    /// # Errors
    ///
    /// [`IssuerMismatch`](CredentialOfferError::IssuerMismatch),
    /// [`UnknownConfigurationId`](CredentialOfferError::UnknownConfigurationId) (the first one) or
    /// [`UnknownAuthorizationServer`](CredentialOfferError::UnknownAuthorizationServer).
    pub fn check_against(
        &self,
        metadata: &CredentialIssuerMetadata,
    ) -> Result<(), CredentialOfferError> {
        if self.credential_issuer != metadata.credential_issuer() {
            return Err(CredentialOfferError::IssuerMismatch);
        }
        for id in &self.credential_configuration_ids {
            if !metadata.credential_configuration_ids().any(|m| m == id) {
                return Err(CredentialOfferError::UnknownConfigurationId(id.clone()));
            }
        }
        let servers = metadata.authorization_servers();
        let named = [
            self.pre_authorized_code
                .as_ref()
                .map(|g| g.authorization_server.as_deref()),
            self.authorization_code
                .as_ref()
                .map(|g| g.authorization_server.as_deref()),
        ];
        for server in named.into_iter().flatten() {
            let known = match server {
                Some(s) if servers.is_empty() => s == metadata.credential_issuer(),
                Some(s) => servers.iter().any(|m| m == s),
                None => servers.len() < 2,
            };
            if !known {
                return Err(CredentialOfferError::UnknownAuthorizationServer);
            }
        }
        Ok(())
    }

    fn check(&self) -> Result<(), CredentialOfferError> {
        use CredentialOfferError as E;
        if parse_identifier(&self.credential_issuer).is_none() {
            return Err(E::InvalidCredentialIssuer);
        }
        if self.credential_configuration_ids.is_empty() {
            return Err(E::NoConfiguration);
        }
        let mut seen = HashSet::new();
        for id in &self.credential_configuration_ids {
            if !is_plain(id) || id.len() > MAX_ID_BYTES {
                return Err(E::InvalidConfigurationId);
            }
            if !seen.insert(id.as_str()) {
                return Err(E::DuplicateConfigurationId(id.clone()));
            }
        }
        if let Some(grant) = &self.pre_authorized_code {
            if !is_plain(&grant.pre_authorized_code) {
                return Err(E::InvalidPreAuthorizedCode);
            }
            if let Some(tx) = &grant.tx_code {
                let length_ok = tx
                    .length
                    .is_none_or(|n| (1..=MAX_TX_CODE_LENGTH).contains(&n));
                let description_ok = tx
                    .description
                    .as_ref()
                    .is_none_or(|d| d.chars().count() <= MAX_TX_CODE_DESCRIPTION_CHARS);
                if !length_ok || !description_ok {
                    return Err(E::InvalidTxCode);
                }
            }
            check_authorization_server(grant.authorization_server.as_deref())?;
        }
        if let Some(grant) = &self.authorization_code {
            if let Some(state) = &grant.issuer_state
                && (!is_plain(state) || state.len() > MAX_ISSUER_STATE_BYTES)
            {
                return Err(E::InvalidIssuerState);
            }
            check_authorization_server(grant.authorization_server.as_deref())?;
        }
        Ok(())
    }
}

/// An `authorization_server` has to be in the canonical form of an issuer identifier (https, or
/// loopback http, no query or fragment), so a host in capitals or a default port is refused.
fn check_authorization_server(server: Option<&str>) -> Result<(), CredentialOfferError> {
    match server {
        Some(s) if parse_identifier(s).is_none() => {
            Err(CredentialOfferError::InvalidAuthorizationServer)
        }
        _ => Ok(()),
    }
}

impl fmt::Debug for CredentialOffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialOffer")
            .field("credential_issuer", &self.credential_issuer)
            .field(
                "credential_configuration_ids",
                &self.credential_configuration_ids,
            )
            .field("pre_authorized_code", &self.pre_authorized_code)
            .field("authorization_code", &self.authorization_code)
            .finish()
    }
}

impl Serialize for CredentialOffer {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let grants = Grants {
            pre_authorized_code: self.pre_authorized_code.as_ref().map(Into::into),
            authorization_code: self.authorization_code.as_ref().map(Into::into),
        };
        Wire {
            credential_issuer: self.credential_issuer.clone(),
            credential_configuration_ids: self.credential_configuration_ids.clone(),
            grants: (grants.pre_authorized_code.is_some() || grants.authorization_code.is_some())
                .then_some(grants),
        }
        .serialize(serializer)
    }
}

/// Builds a [`CredentialOffer`]; made by [`CredentialOffer::builder`].
#[derive(Debug)]
pub struct CredentialOfferBuilder {
    credential_issuer: String,
    ids: Vec<String>,
    pre_authorized_code: Option<PreAuthorizedCodeGrant>,
    authorization_code: Option<AuthorizationCodeGrant>,
}

impl CredentialOfferBuilder {
    /// Adds a configuration id. They keep the order of the calls.
    #[must_use]
    pub fn credential_configuration_id(mut self, id: impl Into<String>) -> Self {
        self.ids.push(id.into());
        self
    }

    /// Sets the Pre-Authorized Code grant.
    #[must_use]
    pub fn pre_authorized_code(mut self, grant: PreAuthorizedCodeGrant) -> Self {
        self.pre_authorized_code = Some(grant);
        self
    }

    /// Sets the Authorization Code grant. `AuthorizationCodeGrant::new()` alone lets the wallet
    /// start the Authorization Code flow.
    #[must_use]
    pub fn authorization_code(mut self, grant: AuthorizationCodeGrant) -> Self {
        self.authorization_code = Some(grant);
        self
    }

    /// Checks every value and builds the offer.
    ///
    /// # Errors
    ///
    /// The first [`CredentialOfferError`] found, including
    /// [`NoGrant`](CredentialOfferError::NoGrant) when no grant was set.
    pub fn build(self) -> Result<CredentialOffer, CredentialOfferError> {
        let offer = CredentialOffer {
            credential_issuer: self.credential_issuer,
            credential_configuration_ids: self.ids,
            pre_authorized_code: self.pre_authorized_code,
            authorization_code: self.authorization_code,
        };
        offer.check()?;
        if offer.pre_authorized_code.is_none() && offer.authorization_code.is_none() {
            return Err(CredentialOfferError::NoGrant);
        }
        Ok(offer)
    }
}

/// The Pre-Authorized Code grant of an offer. `Debug` hides the code.
#[derive(Clone, PartialEq, Eq)]
pub struct PreAuthorizedCodeGrant {
    pre_authorized_code: String,
    tx_code: Option<TxCode>,
    authorization_server: Option<String>,
}

impl PreAuthorizedCodeGrant {
    /// A grant with the code and nothing else.
    pub fn new(pre_authorized_code: impl Into<String>) -> Self {
        Self {
            pre_authorized_code: pre_authorized_code.into(),
            tx_code: None,
            authorization_server: None,
        }
    }

    /// Tells the wallet to ask the user for a transaction code.
    #[must_use]
    pub fn tx_code(mut self, tx_code: TxCode) -> Self {
        self.tx_code = Some(tx_code);
        self
    }

    /// The authorization server that issues tokens for this grant.
    #[must_use]
    pub fn authorization_server(mut self, issuer: impl Into<String>) -> Self {
        self.authorization_server = Some(issuer.into());
        self
    }

    /// The pre-authorized code.
    pub fn code(&self) -> &str {
        &self.pre_authorized_code
    }
}

impl fmt::Debug for PreAuthorizedCodeGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreAuthorizedCodeGrant")
            .field("pre_authorized_code", &"<redacted>")
            .field("tx_code", &self.tx_code)
            .field("authorization_server", &self.authorization_server)
            .finish()
    }
}

/// The Authorization Code grant of an offer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthorizationCodeGrant {
    issuer_state: Option<String>,
    authorization_server: Option<String>,
}

impl AuthorizationCodeGrant {
    /// A grant with no `issuer_state` and no `authorization_server`.
    pub fn new() -> Self {
        Self::default()
    }

    /// The `issuer_state` the wallet sends in the authorization request.
    #[must_use]
    pub fn issuer_state(mut self, issuer_state: impl Into<String>) -> Self {
        self.issuer_state = Some(issuer_state.into());
        self
    }

    /// The authorization server to use.
    #[must_use]
    pub fn authorization_server(mut self, issuer: impl Into<String>) -> Self {
        self.authorization_server = Some(issuer.into());
        self
    }
}

/// The `tx_code` of section 4.1.1: how the wallet asks the user for a transaction code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxCode {
    input_mode: TxCodeInputMode,
    length: Option<u32>,
    description: Option<String>,
}

impl TxCode {
    /// A numeric code of `length` digits (1 to 8).
    pub fn numeric(length: u32) -> Self {
        Self {
            input_mode: TxCodeInputMode::Numeric,
            length: Some(length),
            description: None,
        }
    }

    /// A text code of `length` characters (1 to 8).
    pub fn text(length: u32) -> Self {
        Self {
            input_mode: TxCodeInputMode::Text,
            length: Some(length),
            description: None,
        }
    }

    /// A code with no `length`, which section 4.1.1 allows.
    pub fn unspecified(input_mode: TxCodeInputMode) -> Self {
        Self {
            input_mode,
            length: None,
            description: None,
        }
    }

    /// A hint for the user, at most 300 characters.
    #[must_use]
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }
}

/// The `input_mode` of a [`TxCode`]. When a JSON offer leaves it out, it is `Numeric`
/// (section 4.1.1); the JSON this crate writes always has it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TxCodeInputMode {
    /// Digits only.
    #[default]
    Numeric,
    /// Any characters.
    Text,
}

// The JSON shapes. Private, so that a `CredentialOffer` can only come from a checked value.

#[derive(Serialize, Deserialize)]
struct Wire {
    credential_issuer: String,
    credential_configuration_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    grants: Option<Grants>,
}

#[derive(Default, Serialize, Deserialize)]
struct Grants {
    #[serde(
        rename = "urn:ietf:params:oauth:grant-type:pre-authorized_code",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pre_authorized_code: Option<PreWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authorization_code: Option<AuthWire>,
}

#[derive(Serialize, Deserialize)]
struct PreWire {
    #[serde(rename = "pre-authorized_code")]
    pre_authorized_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tx_code: Option<TxWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authorization_server: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct TxWire {
    #[serde(default)]
    input_mode: TxCodeInputMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    length: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    description: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct AuthWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    issuer_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authorization_server: Option<String>,
}

impl From<&PreAuthorizedCodeGrant> for PreWire {
    fn from(g: &PreAuthorizedCodeGrant) -> Self {
        Self {
            pre_authorized_code: g.pre_authorized_code.clone(),
            tx_code: g.tx_code.as_ref().map(|t| TxWire {
                input_mode: t.input_mode,
                length: t.length,
                description: t.description.clone(),
            }),
            authorization_server: g.authorization_server.clone(),
        }
    }
}

impl From<PreWire> for PreAuthorizedCodeGrant {
    fn from(w: PreWire) -> Self {
        Self {
            pre_authorized_code: w.pre_authorized_code,
            tx_code: w.tx_code.map(|t| TxCode {
                input_mode: t.input_mode,
                length: t.length,
                description: t.description,
            }),
            authorization_server: w.authorization_server,
        }
    }
}

impl From<&AuthorizationCodeGrant> for AuthWire {
    fn from(g: &AuthorizationCodeGrant) -> Self {
        Self {
            issuer_state: g.issuer_state.clone(),
            authorization_server: g.authorization_server.clone(),
        }
    }
}

impl From<AuthWire> for AuthorizationCodeGrant {
    fn from(w: AuthWire) -> Self {
        Self {
            issuer_state: w.issuer_state,
            authorization_server: w.authorization_server,
        }
    }
}
