use komainu_domain::{AuthorizationDetail, AuthorizationDetailType, ClientId, GrantType, Subject};

use super::BoxFuture;

/// Where an `authorization_details` element is being validated.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthorizationDetailStage {
    /// The authorization request.
    AuthorizationRequest,
    /// The token request of a grant that takes `authorization_details` directly.
    TokenRequest {
        /// `client_credentials` or `jwt-bearer`.
        grant_type: GrantType,
    },
}

/// The context of a validation.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AuthorizationDetailContext<'a> {
    /// The client making the request.
    pub client_id: &'a ClientId,
    /// Where the element was received.
    pub stage: AuthorizationDetailStage,
}

impl<'a> AuthorizationDetailContext<'a> {
    /// Creates a context, so that a custom [`AuthorizationDetailsPolicy`] can be unit tested.
    pub fn new(client_id: &'a ClientId, stage: AuthorizationDetailStage) -> Self {
        Self { client_id, stage }
    }
}

/// A rejection of an element.
///
/// It carries no reason: the client only gets a fixed error description. An implementation
/// that wants to keep the reason logs it itself, and must not put values of the element in it.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct AuthorizationDetailRejection;

impl AuthorizationDetailRejection {
    /// Creates a rejection.
    pub fn new() -> Self {
        Self
    }
}

/// The context of [`AuthorizationDetailsPolicy::enrich`].
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct AuthorizationDetailEnrichContext<'a> {
    /// The client the token is issued to.
    pub client_id: &'a ClientId,
    /// The resource owner of the grant. `None` for a grant without a resource owner.
    pub subject: Option<&'a Subject>,
    /// The `issuer_state` of the authorization request the grant came from. The server
    /// passes the grant's value; `None` when there is none.
    pub issuer_state: Option<&'a str>,
    /// The grant type the grant originally came from. The server always sets it; `None` only
    /// in a context built with [`new`](Self::new).
    pub grant_type: Option<&'a GrantType>,
}

impl<'a> AuthorizationDetailEnrichContext<'a> {
    /// Creates a context, so that a custom [`AuthorizationDetailsPolicy`] can be unit tested.
    pub fn new(client_id: &'a ClientId, subject: Option<&'a Subject>) -> Self {
        Self {
            client_id,
            subject,
            issuer_state: None,
            grant_type: None,
        }
    }

    /// Sets [`issuer_state`](Self::issuer_state).
    #[must_use]
    pub fn with_issuer_state(mut self, issuer_state: Option<&'a str>) -> Self {
        self.issuer_state = issuer_state;
        self
    }

    /// Sets [`grant_type`](Self::grant_type).
    #[must_use]
    pub fn with_grant_type(mut self, grant_type: &'a GrantType) -> Self {
        self.grant_type = Some(grant_type);
        self
    }
}

/// Why an element could not be completed by [`AuthorizationDetailsPolicy::enrich`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AuthorizationDetailEnrichError {
    /// The element cannot be issued (`invalid_authorization_details`).
    #[error("the authorization details element was rejected")]
    Rejected,
    /// The element could not be completed (`server_error`). `Display` is logged.
    #[error("completing an authorization details element failed: {0}")]
    Failed(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Validates and describes `authorization_details` elements (RFC 9396) per `type`.
pub trait AuthorizationDetailsPolicy: Send + Sync + 'static {
    /// The `type` values this server supports. Used for the authorization server metadata and
    /// to check the types of requests and registrations.
    fn supported_types(&self) -> Vec<AuthorizationDetailType>;

    /// Validates an element that has passed the common checks and the client's allowed
    /// `type` check.
    ///
    /// # Errors
    ///
    /// Returns a rejection when the element is not valid for its `type`.
    fn validate(
        &self,
        detail: &AuthorizationDetail,
        ctx: &AuthorizationDetailContext<'_>,
    ) -> Result<(), AuthorizationDetailRejection>;

    /// Whether `requested` is included in `granted` (RFC 9396 section 6.1). Not called for a
    /// pair with different types.
    fn contains(&self, granted: &AuthorizationDetail, requested: &AuthorizationDetail) -> bool;

    /// A one-line description for the consent screen. `None`: no description.
    fn describe(&self, detail: &AuthorizationDetail) -> Option<String>;

    /// Completes an element of a token about to be issued, for example by adding members that
    /// the authorization server decides (OID4VCI `credential_identifiers`). Called once per
    /// element, after narrowing, on every token issuance with `authorization_details`. The
    /// returned element goes to the token response and the access token, not to the grant.
    ///
    /// The default returns the element unchanged.
    ///
    /// # Errors
    ///
    /// [`AuthorizationDetailEnrichError::Rejected`] makes the token request fail with
    /// `invalid_authorization_details`, [`AuthorizationDetailEnrichError::Failed`] with
    /// `server_error`.
    fn enrich<'a>(
        &'a self,
        detail: &'a AuthorizationDetail,
        ctx: AuthorizationDetailEnrichContext<'a>,
    ) -> BoxFuture<'a, Result<AuthorizationDetail, AuthorizationDetailEnrichError>> {
        let _ = ctx;
        Box::pin(async move { Ok(detail.clone()) })
    }
}

/// A `type` the server supports, with its consent-screen description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationDetailTypeDefinition {
    /// The `type` value.
    pub detail_type: AuthorizationDetailType,
    /// Shown on the consent screen. 1..=200 chars, validated by komainu-server when loading
    /// config ([`ApplicationConfig::validate`](crate::ApplicationConfig::validate) does not
    /// check the length).
    pub description: String,
}

/// The default policy: it supports the configured types, accepts every element of them,
/// compares elements for equality and describes them with the configured text.
///
/// Numbers are compared as written (`1` and `1.0` differ) and object key order is ignored.
#[derive(Debug, Clone, Default)]
pub struct ConfiguredAuthorizationDetailsPolicy {
    definitions: Vec<AuthorizationDetailTypeDefinition>,
}

impl ConfiguredAuthorizationDetailsPolicy {
    /// Creates the policy from the definitions, in the order given.
    pub fn new(definitions: Vec<AuthorizationDetailTypeDefinition>) -> Self {
        Self { definitions }
    }
}

impl AuthorizationDetailsPolicy for ConfiguredAuthorizationDetailsPolicy {
    fn supported_types(&self) -> Vec<AuthorizationDetailType> {
        self.definitions
            .iter()
            .map(|d| d.detail_type.clone())
            .collect()
    }

    fn validate(
        &self,
        _detail: &AuthorizationDetail,
        _ctx: &AuthorizationDetailContext<'_>,
    ) -> Result<(), AuthorizationDetailRejection> {
        Ok(())
    }

    fn contains(&self, granted: &AuthorizationDetail, requested: &AuthorizationDetail) -> bool {
        granted.as_object() == requested.as_object()
    }

    fn describe(&self, detail: &AuthorizationDetail) -> Option<String> {
        self.definitions
            .iter()
            .find(|d| d.detail_type == *detail.detail_type())
            .map(|d| d.description.clone())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn kind(value: &str) -> AuthorizationDetailType {
        AuthorizationDetailType::try_new(value).unwrap()
    }

    fn detail(value: serde_json::Value) -> AuthorizationDetail {
        let serde_json::Value::Object(map) = value else {
            panic!("not an object");
        };
        AuthorizationDetail::from_object(map).unwrap()
    }

    fn policy() -> ConfiguredAuthorizationDetailsPolicy {
        ConfiguredAuthorizationDetailsPolicy::new(vec![
            AuthorizationDetailTypeDefinition {
                detail_type: kind("payment_initiation"),
                description: "Initiate a payment".to_owned(),
            },
            AuthorizationDetailTypeDefinition {
                detail_type: kind("account_information"),
                description: "Read accounts".to_owned(),
            },
        ])
    }

    #[test]
    fn supported_types_follow_definition_order() {
        assert_eq!(
            policy().supported_types(),
            [kind("payment_initiation"), kind("account_information")]
        );
        assert!(
            ConfiguredAuthorizationDetailsPolicy::default()
                .supported_types()
                .is_empty()
        );
    }

    #[test]
    fn validate_always_accepts() {
        let client_id = ClientId::try_new("client".to_owned()).unwrap();
        let ctx = AuthorizationDetailContext::new(
            &client_id,
            AuthorizationDetailStage::AuthorizationRequest,
        );
        let element = detail(json!({"type": "payment_initiation", "anything": [1, 2]}));
        assert!(policy().validate(&element, &ctx).is_ok());
    }

    #[test]
    fn contains_is_object_equality_ignoring_key_order() {
        let granted = detail(json!({"type": "payment_initiation", "amount": "10", "to": "a"}));
        let same = detail(json!({"to": "a", "amount": "10", "type": "payment_initiation"}));
        let other = detail(json!({"type": "payment_initiation", "amount": "11", "to": "a"}));
        let subset = detail(json!({"type": "payment_initiation", "amount": "10"}));
        assert!(policy().contains(&granted, &same));
        assert!(!policy().contains(&granted, &other));
        assert!(!policy().contains(&granted, &subset));
        let one = detail(json!({"type": "payment_initiation", "n": 1}));
        let one_point_zero = detail(json!({"type": "payment_initiation", "n": 1.0}));
        assert!(!policy().contains(&one, &one_point_zero));
    }

    #[test]
    fn describe_uses_the_configured_text() {
        let known = detail(json!({"type": "account_information"}));
        let unknown = detail(json!({"type": "other"}));
        assert_eq!(policy().describe(&known).as_deref(), Some("Read accounts"));
        assert_eq!(policy().describe(&unknown), None);
    }
}
