//! The verified access token of a request.

use std::collections::BTreeSet;

use serde_json::{Map, Value};

/// The verified access token of a request, as the issuer needs it. Built by the HTTP layer
/// (for example from `komainu_resource_server::VerifiedToken`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AccessToken {
    /// `client_id` of the token.
    pub client_id: String,
    /// `sub` of the token, when it has one (none for client credentials).
    pub subject: Option<String>,
    /// The scopes of the token.
    pub scopes: BTreeSet<String>,
    /// `authorization_details` of the token, as JSON objects.
    pub authorization_details: Vec<Map<String, Value>>,
}

impl AccessToken {
    /// A token of `client_id` without a subject, scopes or `authorization_details`.
    pub fn new(client_id: impl Into<String>) -> Self {
        Self {
            client_id: client_id.into(),
            subject: None,
            scopes: BTreeSet::new(),
            authorization_details: Vec::new(),
        }
    }

    /// Sets `subject`.
    #[must_use]
    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = Some(subject.into());
        self
    }

    /// Sets the scopes.
    #[must_use]
    pub fn with_scopes(mut self, scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Sets `authorization_details`.
    #[must_use]
    pub fn with_authorization_details(mut self, details: Vec<Map<String, Value>>) -> Self {
        self.authorization_details = details;
        self
    }
}
