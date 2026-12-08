//! The port that receives the notifications of wallets (OID4VCI 1.0 section 11).

use axum::body::Body;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use komainu_resource_server::Authenticated;

use super::endpoint::{Inner, error, internal, no_store};
use super::request::{self, MAX_BODY_BYTES};
use super::store::{IdHash, IssuedCredentials};

use crate::future::BoxFuture;

/// Receives the notifications of wallets (OID4VCI 1.0 section 11). Called on every notification,
/// also for the same `notification_id` and event more than once.
///
/// A notification is not signed: any wallet that holds an access token can send any event. Decide
/// yourself whether `credential_failure` or `credential_deleted` should revoke a Credential
/// (`Notification::issued` has the `status` references of the Credentials, for example Token
/// Status List entries).
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
pub trait NotificationHandler: Send + Sync + 'static {
    /// Handles one notification.
    ///
    /// # Errors
    ///
    /// A [`NotificationError`] makes the response `500`.
    fn notify<'a>(
        &'a self,
        notification: &'a Notification,
    ) -> BoxFuture<'a, Result<(), NotificationError>>;
}

/// One notification.
///
/// `Debug` does not show `event_description`.
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
#[derive(Clone)]
#[non_exhaustive]
pub struct Notification {
    /// What the wallet reports.
    pub event: NotificationEvent,
    /// `event_description` as sent by the wallet (printable ASCII, not trusted).
    pub event_description: Option<String>,
    /// What was issued in the response that carried the `notification_id`.
    pub issued: IssuedCredentials,
}

impl Notification {
    /// Makes a notification, for example for unit tests of a handler.
    pub fn new(
        event: NotificationEvent,
        event_description: Option<String>,
        issued: IssuedCredentials,
    ) -> Self {
        Self {
            event,
            event_description,
            issued,
        }
    }
}

impl std::fmt::Debug for Notification {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Notification")
            .field("event", &self.event)
            .field(
                "event_description",
                &self.event_description.as_ref().map(|_| "<redacted>"),
            )
            .field("issued", &self.issued)
            .finish()
    }
}

/// The `event` of a notification.
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotificationEvent {
    /// `credential_accepted`
    CredentialAccepted,
    /// `credential_failure`
    CredentialFailure,
    /// `credential_deleted`
    CredentialDeleted,
}

impl NotificationEvent {
    /// The value on the wire, for example `"credential_accepted"`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CredentialAccepted => "credential_accepted",
            Self::CredentialFailure => "credential_failure",
            Self::CredentialDeleted => "credential_deleted",
        }
    }
}

/// A failure of the handler (answered with 500).
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
#[derive(Debug, thiserror::Error)]
#[error("notification handler failed: {0}")]
pub struct NotificationError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

impl Inner {
    pub(super) async fn handle_notification(
        &self,
        auth: Authenticated,
        headers: HeaderMap,
        body: Body,
    ) -> Response {
        no_store(self.serve_notification(&auth, &headers, body).await)
    }

    #[allow(clippy::result_large_err)] // `Err` is the HTTP answer itself
    async fn serve_notification(
        &self,
        auth: &Authenticated,
        headers: &HeaderMap,
        body: Body,
    ) -> Result<Response, Response> {
        const INVALID_REQUEST: &str = "invalid_notification_request";
        if !request::is_json(headers) {
            return Err(error(INVALID_REQUEST));
        }
        let bytes = axum::body::to_bytes(body, MAX_BODY_BYTES)
            .await
            .map_err(|_| error(INVALID_REQUEST))?;
        let request = request::parse_notification(&bytes).map_err(error)?;
        if !request::is_id(&request.id) {
            return Err(error("invalid_notification_id"));
        }
        let (Some(store), Some(handler)) = (&self.store, &self.notifications) else {
            return Err(internal(&"the Notification Endpoint has no handler"));
        };
        let token = auth.token();
        let issued = store
            .get_notification(&IdHash::of(&request.id), self.now())
            .await
            .map_err(|e| internal(&e))?
            .filter(|r| r.client_id == token.client_id && r.subject == token.subject)
            .ok_or_else(|| error("invalid_notification_id"))?;
        let notification = Notification::new(request.event, request.description, issued);
        handler
            .notify(&notification)
            .await
            .map_err(|e| internal(&e))?;
        let mut response = Response::new(Body::empty());
        *response.status_mut() = StatusCode::NO_CONTENT;
        Ok(response)
    }
}
