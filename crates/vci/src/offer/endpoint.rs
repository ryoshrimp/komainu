use std::sync::Arc;

use axum::{
    Router,
    extract::{Path, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{TryRng, rngs::SysRng};
use time::OffsetDateTime;
use url::Url;

use super::store::{CredentialOfferStore, CredentialOfferStoreError, StoredOffer};
use super::{CredentialOffer, CredentialOfferError, OfferUri};
use crate::metadata::{CredentialIssuerMetadata, endpoint_url, parse_identifier};

const ID_BYTES: usize = 16;
const ID_CHARS: usize = 22;

/// Why [`CredentialOfferEndpoint::publish`] failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PublishError {
    /// The offer is not for this issuer.
    #[error(transparent)]
    Offer(#[from] CredentialOfferError),
    /// `expires_at` has already passed.
    #[error("expires_at is not in the future")]
    AlreadyExpired,
    /// The store failed (or the OS gave no random bytes for the id).
    #[error(transparent)]
    Store(#[from] CredentialOfferStoreError),
}

/// Serves Credential Offers by reference: `GET {credential_issuer}/credential-offer/{id}`.
///
/// [`publish`](Self::publish) saves an offer and returns the by reference URI;
/// [`router`](Self::router) answers the wallet. This type does not log: put logging in your
/// [`CredentialOfferStore`].
#[derive(Clone)]
pub struct CredentialOfferEndpoint {
    store: Arc<dyn CredentialOfferStore>,
    issuer: String,
    base: Url,
}

impl std::fmt::Debug for CredentialOfferEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialOfferEndpoint")
            .field("base", &self.base.as_str())
            .finish_non_exhaustive()
    }
}

impl CredentialOfferEndpoint {
    /// An endpoint under the issuer of `metadata`, at `{credential_issuer}/credential-offer/{id}`.
    pub fn new(metadata: &CredentialIssuerMetadata, store: Arc<dyn CredentialOfferStore>) -> Self {
        let issuer = parse_identifier(metadata.credential_issuer()).expect("validated by `build`");
        Self {
            store,
            issuer: metadata.credential_issuer().to_owned(),
            base: endpoint_url(&issuer, "credential-offer"),
        }
    }

    /// Saves `offer` until `expires_at` (use the expiry of the code) and returns its by reference
    /// URI. It does not call [`CredentialOffer::check_against`]; call that first if you need it.
    ///
    /// # Errors
    ///
    /// [`PublishError::Offer`] with [`IssuerMismatch`](CredentialOfferError::IssuerMismatch) when
    /// the offer names another issuer, [`PublishError::AlreadyExpired`], or
    /// [`PublishError::Store`].
    pub async fn publish(
        &self,
        offer: &CredentialOffer,
        expires_at: OffsetDateTime,
    ) -> Result<OfferUri, PublishError> {
        if offer.credential_issuer() != self.issuer {
            return Err(CredentialOfferError::IssuerMismatch.into());
        }
        if expires_at <= OffsetDateTime::now_utc() {
            return Err(PublishError::AlreadyExpired);
        }
        let mut raw = [0u8; ID_BYTES];
        SysRng.try_fill_bytes(&mut raw).map_err(|e| {
            CredentialOfferStoreError(Box::new(std::io::Error::other(e.to_string())))
        })?;
        let id = URL_SAFE_NO_PAD.encode(raw);
        let mut url = self.base.clone();
        url.set_path(&format!("{}/{id}", self.base.path()));
        self.store
            .put(StoredOffer {
                id,
                offer: offer.clone(),
                expires_at,
            })
            .await?;
        Ok(CredentialOffer::by_reference_uri(&url))
    }

    /// The path the offers are served under (`{path}/{id}`).
    pub fn path(&self) -> &str {
        self.base.path()
    }

    /// The JSON of the offer `id`. `Ok(None)` for an unknown or expired id and for an id that is
    /// not 22 characters of base64url of 16 bytes.
    ///
    /// # Errors
    ///
    /// [`CredentialOfferStoreError`] when the store fails.
    pub async fn offer_json(&self, id: &str) -> Result<Option<String>, CredentialOfferStoreError> {
        let well_formed = id.len() == ID_CHARS
            && URL_SAFE_NO_PAD
                .decode(id)
                .is_ok_and(|raw| raw.len() == ID_BYTES);
        if !well_formed {
            return Ok(None);
        }
        let offer = self.store.get(id, OffsetDateTime::now_utc()).await?;
        Ok(offer.map(|offer| offer.to_json()))
    }

    /// A router that answers `GET` at `{path of credential_issuer}/credential-offer/{id}`.
    ///
    /// The answer is 200 with the JSON of the offer, `Content-Type: application/json`,
    /// `Cache-Control: no-store` and `Access-Control-Allow-Origin: *`. An unknown or expired id,
    /// or one that is not 22 characters of base64url, gets 404 with no body; a failing store gets
    /// 500 with no body. Other methods get 405.
    pub fn router<S>(&self) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        Router::new()
            .route(&format!("{}/{{id}}", self.path()), get(serve))
            .with_state(self.clone())
    }
}

async fn serve(
    State(endpoint): State<CredentialOfferEndpoint>,
    Path(id): Path<String>,
) -> Response {
    match endpoint.offer_json(&id).await {
        Ok(Some(json)) => {
            let mut response = Response::new(axum::body::Body::from(json));
            let headers = response.headers_mut();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_ORIGIN,
                HeaderValue::from_static("*"),
            );
            response
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
