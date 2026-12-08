//! The Deferred Credential Endpoint (OID4VCI 1.0 section 9).
#![allow(clippy::result_large_err)] // private helpers whose `Err` is the HTTP answer itself

use komainu_jose::VerifyingKey;

use super::data::{CredentialDataError, CredentialDataRequest, CredentialIssuance};
use super::endpoint::{Inner, Rejected, check_data, error, internal, pending_response};
use super::request::{self, Selector};
use super::store::{IdHash, PendingIssuance};
use crate::encryption::response_encryption;
use crate::response::{EndpointRequest, EndpointResponse};
use crate::token::AccessToken;

impl Inner {
    pub(super) async fn serve_deferred(
        &self,
        token: &AccessToken,
        request: EndpointRequest<'_>,
    ) -> Result<EndpointResponse, EndpointResponse> {
        let (bytes, encrypted) = self.read_request(request).await?;
        let request = request::parse_deferred(&bytes).map_err(error)?;
        let encryption = response_encryption(
            request.response_encryption,
            self.response_encryption.as_ref(),
            encrypted,
        )
        .map_err(error)?;
        let id = request.transaction_id;
        if !request::is_id(&id) {
            return Err(error("invalid_transaction_id"));
        }
        let Some(store) = &self.store else {
            return Err(internal(&"the Deferred Credential Endpoint has no store"));
        };
        let hash = IdHash::of(&id);
        let now = self.now();

        let record = store
            .get_transaction(&hash, now)
            .await
            .map_err(|e| internal(&e))?
            .filter(|r| r.client_id == token.client_id && r.subject == token.subject)
            .ok_or_else(|| error("invalid_transaction_id"))?;

        let configuration = self
            .configurations
            .get(&record.credential_configuration_id)
            .filter(|c| c.key_binding != record.holder_keys.is_empty())
            .ok_or_else(|| error("credential_request_denied"))?;

        let (configuration_id, identifier) = self.reauthorize(token, &record)?;

        let data_request = CredentialDataRequest::new(configuration_id, identifier, token)
            .deferred(record.reference.as_deref());
        let data = match self.data.credential_data(&data_request).await {
            Ok(CredentialIssuance::Ready(data)) => data,
            Ok(CredentialIssuance::Pending(pending)) => {
                return pending_response(&id, pending.interval_secs(), encryption.as_ref());
            }
            Err(CredentialDataError::Denied) => {
                store
                    .take_transaction(&hash, now)
                    .await
                    .map_err(|e| internal(&e))?;
                return Err(error("credential_request_denied"));
            }
            Err(e @ CredentialDataError::Unavailable(_)) => return Err(internal(&e)),
        };

        check_data(configuration, &data)?;

        let context = self.status_context(
            &data,
            record.subject.as_deref(),
            &record.client_id,
            configuration_id,
            identifier,
            now,
        )?;
        let keys = record
            .holder_keys
            .iter()
            .map(|jwk| VerifyingKey::from_jwk(jwk).map_err(|e| internal(&e)))
            .collect::<Result<Vec<_>, _>>()?;
        let keys: Vec<&VerifyingKey> = keys.iter().collect();
        let credentials = self
            .issue_all(configuration, &data, &keys, now, context.as_ref())
            .await?;

        if store
            .take_transaction(&hash, now)
            .await
            .map_err(|e| internal(&e))?
            .is_none()
        {
            return Err(error("invalid_transaction_id"));
        }
        self.ok(
            credentials,
            configuration_id,
            identifier,
            &record.client_id,
            record.subject.as_deref(),
            now,
            encryption.as_ref(),
        )
        .await
    }

    /// Step 11: the selection of the first request, made again with the token of this request.
    fn reauthorize<'a>(
        &'a self,
        token: &AccessToken,
        record: &'a PendingIssuance,
    ) -> Result<(&'a str, Option<&'a str>), EndpointResponse> {
        let selector = match &record.credential_identifier {
            Some(identifier) => Selector::Identifier(identifier.clone()),
            None => Selector::Configuration(record.credential_configuration_id.clone()),
        };
        let forbidden = || EndpointResponse::InsufficientScope { scopes: vec![] };
        let (configuration_id, _) = match self.select(token, &selector) {
            Ok(selected) => selected,
            Err(Rejected::Scope(scopes)) => {
                return Err(EndpointResponse::InsufficientScope { scopes });
            }
            Err(Rejected::Code(_)) => return Err(forbidden()),
        };
        if configuration_id != record.credential_configuration_id {
            return Err(forbidden());
        }
        Ok((
            record.credential_configuration_id.as_str(),
            record.credential_identifier.as_deref(),
        ))
    }
}
