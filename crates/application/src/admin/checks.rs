//! Checks shared by [`AdminService`](super::AdminService) and the registration service.

use std::collections::BTreeSet;

use komainu_domain::{
    AuthorizationDetailType, ClientKeys, ClientType, GrantType, JwksDocument, ScopeSet,
    TokenEndpointAuthMethod,
};
use komainu_jose::JwkSet;

use super::AdminError;
use crate::deps::Dependencies;

/// The `unknown value` error of a name that is neither built in nor registered. `None` when
/// the name is built in (the caller then has nothing to refuse).
fn unregistered<T>(parsed: Result<T, komainu_domain::DomainError>) -> Option<AdminError> {
    parsed.err().map(AdminError::Invalid)
}

/// The auth method and grant types must not be in `disabled_auth_methods` / `disabled_grant_types`.
pub(crate) fn check_enabled(
    deps: &Dependencies,
    auth_method: Option<&TokenEndpointAuthMethod>,
    grant_types: Option<&BTreeSet<GrantType>>,
) -> Result<(), AdminError> {
    let config = &deps.config;
    if let Some(method @ TokenEndpointAuthMethod::Extension(name)) = auth_method
        && !deps.extension_client_auths.iter().any(|e| {
            e.method() == name.as_str() || e.additional_methods().iter().any(|m| m == name.as_str())
        })
        && let Some(e) = unregistered(TokenEndpointAuthMethod::parse_builtin(method.as_str()))
    {
        return Err(e);
    }
    for grant in grant_types.into_iter().flatten() {
        let registered = match grant {
            // The grant exists only with `CredentialDatasets`.
            GrantType::PreAuthorizedCode => deps.credential_datasets.is_some(),
            GrantType::Extension(name) => deps
                .extension_grants
                .iter()
                .any(|e| e.grant_type() == name.as_str()),
            _ => true,
        };
        if !registered && let Some(e) = unregistered(GrantType::parse_builtin(grant.as_str())) {
            return Err(e);
        }
    }
    if let Some(method) = auth_method
        && config.disabled_auth_methods.contains(method)
    {
        return Err(AdminError::AuthMethodDisabled(method.clone()));
    }
    if let Some(grant) = grant_types
        .into_iter()
        .flatten()
        .find(|g| config.disabled_grant_types.contains(g))
    {
        return Err(AdminError::GrantTypeDisabled(grant.clone()));
    }
    Ok(())
}

/// Every scope must be defined in `ApplicationConfig::scopes`.
pub(crate) fn check_scopes(deps: &Dependencies, scopes: &ScopeSet) -> Result<(), AdminError> {
    for scope in scopes.iter() {
        if !deps.config.scopes.iter().any(|d| d.name == *scope) {
            return Err(AdminError::UnknownScope(scope.as_str().to_owned()));
        }
    }
    Ok(())
}

/// Every `authorization_details` type must be one the server supports.
pub(crate) fn check_authorization_details_types(
    deps: &Dependencies,
    types: &[AuthorizationDetailType],
) -> Result<(), AdminError> {
    let supported = deps.authorization_details.supported_types();
    match types.iter().find(|t| !supported.contains(t)) {
        Some(t) => Err(AdminError::UnsupportedAuthorizationDetailsType(
            t.as_str().to_owned(),
        )),
        None => Ok(()),
    }
}

/// A `jwks` document must hold 1 to 10 usable public keys. `jwks_uri` is not fetched here.
pub(crate) fn check_keys(deps: &Dependencies, keys: Option<&ClientKeys>) -> Result<(), AdminError> {
    match keys {
        Some(ClientKeys::Jwks(doc)) => check_jwks(doc)?,
        // Without a fetcher such a client could never authenticate.
        Some(ClientKeys::JwksUri(_)) if !deps.jwks.has_fetcher() => {
            return Err(AdminError::InvalidJwks(
                "jwks_uri needs a JWKS fetcher, and none is configured".to_owned(),
            ));
        }
        _ => {}
    }
    Ok(())
}

pub(crate) fn check_jwks(doc: &JwksDocument) -> Result<(), AdminError> {
    let set =
        JwkSet::from_json(doc.as_str()).map_err(|e| AdminError::InvalidJwks(e.to_string()))?;
    let count = set.keys().len();
    if !(1..=10).contains(&count) {
        return Err(AdminError::InvalidJwks(format!(
            "expected 1 to 10 usable keys, found {count}"
        )));
    }
    Ok(())
}

/// Public clients need `allow_public_clients`.
pub(crate) fn check_public_allowed(
    deps: &Dependencies,
    client_type: ClientType,
) -> Result<(), AdminError> {
    if client_type == ClientType::Public && !deps.config.allow_public_clients {
        return Err(AdminError::PublicClientsDisabled);
    }
    Ok(())
}
