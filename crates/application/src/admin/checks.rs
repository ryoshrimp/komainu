//! Checks shared by [`AdminService`](super::AdminService) and the registration service.

use std::collections::BTreeSet;

use komainu_domain::{
    AccessTokenFormat, AuthorizationDetailType, ClientKeys, ClientType, DomainError, GrantType,
    JweSettings, JwksDocument, ResponseMode, ScopeSet, SecurityProfile, SigningAlgorithm,
    TlsClientAuthSubject, TokenEndpointAuthMethod,
};
use komainu_jose::JwkSet;
use komainu_jose::x509::DistinguishedName;

use super::AdminError;
use crate::config::ApplicationConfig;
use crate::deps::Dependencies;
use crate::encryption::select_key;

/// The `unknown value` error of a name that is neither built in nor registered. `None` when
/// the name is built in (the caller then has nothing to refuse).
fn unregistered<T>(parsed: Result<T, komainu_domain::DomainError>) -> Option<AdminError> {
    parsed.err().map(AdminError::Invalid)
}

/// The auth method and grant types must not be in `disabled_auth_methods` / `disabled_grant_types`.
/// `device_code` also needs the Device Authorization Grant to be configured.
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
    if let Some(method) = auth_method
        && !match method {
            TokenEndpointAuthMethod::TlsClientAuth => config.tls_client_auth_available(),
            TokenEndpointAuthMethod::SelfSignedTlsClientAuth => {
                config.self_signed_tls_client_auth_available()
            }
            _ => true,
        }
    {
        return Err(AdminError::AuthMethodDisabled(method.clone()));
    }
    if let Some(grant) = grant_types.into_iter().flatten().find(|g| {
        (**g == GrantType::DeviceCode && config.active_device_authorization().is_none())
            || config.disabled_grant_types.contains(g)
    }) {
        return Err(AdminError::GrantTypeDisabled(grant.clone()));
    }
    Ok(())
}

/// A client that declares a signed response (`response_modes` names `jwt` or `query.jwt`)
/// needs `alg` enabled by `config.signing`. Others are not checked.
pub(crate) fn check_authorization_response_signing(
    config: &ApplicationConfig,
    response_modes: Option<&[ResponseMode]>,
    alg: SigningAlgorithm,
) -> Result<(), AdminError> {
    if !response_modes.is_some_and(|modes| modes.iter().any(ResponseMode::is_jwt)) {
        return Ok(());
    }
    match &config.signing {
        Some(signing) if signing.algorithms().contains(&alg) => Ok(()),
        _ => Err(AdminError::AuthorizationResponseAlgorithmNotEnabled(alg)),
    }
}

/// A `fapi2` client with jwt-format access tokens needs `ES256` enabled by `config.signing`.
pub(crate) fn check_profile_signing(
    config: &ApplicationConfig,
    profile: Option<SecurityProfile>,
    format: AccessTokenFormat,
) -> Result<(), AdminError> {
    if profile.is_none() || format != AccessTokenFormat::Jwt {
        return Ok(());
    }
    let alg = SecurityProfile::FAPI2_SIGNING_ALG;
    match &config.signing {
        Some(signing) if signing.algorithms().contains(&alg) => Ok(()),
        _ => Err(AdminError::AccessTokenAlgorithmNotEnabled(alg)),
    }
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
/// A `jwks_uri` needs a fetcher; without one the client could never use it.
pub(crate) fn check_fetcher(
    deps: &Dependencies,
    keys: Option<&ClientKeys>,
) -> Result<(), AdminError> {
    if matches!(keys, Some(ClientKeys::JwksUri(_))) && !deps.jwks.has_fetcher() {
        return Err(AdminError::InvalidJwks(
            "jwks_uri needs a JWKS fetcher, and none is configured".to_owned(),
        ));
    }
    Ok(())
}

/// Checks the keys of a client. A `jwks` must hold usable signature keys when the client
/// authenticates with them, and a key for the introspection encryption `alg` when it has one.
pub(crate) fn check_keys(
    deps: &Dependencies,
    auth_method: &TokenEndpointAuthMethod,
    keys: Option<&ClientKeys>,
    introspection_encryption: Option<JweSettings>,
) -> Result<(), AdminError> {
    check_fetcher(deps, keys)?;
    if let Some(ClientKeys::Jwks(doc)) = keys {
        let signs = matches!(
            auth_method,
            TokenEndpointAuthMethod::PrivateKeyJwt
                | TokenEndpointAuthMethod::TlsClientAuth
                | TokenEndpointAuthMethod::SelfSignedTlsClientAuth
                | TokenEndpointAuthMethod::Extension(_)
        );
        if signs || introspection_encryption.is_none() {
            check_jwks(doc)?;
        }
        if let Some(settings) = introspection_encryption {
            select_key(doc.as_str(), settings.alg)
                .map_err(|e| AdminError::InvalidJwks(e.to_string()))?;
        }
        if *auth_method == TokenEndpointAuthMethod::SelfSignedTlsClientAuth {
            let set = JwkSet::from_json(doc.as_str())
                .map_err(|e| AdminError::InvalidJwks(e.to_string()))?;
            if set.certificates().is_empty() {
                return Err(AdminError::InvalidJwks(
                    "self_signed_tls_client_auth needs a key with x5c".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

/// `tls_client_certificate_bound_access_tokens` needs `client_certificates` (RFC 8705 §3).
pub(crate) fn check_certificate_bound(
    config: &ApplicationConfig,
    value: bool,
) -> Result<(), AdminError> {
    if value && !config.client_certificates {
        return Err(AdminError::ClientCertificatesDisabled);
    }
    Ok(())
}

/// A `tls_client_auth_subject_dn` must be an RFC 4514 name.
pub(crate) fn check_tls_client_auth_subject(
    subject: Option<&TlsClientAuthSubject>,
) -> Result<(), AdminError> {
    if let Some(TlsClientAuthSubject::SubjectDn(dn)) = subject
        && DistinguishedName::parse(dn).is_err()
    {
        return Err(AdminError::Invalid(DomainError::InvalidValue {
            field: "tls_client_auth_subject_dn",
            reason: "not an RFC 4514 name",
        }));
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
