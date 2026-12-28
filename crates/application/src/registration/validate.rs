//! Validation of registration members into a [`NewClient`] and its [`RegistrationMetadata`]
//! (design §5.3 and §5.4).

use std::collections::BTreeSet;

use komainu_domain::{
    AccessTokenFormat, AccessTokenSettings, AuthorizationDetailType, AuthorizationSettings, Client,
    ClientId, ClientKeys, ClientName, ClientType, DomainError, GrantType, HttpsUrl,
    IntrospectionSettings, JwksDocument, JwksUri, NewClient, RedirectUri, RegistrationMetadata,
    ResponseMode, ScopeSet, ScopeToken, SecurityProfile, SigningAlgorithm, TlsClientAuthSubject,
    TokenEndpointAuthMethod,
};
use serde_json::Value;

use super::error::RegistrationError;
use super::metadata::{Members, boolean, localized, string, string_array};
use crate::deps::Dependencies;

/// Maps a `DomainError` that is not a redirect URI problem.
pub(super) fn domain_error(error: DomainError) -> RegistrationError {
    RegistrationError::metadata(error.to_string())
}

/// Validates the members for client `id`. The caller still runs the shared admin checks.
pub(super) fn validate(
    deps: &Dependencies,
    members: &Members,
    id: &ClientId,
) -> Result<(NewClient, RegistrationMetadata), RegistrationError> {
    let policy = &deps.config.registration;

    let security_profile = string(members, "security_profile")?
        .map(|s| s.parse::<SecurityProfile>())
        .transpose()
        .map_err(domain_error)?;
    let fapi2 = security_profile.is_some();

    let auth_method = match string(members, "token_endpoint_auth_method")? {
        None if fapi2 => SecurityProfile::FAPI2_AUTH_METHOD,
        None => TokenEndpointAuthMethod::ClientSecretBasic,
        Some(s) => TokenEndpointAuthMethod::parse_builtin(&s)
            .or_else(|e| match s.parse() {
                Ok(method @ TokenEndpointAuthMethod::Extension(_)) => Ok(method),
                _ => Err(e),
            })
            .map_err(domain_error)?,
    };
    let client_type = if auth_method == TokenEndpointAuthMethod::None {
        ClientType::Public
    } else {
        ClientType::Confidential
    };

    let grant_types = match string_array(members, "grant_types", RegistrationError::metadata)? {
        None => BTreeSet::from([GrantType::AuthorizationCode]),
        Some(items) => {
            let mut set = BTreeSet::new();
            for item in items {
                let grant = GrantType::parse_builtin(&item)
                    .or_else(|e| match item.parse() {
                        Ok(grant @ (GrantType::Extension(_) | GrantType::PreAuthorizedCode)) => {
                            Ok(grant)
                        }
                        _ => Err(e),
                    })
                    .map_err(domain_error)?;
                if matches!(grant, GrantType::JwtBearer | GrantType::DeviceCode) {
                    return Err(RegistrationError::metadata(format!(
                        "grant type is not supported: {item}"
                    )));
                }
                set.insert(grant);
            }
            set
        }
    };

    let response_types = string_array(members, "response_types", RegistrationError::metadata)?;
    if let Some(types) = response_types {
        let expected: &[&str] = if grant_types.contains(&GrantType::AuthorizationCode) {
            &["code"]
        } else {
            &[]
        };
        let types: BTreeSet<&str> = types.iter().map(String::as_str).collect();
        if types != expected.iter().cloned().collect() {
            return Err(RegistrationError::metadata(
                "response_types must be [\"code\"] with authorization_code and empty otherwise",
            ));
        }
    }

    let redirect_uris = string_array(members, "redirect_uris", RegistrationError::redirect_uri)?
        .unwrap_or_default()
        .into_iter()
        .map(|uri| {
            RedirectUri::try_new(uri).map_err(|e| RegistrationError::redirect_uri(e.to_string()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let grant_list: Vec<GrantType> = grant_types.iter().cloned().collect();
    Client::check_redirect_uris(
        client_type,
        &grant_list,
        &redirect_uris,
        deps.config.allow_private_use_redirect_schemes,
    )
    .map_err(|e| RegistrationError::redirect_uri(e.to_string()))?;

    let allowed: Vec<ScopeToken> = match &policy.allowed_scopes {
        Some(scopes) => scopes.clone(),
        None => deps.config.scopes.iter().map(|d| d.name.clone()).collect(),
    };
    let allowed = ScopeSet::from_tokens(allowed);
    let scope = match string(members, "scope")? {
        None => allowed,
        Some(s) => {
            let requested = ScopeSet::parse(&s).map_err(domain_error)?;
            if !requested.is_subset(&allowed) {
                return Err(RegistrationError::metadata(
                    "scope contains a scope that is not allowed",
                ));
            }
            requested
        }
    };

    let authorization_details_types = string_array(
        members,
        "authorization_details_types",
        RegistrationError::metadata,
    )?
    .unwrap_or_default()
    .into_iter()
    .map(|t| {
        AuthorizationDetailType::try_new(t)
            .map_err(|e| RegistrationError::metadata(format!("authorization_details_types: {e}")))
    })
    .collect::<Result<Vec<_>, _>>()?;
    if authorization_details_types.len() > Client::MAX_AUTHORIZATION_DETAILS_TYPES {
        return Err(RegistrationError::metadata(
            "authorization_details_types must contain at most 20 entries",
        ));
    }
    let supported = deps.authorization_details.supported_types();
    if authorization_details_types.iter().any(|t| {
        !supported.contains(t)
            || policy
                .allowed_authorization_details_types
                .as_ref()
                .is_some_and(|allowed| !allowed.contains(t))
    }) {
        return Err(RegistrationError::metadata(
            "authorization_details_types contains a type that is not allowed",
        ));
    }

    let require_pushed_authorization_requests =
        boolean(members, "require_pushed_authorization_requests")?
            .unwrap_or(fapi2 && SecurityProfile::FAPI2_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS);

    let require_signed_request_object =
        boolean(members, "require_signed_request_object")?.unwrap_or(false);

    let response_modes = string_array(members, "response_modes", RegistrationError::metadata)?
        .map(|modes| {
            modes
                .iter()
                .map(|m| m.parse::<ResponseMode>())
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()
        .map_err(domain_error)?;
    let authorization_signed_response_alg = string(members, "authorization_signed_response_alg")?
        .map(|s| s.parse::<SigningAlgorithm>())
        .transpose()
        .map_err(domain_error)?
        .unwrap_or(if fapi2 {
            SecurityProfile::FAPI2_SIGNING_ALG
        } else {
            SigningAlgorithm::Rs256
        });

    let jwks = members.get("jwks");
    let jwks_uri = string(members, "jwks_uri")?;
    let keys = match (jwks, jwks_uri) {
        (Some(_), Some(_)) => {
            return Err(RegistrationError::metadata(
                "jwks and jwks_uri must not both be given",
            ));
        }
        (Some(Value::Object(_)), None) => {
            let doc = JwksDocument::try_new(jwks.map(Value::to_string).unwrap_or_default())
                .map_err(domain_error)?;
            Some(ClientKeys::Jwks(doc))
        }
        (Some(_), None) => return Err(RegistrationError::metadata("jwks must be an object")),
        (None, Some(uri)) => Some(ClientKeys::JwksUri(
            JwksUri::try_new(uri).map_err(domain_error)?,
        )),
        (None, None) => None,
    };
    if auth_method == TokenEndpointAuthMethod::PrivateKeyJwt && keys.is_none() {
        return Err(RegistrationError::metadata(
            "private_key_jwt requires jwks or jwks_uri",
        ));
    }

    if auth_method == TokenEndpointAuthMethod::SelfSignedTlsClientAuth && keys.is_none() {
        return Err(RegistrationError::metadata(
            "self_signed_tls_client_auth requires jwks or jwks_uri",
        ));
    }

    let mut subjects = Vec::new();
    for member in TlsClientAuthSubject::MEMBERS {
        if let Some(value) = string(members, member)? {
            subjects.push(TlsClientAuthSubject::new(member, &value).map_err(domain_error)?);
        }
    }
    if subjects.len() > 1 {
        return Err(RegistrationError::metadata(format!(
            "only one of {} is allowed",
            TlsClientAuthSubject::MEMBERS.join(", ")
        )));
    }
    let tls_client_auth_subject = subjects.pop();

    let (name_column, metadata) = display_metadata(members, id.as_inner().to_string())?;

    let dpop = boolean(members, "dpop_bound_access_tokens")?;
    let certificate = boolean(members, "tls_client_certificate_bound_access_tokens")?;
    let (dpop_bound_access_tokens, tls_client_certificate_bound_access_tokens) = if fapi2 {
        SecurityProfile::fapi2_sender_constraint(&auth_method, dpop, certificate)
    } else {
        (dpop.unwrap_or(false), certificate.unwrap_or(false))
    };

    let new = NewClient {
        id: id.clone(),
        name: name_column,
        client_type,
        auth_method,
        redirect_uris,
        grant_types,
        default_scopes: scope.clone(),
        allowed_scopes: scope,
        skip_consent: false,
        keys,
        allowed_origins: Vec::new(),
        frame_ancestors: Vec::new(),
        authorization_details_types,
        security_profile,
        tls_client_auth_subject,
        access_token: AccessTokenSettings {
            format: policy.access_token_format,
            audiences: policy.access_token_audiences.clone(),
            signing_alg: if fapi2 {
                SecurityProfile::FAPI2_SIGNING_ALG
            } else {
                match policy.access_token_format {
                    AccessTokenFormat::Jwt => policy.access_token_signing_alg,
                    AccessTokenFormat::Opaque => SigningAlgorithm::Rs256,
                }
            },
            dpop_bound: dpop_bound_access_tokens,
            tls_client_certificate_bound: tls_client_certificate_bound_access_tokens,
        },
        introspection: IntrospectionSettings {
            allowed: false,
            signed_response_alg: if fapi2 {
                SecurityProfile::FAPI2_SIGNING_ALG
            } else {
                SigningAlgorithm::Rs256
            },
            encryption: None,
            resources: Vec::new(),
        },
        authorization: AuthorizationSettings {
            require_pushed_requests: require_pushed_authorization_requests,
            require_signed_request_object,
            response_modes,
            signed_response_alg: authorization_signed_response_alg,
        },
    };
    Ok((new, metadata))
}

/// Reads the display members (`client_name` with language tags, `client_uri`, `logo_uri`,
/// `tos_uri`, `policy_uri`, `contacts`, `software_id`, `software_version`). `default_name` is
/// the name column when `client_name` is absent. Shared with client ID metadata documents.
pub(crate) fn display_metadata(
    members: &Members,
    default_name: String,
) -> Result<(ClientName, RegistrationMetadata), RegistrationError> {
    let mut name = localized(members, "client_name", |v| {
        ClientName::try_new(v.clone())
            .map(|_| v)
            .map_err(domain_error)
    })?;
    let default_name = name.default.take().unwrap_or(default_name);
    let name_column = ClientName::try_new(default_name).map_err(domain_error)?;
    let https = |v: String| HttpsUrl::try_new(v).map_err(domain_error);
    let contacts =
        string_array(members, "contacts", RegistrationError::metadata)?.unwrap_or_default();
    if contacts.len() > 10
        || contacts
            .iter()
            .any(|c| !(1..=320).contains(&c.chars().count()))
    {
        return Err(RegistrationError::metadata(
            "contacts must hold up to 10 entries of 1 to 320 characters",
        ));
    }
    let bounded = |key: &str| -> Result<Option<String>, RegistrationError> {
        let value = string(members, key)?;
        match &value {
            Some(v) if !(1..=255).contains(&v.chars().count()) => Err(RegistrationError::metadata(
                format!("{key} must be 1 to 255 characters"),
            )),
            _ => Ok(value),
        }
    };
    let metadata = RegistrationMetadata {
        client_name: name,
        client_uri: localized(members, "client_uri", https)?,
        logo_uri: localized(members, "logo_uri", https)?,
        tos_uri: localized(members, "tos_uri", https)?,
        policy_uri: localized(members, "policy_uri", https)?,
        contacts,
        software_id: bounded("software_id")?,
        software_version: bounded("software_version")?,
        software_statement: None,
        software_statement_issuer: None,
    };
    Ok((name_column, metadata))
}
