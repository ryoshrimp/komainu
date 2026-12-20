//! Interpretation of a fetched client ID metadata document (design §5.2 and §5.3).

use std::collections::BTreeSet;

use komainu_domain::{
    AccessTokenFormat, AccessTokenSettings, AuthorizationDetailType, AuthorizationSettings, Client,
    ClientId, ClientKeys, ClientType, GrantType, IntrospectionSettings, JwksDocument, JwksUri,
    NewClient, RedirectUri, RegistrationMetadata, ResponseMode, ScopeSet, ScopeToken,
    SecurityProfile, SigningAlgorithm, TokenEndpointAuthMethod,
};
use serde_json::{Map, Value};

use super::TerminalReason;
use crate::admin::checks::{
    check_authorization_response_signing, check_jwks, check_profile_signing,
};
use crate::config::{ApplicationConfig, ClientMetadataDocumentPolicy};
use crate::registration::display_metadata;

type Members = Map<String, Value>;

/// Members of a JWK that only a private key carries (RFC 7517 §4, RFC 7518 §6).
const PRIVATE_JWK_MEMBERS: [&str; 7] = ["d", "p", "q", "dp", "dq", "qi", "k"];

/// Longest client name taken from the host of the URL.
const MAX_HOST_NAME_CHARS: usize = 100;

fn invalid<E>(_: E) -> TerminalReason {
    TerminalReason::InvalidDocument
}

fn string(members: &Members, key: &str) -> Result<Option<String>, TerminalReason> {
    match members.get(key) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(TerminalReason::InvalidDocument),
    }
}

fn boolean(members: &Members, key: &str) -> Result<Option<bool>, TerminalReason> {
    match members.get(key) {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(TerminalReason::InvalidDocument),
    }
}

fn string_array(members: &Members, key: &str) -> Result<Option<Vec<String>>, TerminalReason> {
    match members.get(key) {
        None => Ok(None),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| match v {
                Value::String(s) => Ok(s.clone()),
                _ => Err(TerminalReason::InvalidDocument),
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        Some(_) => Err(TerminalReason::InvalidDocument),
    }
}

/// Turns the body of the document at `url` into the client it describes.
pub(crate) fn interpret(
    url: &ClientId,
    body: &str,
    policy: &ClientMetadataDocumentPolicy,
    config: &ApplicationConfig,
    supported_types: &[AuthorizationDetailType],
) -> Result<(NewClient, RegistrationMetadata), TerminalReason> {
    // 1. A JSON object.
    let members = match serde_json::from_str::<Value>(body) {
        Ok(Value::Object(members)) => members,
        _ => return Err(TerminalReason::InvalidDocument),
    };

    // A missing or non-string `client_id` is an invalid document, not a mismatch (intentional).
    // 2. `client_id` is the URL the document was fetched from.
    match members.get("client_id") {
        Some(Value::String(s)) if s == url.as_inner() => {}
        Some(Value::String(_)) => return Err(TerminalReason::ClientIdMismatch),
        _ => return Err(TerminalReason::InvalidDocument),
    }

    // 3. No shared secrets.
    if members.contains_key("client_secret") || members.contains_key("client_secret_expires_at") {
        return Err(TerminalReason::InvalidDocument);
    }

    // 3b. The security profile.
    let security_profile = string(&members, "security_profile")?
        .map(|s| s.parse::<SecurityProfile>())
        .transpose()
        .map_err(invalid)?;
    let fapi2 = security_profile.is_some();
    check_profile_signing(config, security_profile, policy.access_token_format).map_err(invalid)?;

    // 4. Keys.
    let jwks = members.get("jwks");
    let jwks_uri = string(&members, "jwks_uri")?;
    let keys = match (jwks, jwks_uri) {
        (Some(_), Some(_)) => return Err(TerminalReason::InvalidDocument),
        (Some(value @ Value::Object(_)), None) => {
            let private = value
                .get("keys")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_object)
                .any(|key| PRIVATE_JWK_MEMBERS.iter().any(|m| key.contains_key(*m)));
            if private {
                return Err(TerminalReason::InvalidDocument);
            }
            let doc = JwksDocument::try_new(value.to_string()).map_err(invalid)?;
            check_jwks(&doc).map_err(invalid)?;
            Some(ClientKeys::Jwks(doc))
        }
        (Some(_), None) => return Err(TerminalReason::InvalidDocument),
        (None, Some(uri)) => Some(ClientKeys::JwksUri(JwksUri::try_new(uri).map_err(invalid)?)),
        (None, None) => None,
    };

    // 5. Authentication method.
    let auth_method = select_auth_method(&members, config.allow_public_clients, fapi2)?;
    let keys = match auth_method {
        TokenEndpointAuthMethod::PrivateKeyJwt => {
            Some(keys.ok_or(TerminalReason::InvalidDocument)?)
        }
        _ => None,
    };
    let client_type = if auth_method == TokenEndpointAuthMethod::None {
        ClientType::Public
    } else {
        ClientType::Confidential
    };

    // 6. Grant types.
    let mut supported = vec!["authorization_code", "refresh_token"];
    if auth_method == TokenEndpointAuthMethod::PrivateKeyJwt {
        supported.push("client_credentials");
    }
    let requested = string_array(&members, "grant_types")?
        .unwrap_or_else(|| vec!["authorization_code".to_owned()]);
    let mut grant_types = BTreeSet::new();
    for item in &requested {
        if supported.contains(&item.as_str()) {
            let grant = item.parse::<GrantType>().map_err(invalid)?;
            grant_types.insert(grant);
        }
    }
    if !grant_types.contains(&GrantType::AuthorizationCode) {
        return Err(TerminalReason::InvalidDocument);
    }

    // 7. Response types.
    let response_types =
        string_array(&members, "response_types")?.unwrap_or_else(|| vec!["code".to_owned()]);
    if !response_types.iter().any(|t| t == "code") {
        return Err(TerminalReason::InvalidDocument);
    }

    // 8. Scopes: the requested ones that this server allows to documents.
    let allowed: Vec<ScopeToken> = match &policy.allowed_scopes {
        Some(scopes) => scopes.clone(),
        None => config.scopes.iter().map(|d| d.name.clone()).collect(),
    };
    let scope = match string(&members, "scope")? {
        None => ScopeSet::from_tokens(allowed),
        Some(s) => {
            let requested = ScopeSet::parse(&s).map_err(invalid)?;
            ScopeSet::from_tokens(requested.iter().filter(|t| allowed.contains(t)).cloned())
        }
    };
    if scope.is_empty() {
        return Err(TerminalReason::InvalidDocument);
    }

    // 8b. `authorization_details` types: the requested ones that the server supports and allows
    // to documents. Others are dropped, not rejected.
    let detail_types: Vec<AuthorizationDetailType> =
        string_array(&members, "authorization_details_types")?
            .unwrap_or_default()
            .into_iter()
            .filter_map(|t| AuthorizationDetailType::try_new(t).ok())
            .filter(|t| {
                supported_types.contains(t)
                    && policy
                        .allowed_authorization_details_types
                        .as_ref()
                        .is_none_or(|allowed| allowed.contains(t))
            })
            .fold(Vec::new(), |mut out, t| {
                if !out.contains(&t) && out.len() < Client::MAX_AUTHORIZATION_DETAILS_TYPES {
                    out.push(t);
                }
                out
            });

    // 9. and 10. Display metadata; the name defaults to the host of the URL.
    let host = url.metadata_document_host().unwrap_or_default();
    let default_name: String = host.chars().take(MAX_HOST_NAME_CHARS).collect();
    let (name, metadata) = display_metadata(&members, default_name).map_err(invalid)?;

    // 11. Redirect URIs.
    let redirect_uris = string_array(&members, "redirect_uris")?
        .unwrap_or_default()
        .into_iter()
        .map(|uri| RedirectUri::try_new(uri).map_err(invalid))
        .collect::<Result<Vec<_>, _>>()?;
    let grant_list: Vec<GrantType> = grant_types.iter().cloned().collect();
    Client::check_redirect_uris(
        client_type,
        &grant_list,
        &redirect_uris,
        config.allow_private_use_redirect_schemes,
    )
    .map_err(invalid)?;

    let require_pushed_authorization_requests =
        boolean(&members, "require_pushed_authorization_requests")?
            .unwrap_or(fapi2 && SecurityProfile::FAPI2_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS);

    let require_signed_request_object =
        boolean(&members, "require_signed_request_object")?.unwrap_or(false);

    let response_modes = string_array(&members, "response_modes")?
        .map(|modes| {
            modes
                .iter()
                .map(|m| m.parse::<ResponseMode>())
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()
        .map_err(invalid)?;
    let authorization_signed_response_alg = string(&members, "authorization_signed_response_alg")?
        .map(|s| s.parse::<SigningAlgorithm>())
        .transpose()
        .map_err(invalid)?
        .unwrap_or(if fapi2 {
            SecurityProfile::FAPI2_SIGNING_ALG
        } else {
            SigningAlgorithm::Rs256
        });
    check_authorization_response_signing(
        config,
        response_modes.as_deref(),
        authorization_signed_response_alg,
    )
    .map_err(invalid)?;

    // The document is shared by several authorization servers, so a server without client
    // certificates ignores the member instead of refusing the document.
    let dpop = boolean(&members, "dpop_bound_access_tokens")?;
    let certificate = if config.client_certificates {
        boolean(&members, "tls_client_certificate_bound_access_tokens")?
    } else {
        None
    };
    let (dpop_bound_access_tokens, tls_client_certificate_bound_access_tokens) = if fapi2 {
        SecurityProfile::fapi2_sender_constraint(&auth_method, dpop, certificate)
    } else {
        (dpop.unwrap_or(false), certificate.unwrap_or(false))
    };

    // 12. Everything the document cannot say is fixed.
    let new = NewClient {
        id: url.clone(),
        name,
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
        authorization_details_types: detail_types,
        security_profile,
        tls_client_auth_subject: None,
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

/// Design §5.3: the first method of the server's priority order that the document offers.
fn select_auth_method(
    members: &Members,
    allow_public_clients: bool,
    fapi2: bool,
) -> Result<TokenEndpointAuthMethod, TerminalReason> {
    let singular = string(members, "token_endpoint_auth_method")?;
    let candidates = match string_array(members, "token_endpoint_auth_methods_supported")? {
        Some(list) => {
            if let Some(one) = &singular
                && !list.contains(one)
            {
                return Err(TerminalReason::InvalidDocument);
            }
            list
        }
        // No method at all means `none`, which a `fapi2` client cannot use.
        None => vec![singular.unwrap_or_else(|| "none".to_owned())],
    };
    let mut supported = vec![TokenEndpointAuthMethod::PrivateKeyJwt];
    if allow_public_clients && !fapi2 {
        supported.push(TokenEndpointAuthMethod::None);
    }
    supported
        .into_iter()
        .find(|m| candidates.iter().any(|c| c == m.as_str()))
        .ok_or(TerminalReason::InvalidDocument)
}
