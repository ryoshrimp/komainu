//! Reading client metadata members and building the client information response.

use komainu_domain::{
    Client, ClientKeys, GrantType, LanguageTag, Localized, OpaqueToken, TokenEndpointAuthMethod,
};
use serde_json::{Map, Value, json};

use super::ClientInformation;
use super::error::RegistrationError;

/// Members of a registration request.
pub(super) type Members = Map<String, Value>;

fn wrong_type(name: &str, expected: &str) -> RegistrationError {
    RegistrationError::metadata(format!("{name} must be {expected}"))
}

/// A string member. A member of another type is `InvalidClientMetadata`.
pub(super) fn string(members: &Members, name: &str) -> Result<Option<String>, RegistrationError> {
    match members.get(name) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(wrong_type(name, "a string")),
    }
}

/// A boolean member. A member of another type is `InvalidClientMetadata`.
pub(super) fn boolean(members: &Members, name: &str) -> Result<Option<bool>, RegistrationError> {
    match members.get(name) {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(wrong_type(name, "a boolean")),
    }
}

/// An array of strings. `wrong` builds the error for a value of another type.
pub(super) fn string_array(
    members: &Members,
    name: &str,
    wrong: fn(String) -> RegistrationError,
) -> Result<Option<Vec<String>>, RegistrationError> {
    let message = format!("{name} must be an array of strings");
    match members.get(name) {
        None => Ok(None),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()
            .map(Some)
            .ok_or_else(|| wrong(message)),
        Some(_) => Err(wrong(message)),
    }
}

/// A member with optional `name#tag` variants. Members with `#` after another name are ignored;
/// an invalid tag, or a tag given twice in different cases, is `InvalidClientMetadata`.
pub(super) fn localized<T>(
    members: &Members,
    base: &str,
    parse: impl Fn(String) -> Result<T, RegistrationError>,
) -> Result<Localized<T>, RegistrationError> {
    let mut out = Localized::default();
    for (key, value) in members {
        let tag = match key.split_once('#') {
            _ if key == base => None,
            Some((prefix, tag)) if prefix == base => Some(tag),
            _ => continue,
        };
        let Value::String(value) = value else {
            return Err(wrong_type(key, "a string"));
        };
        let parsed = parse(value.clone())?;
        match tag {
            None => out.default = Some(parsed),
            Some(tag) => {
                let tag = LanguageTag::try_new(tag.to_owned()).map_err(|_| {
                    RegistrationError::metadata(format!("{key}: invalid language tag"))
                })?;
                if out.tagged.insert(tag, parsed).is_some() {
                    return Err(RegistrationError::metadata(format!(
                        "{base} is given twice for the same language tag"
                    )));
                }
            }
        }
    }
    Ok(out)
}

fn put_localized<T>(
    body: &mut Members,
    name: &str,
    value: &Localized<T>,
    text: impl Fn(&T) -> &str,
) {
    if let Some(default) = &value.default {
        body.insert(name.to_owned(), json!(text(default)));
    }
    for (tag, value) in &value.tagged {
        body.insert(format!("{name}#{}", tag.as_str()), json!(text(value)));
    }
}

/// The client information response (RFC 7591 §3.2.1, RFC 7592 §3). `secret` is only given at
/// registration; `rat` is the registration access token to return.
pub(super) fn client_information(
    client: &Client,
    secret: Option<&OpaqueToken>,
    rat: &OpaqueToken,
    base: &str,
) -> ClientInformation {
    let mut body = Members::new();
    let id = client.id().as_inner().to_string();
    body.insert("client_id".to_owned(), json!(id));
    body.insert(
        "client_id_issued_at".to_owned(),
        json!(client.created_at().unix_timestamp()),
    );
    if matches!(
        client.auth_method(),
        TokenEndpointAuthMethod::ClientSecretBasic | TokenEndpointAuthMethod::ClientSecretPost
    ) {
        if let Some(secret) = secret {
            body.insert("client_secret".to_owned(), json!(secret.expose()));
        }
        body.insert("client_secret_expires_at".to_owned(), json!(0));
    }
    body.insert("registration_access_token".to_owned(), json!(rat.expose()));
    body.insert(
        "registration_client_uri".to_owned(),
        json!(format!("{base}/{id}")),
    );

    let uris: Vec<&str> = client.redirect_uris().iter().map(|u| u.as_str()).collect();
    body.insert("redirect_uris".to_owned(), json!(uris));
    body.insert(
        "token_endpoint_auth_method".to_owned(),
        json!(client.auth_method().as_str()),
    );
    let grants: Vec<&str> = client.grant_types().iter().map(GrantType::as_str).collect();
    body.insert("grant_types".to_owned(), json!(grants));
    let response_types: &[&str] = if client.supports_grant(&GrantType::AuthorizationCode) {
        &["code"]
    } else {
        &[]
    };
    body.insert("response_types".to_owned(), json!(response_types));
    body.insert(
        "scope".to_owned(),
        json!(client.allowed_scopes().to_string()),
    );
    let detail_types: Vec<&str> = client
        .authorization_details_types()
        .iter()
        .map(|t| t.as_str())
        .collect();
    body.insert(
        "authorization_details_types".to_owned(),
        json!(detail_types),
    );
    body.insert(
        "require_pushed_authorization_requests".to_owned(),
        json!(client.require_pushed_authorization_requests()),
    );
    body.insert(
        "require_signed_request_object".to_owned(),
        json!(client.require_signed_request_object()),
    );
    body.insert(
        "authorization_signed_response_alg".to_owned(),
        json!(client.authorization_signed_response_alg().as_str()),
    );
    if let Some(modes) = client.response_modes() {
        body.insert(
            "response_modes".to_owned(),
            json!(modes.iter().map(|m| m.as_str()).collect::<Vec<_>>()),
        );
    }
    if let Some(subject) = client.tls_client_auth_subject() {
        body.insert(subject.member().to_owned(), json!(subject.value()));
    }
    match client.keys() {
        Some(ClientKeys::Jwks(doc)) => {
            if let Ok(jwks) = serde_json::from_str::<Value>(doc.as_str()) {
                body.insert("jwks".to_owned(), jwks);
            }
        }
        Some(ClientKeys::JwksUri(uri)) => {
            body.insert("jwks_uri".to_owned(), json!(uri.as_str()));
        }
        None => {}
    }
    body.insert(
        "dpop_bound_access_tokens".to_owned(),
        json!(client.dpop_bound_access_tokens()),
    );
    body.insert(
        "tls_client_certificate_bound_access_tokens".to_owned(),
        json!(client.tls_client_certificate_bound_access_tokens()),
    );
    body.insert("client_name".to_owned(), json!(client.name().as_inner()));
    if let Some(profile) = client.security_profile() {
        body.insert("security_profile".to_owned(), json!(profile.as_str()));
    }
    if let Some(meta) = client.registration_metadata() {
        put_localized(&mut body, "client_name", &meta.client_name, String::as_str);
        put_localized(&mut body, "client_uri", &meta.client_uri, |u| u.as_str());
        put_localized(&mut body, "logo_uri", &meta.logo_uri, |u| u.as_str());
        put_localized(&mut body, "tos_uri", &meta.tos_uri, |u| u.as_str());
        put_localized(&mut body, "policy_uri", &meta.policy_uri, |u| u.as_str());
        body.insert("contacts".to_owned(), json!(meta.contacts));
        if let Some(v) = &meta.software_id {
            body.insert("software_id".to_owned(), json!(v));
        }
        if let Some(v) = &meta.software_version {
            body.insert("software_version".to_owned(), json!(v));
        }
        if let Some(v) = &meta.software_statement {
            body.insert("software_statement".to_owned(), json!(v));
        }
    }
    ClientInformation { body }
}
