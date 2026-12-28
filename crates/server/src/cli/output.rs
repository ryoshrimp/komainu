//! Rendering of views as text or JSON.

use std::collections::BTreeMap;

use clap::ValueEnum;
use komainu::application::{
    ClientView, InitialAccessTokenView, IssuedInitialAccessToken, IssuerView, ResourceServerView,
    SubjectMappingView, UserView,
};
use komainu::domain::{ClientKeys, JwksDocument, OpaqueToken};
use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::Exit;

/// `--output` choices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Text,
    Json,
}

pub(super) fn rfc3339(at: OffsetDateTime) -> String {
    at.format(&Rfc3339).unwrap_or_default()
}

fn status(active: bool) -> &'static str {
    if active { "active" } else { "disabled" }
}

/// `deleted` wins over `disabled`: a deleted client is never active.
fn client_status(view: &ClientView) -> &'static str {
    if view.deleted_at.is_some() {
        "deleted"
    } else {
        status(view.active)
    }
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum KeysJson {
    Jwks { jwks: serde_json::Value },
    JwksUri { jwks_uri: String },
}

impl KeysJson {
    fn new(keys: &ClientKeys) -> Self {
        match keys {
            ClientKeys::Jwks(doc) => Self::Jwks {
                jwks: jwks_value(doc),
            },
            ClientKeys::JwksUri(uri) => Self::JwksUri {
                jwks_uri: uri.as_str().to_owned(),
            },
        }
    }
}

/// The registered JWKS as a JSON value (the string itself if it does not parse).
fn jwks_value(doc: &JwksDocument) -> serde_json::Value {
    serde_json::from_str(doc.as_str())
        .unwrap_or_else(|_| serde_json::Value::String(doc.as_str().to_owned()))
}

fn jwks_key_count(doc: &JwksDocument) -> usize {
    jwks_value(doc)
        .get("keys")
        .and_then(|k| k.as_array().map(Vec::len))
        .unwrap_or(0)
}

/// One line of `show` text output: `keys: jwks (N keys)` or `keys: jwks_uri <URL>`.
fn keys_line(keys: &ClientKeys) -> String {
    match keys {
        ClientKeys::Jwks(doc) => {
            let count = jwks_key_count(doc);
            format!("keys: jwks ({count} keys)")
        }
        ClientKeys::JwksUri(uri) => format!("keys: jwks_uri {}", uri.as_str()),
    }
}

#[derive(Serialize)]
struct ClientJson<'a> {
    client_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<&'a str>,
    name: &'a str,
    client_type: &'static str,
    auth_method: String,
    redirect_uris: Vec<&'a str>,
    allowed_origins: Vec<&'a str>,
    frame_ancestors: Vec<&'a str>,
    access_token_format: &'static str,
    access_token_audiences: Vec<&'a str>,
    authorization_details_types: Vec<&'a str>,
    access_token_signing_alg: &'static str,
    grant_types: Vec<String>,
    allowed_scopes: Vec<&'a str>,
    default_scopes: Vec<&'a str>,
    skip_consent: bool,
    introspection_allowed: bool,
    introspection_signed_response_alg: &'static str,
    introspection_encrypted_response_alg: Option<&'static str>,
    introspection_encrypted_response_enc: Option<&'static str>,
    introspection_resources: Vec<&'a str>,
    dpop_bound_access_tokens: bool,
    tls_client_certificate_bound_access_tokens: bool,
    require_pushed_authorization_requests: bool,
    require_signed_request_object: bool,
    response_modes: Option<Vec<&'static str>>,
    authorization_signed_response_alg: &'static str,
    #[serde(flatten)]
    tls_client_auth_subject: Option<BTreeMap<&'static str, String>>,
    security_profile: Option<&'static str>,
    keys: Option<KeysJson>,
    active: bool,
    origin: &'static str,
    deleted_at: Option<String>,
    created_at: String,
    updated_at: String,
}

impl<'a> ClientJson<'a> {
    fn new(view: &'a ClientView, secret: Option<&'a OpaqueToken>) -> Self {
        Self {
            client_id: view.id.as_inner(),
            client_secret: secret.map(OpaqueToken::expose),
            name: view.name.as_inner(),
            client_type: view.client_type.as_str(),
            auth_method: view.auth_method.as_str().to_owned(),
            redirect_uris: view.redirect_uris.iter().map(|u| u.as_str()).collect(),
            allowed_origins: view.allowed_origins.iter().map(|o| o.as_str()).collect(),
            frame_ancestors: view.frame_ancestors.iter().map(|o| o.as_str()).collect(),
            access_token_format: view.access_token.format.as_str(),
            access_token_audiences: view
                .access_token
                .audiences
                .iter()
                .map(|u| u.as_str())
                .collect(),
            authorization_details_types: view
                .authorization_details_types
                .iter()
                .map(|t| t.as_str())
                .collect(),
            access_token_signing_alg: view.access_token.signing_alg.as_str(),
            grant_types: view
                .grant_types
                .iter()
                .map(|g| g.as_str().to_owned())
                .collect(),
            allowed_scopes: view.allowed_scopes.iter().map(|s| s.as_str()).collect(),
            default_scopes: view.default_scopes.iter().map(|s| s.as_str()).collect(),
            skip_consent: view.skip_consent,
            introspection_allowed: view.introspection.allowed,
            introspection_signed_response_alg: view.introspection.signed_response_alg.as_str(),
            introspection_encrypted_response_alg: view
                .introspection
                .encryption
                .map(|e| e.alg.as_str()),
            introspection_encrypted_response_enc: view
                .introspection
                .encryption
                .map(|e| e.enc.as_str()),
            introspection_resources: view
                .introspection
                .resources
                .iter()
                .map(|u| u.as_str())
                .collect(),
            dpop_bound_access_tokens: view.access_token.dpop_bound,
            tls_client_certificate_bound_access_tokens: view
                .access_token
                .tls_client_certificate_bound,
            require_pushed_authorization_requests: view.authorization.require_pushed_requests,
            require_signed_request_object: view.authorization.require_signed_request_object,
            response_modes: view
                .authorization
                .response_modes
                .as_ref()
                .map(|modes| modes.iter().map(|m| m.as_str()).collect()),
            authorization_signed_response_alg: view.authorization.signed_response_alg.as_str(),
            tls_client_auth_subject: view
                .tls_client_auth_subject
                .as_ref()
                .map(|s| BTreeMap::from([(s.member(), s.value())])),
            security_profile: view.security_profile.map(|p| p.as_str()),
            keys: view.keys.as_ref().map(KeysJson::new),
            active: view.active,
            origin: view.origin.as_str(),
            deleted_at: view.deleted_at.map(rfc3339),
            created_at: rfc3339(view.created_at),
            updated_at: rfc3339(view.updated_at),
        }
    }
}

#[derive(Serialize)]
struct UserJson<'a> {
    user_id: String,
    username: &'a str,
    active: bool,
    created_at: String,
    updated_at: String,
}

impl<'a> UserJson<'a> {
    fn new(view: &'a UserView) -> Self {
        Self {
            user_id: view.id.as_inner().hyphenated().to_string(),
            username: view.username.as_str(),
            active: view.active,
            created_at: rfc3339(view.created_at),
            updated_at: rfc3339(view.updated_at),
        }
    }
}

#[derive(Serialize)]
struct IssuerJson<'a> {
    id: &'a str,
    status: &'static str,
    allowed_clients: Vec<&'a str>,
    software_statements_allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    jwks: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    jwks_uri: Option<&'a str>,
    created_at: String,
    updated_at: String,
}

impl<'a> IssuerJson<'a> {
    fn new(view: &'a IssuerView) -> Self {
        let (jwks, jwks_uri) = match &view.keys {
            ClientKeys::Jwks(doc) => (Some(jwks_value(doc)), None),
            ClientKeys::JwksUri(uri) => (None, Some(uri.as_str())),
        };
        Self {
            id: view.id.as_inner(),
            status: view.status.as_str(),
            allowed_clients: view
                .allowed_clients
                .iter()
                .map(|c| c.as_inner().as_str())
                .collect(),
            software_statements_allowed: view.software_statements_allowed,
            jwks,
            jwks_uri,
            created_at: rfc3339(view.created_at),
            updated_at: rfc3339(view.updated_at),
        }
    }
}

#[derive(Serialize)]
struct SubjectMappingJson<'a> {
    subject: &'a str,
    username: &'a str,
    user_id: String,
    updated_at: String,
}

impl<'a> SubjectMappingJson<'a> {
    fn new(view: &'a SubjectMappingView) -> Self {
        Self {
            subject: view.subject.as_inner(),
            username: view.username.as_str(),
            user_id: view.user_id.as_inner().hyphenated().to_string(),
            updated_at: rfc3339(view.updated_at),
        }
    }
}

#[derive(Serialize)]
struct ResourceServerJson<'a> {
    uri: &'a str,
    alg: &'static str,
    enc: &'static str,
    jwks: Option<serde_json::Value>,
    jwks_uri: Option<&'a str>,
    created_at: String,
    updated_at: String,
}

impl<'a> ResourceServerJson<'a> {
    fn new(view: &'a ResourceServerView) -> Self {
        let (jwks, jwks_uri) = match &view.keys {
            ClientKeys::Jwks(doc) => (Some(jwks_value(doc)), None),
            ClientKeys::JwksUri(uri) => (None, Some(uri.as_str())),
        };
        Self {
            uri: view.uri.as_str(),
            alg: view.encryption.alg.as_str(),
            enc: view.encryption.enc.as_str(),
            jwks,
            jwks_uri,
            created_at: rfc3339(view.created_at),
            updated_at: rfc3339(view.updated_at),
        }
    }
}

/// Prints one resource server (`register`, `update` and `show`).
pub fn print_resource_server(format: OutputFormat, view: &ResourceServerView) -> Result<(), Exit> {
    match format {
        OutputFormat::Json => println!("{}", to_json(&ResourceServerJson::new(view))?),
        OutputFormat::Text => {
            println!("uri: {}", view.uri.as_str());
            println!("alg: {}", view.encryption.alg.as_str());
            println!("enc: {}", view.encryption.enc.as_str());
            println!("{}", keys_line(&view.keys));
            println!("created_at: {}", rfc3339(view.created_at));
            println!("updated_at: {}", rfc3339(view.updated_at));
        }
    }
    Ok(())
}

/// Prints a list of resource servers: a JSON array, or one tab-separated line each.
pub fn print_resource_server_list(
    format: OutputFormat,
    views: &[ResourceServerView],
) -> Result<(), Exit> {
    match format {
        OutputFormat::Json => {
            let items: Vec<_> = views.iter().map(ResourceServerJson::new).collect();
            println!("{}", to_json(&items)?);
        }
        OutputFormat::Text => {
            for view in views {
                println!(
                    "{}\t{}\t{}\t{}",
                    view.uri.as_str(),
                    view.encryption.alg.as_str(),
                    view.encryption.enc.as_str(),
                    match view.keys {
                        ClientKeys::Jwks(_) => "jwks",
                        ClientKeys::JwksUri(_) => "jwks_uri",
                    }
                );
            }
        }
    }
    Ok(())
}

pub(super) fn to_json<T: Serialize>(value: &T) -> Result<String, Exit> {
    serde_json::to_string(value).map_err(Exit::runtime)
}

/// Prints one client. The secret is passed only by `create` and `rotate-secret`.
pub fn print_client(
    format: OutputFormat,
    view: &ClientView,
    secret: Option<&OpaqueToken>,
) -> Result<(), Exit> {
    match format {
        OutputFormat::Json => println!("{}", to_json(&ClientJson::new(view, secret))?),
        OutputFormat::Text => {
            println!("client_id: {}", view.id.as_inner());
            print_secret_line(secret);
        }
    }
    Ok(())
}

/// Prints the id and the secret of `rotate-secret`, in the same shape as `create`.
pub fn print_rotated(
    format: OutputFormat,
    view: &ClientView,
    secret: &OpaqueToken,
) -> Result<(), Exit> {
    print_client(format, view, Some(secret))
}

fn print_secret_line(secret: Option<&OpaqueToken>) {
    if let Some(secret) = secret {
        println!("client_secret: {}", secret.expose());
        eprintln!("Store the client secret now. It cannot be shown again.");
    }
}

/// Prints one client with all its fields (`show`, `update`).
pub fn print_client_details(format: OutputFormat, view: &ClientView) -> Result<(), Exit> {
    match format {
        OutputFormat::Json => println!("{}", to_json(&ClientJson::new(view, None))?),
        OutputFormat::Text => {
            let join = |items: Vec<&str>| items.join(" ");
            println!("client_id: {}", view.id.as_inner());
            println!("name: {}", view.name.as_inner());
            println!("client_type: {}", view.client_type.as_str());
            println!("auth_method: {}", view.auth_method.as_str());
            println!(
                "redirect_uris: {}",
                join(view.redirect_uris.iter().map(|u| u.as_str()).collect())
            );
            println!(
                "allowed_origins: {}",
                join(view.allowed_origins.iter().map(|o| o.as_str()).collect())
            );
            println!(
                "frame_ancestors: {}",
                join(view.frame_ancestors.iter().map(|o| o.as_str()).collect())
            );
            println!("access_token_format: {}", view.access_token.format.as_str());
            println!(
                "access_token_audiences: {}",
                join(
                    view.access_token
                        .audiences
                        .iter()
                        .map(|u| u.as_str())
                        .collect()
                )
            );
            println!(
                "authorization_details_types: {}",
                join(
                    view.authorization_details_types
                        .iter()
                        .map(|t| t.as_str())
                        .collect()
                )
            );
            println!(
                "access_token_signing_alg: {}",
                view.access_token.signing_alg.as_str()
            );
            println!(
                "grant_types: {}",
                join(view.grant_types.iter().map(|g| g.as_str()).collect())
            );
            println!("allowed_scopes: {}", view.allowed_scopes);
            println!("default_scopes: {}", view.default_scopes);
            println!("skip_consent: {}", view.skip_consent);
            println!("introspection_allowed: {}", view.introspection.allowed);
            println!(
                "introspection_signed_response_alg: {}",
                view.introspection.signed_response_alg.as_str()
            );
            if let Some(encryption) = view.introspection.encryption {
                println!(
                    "introspection_encrypted_response_alg: {}",
                    encryption.alg.as_str()
                );
                println!(
                    "introspection_encrypted_response_enc: {}",
                    encryption.enc.as_str()
                );
            }
            println!(
                "introspection_resources: {}",
                join(
                    view.introspection
                        .resources
                        .iter()
                        .map(|u| u.as_str())
                        .collect()
                )
            );
            println!("dpop_bound_access_tokens: {}", view.access_token.dpop_bound);
            println!(
                "tls_client_certificate_bound_access_tokens: {}",
                view.access_token.tls_client_certificate_bound
            );
            println!(
                "require_pushed_authorization_requests: {}",
                view.authorization.require_pushed_requests
            );
            println!(
                "require_signed_request_object: {}",
                view.authorization.require_signed_request_object
            );
            if let Some(subject) = &view.tls_client_auth_subject {
                println!("{}: {}", subject.member(), subject.value());
            }
            println!(
                "response_modes: {}",
                join(
                    view.authorization
                        .response_modes
                        .iter()
                        .flatten()
                        .map(|m| m.as_str())
                        .collect()
                )
            );
            println!(
                "authorization_signed_response_alg: {}",
                view.authorization.signed_response_alg.as_str()
            );
            println!(
                "security_profile: {}",
                view.security_profile.map_or("", |p| p.as_str())
            );
            if let Some(keys) = &view.keys {
                println!("{}", keys_line(keys));
            }
            println!("status: {}", client_status(view));
            println!("active: {}", view.active);
            println!("origin: {}", view.origin.as_str());
            if let Some(deleted_at) = view.deleted_at {
                println!("deleted_at: {}", rfc3339(deleted_at));
            }
            println!("created_at: {}", rfc3339(view.created_at));
            println!("updated_at: {}", rfc3339(view.updated_at));
        }
    }
    Ok(())
}

/// Prints a list of clients: a JSON array, or one tab-separated line per client.
pub fn print_client_list(format: OutputFormat, views: &[ClientView]) -> Result<(), Exit> {
    match format {
        OutputFormat::Json => {
            let items: Vec<_> = views.iter().map(|v| ClientJson::new(v, None)).collect();
            println!("{}", to_json(&items)?);
        }
        OutputFormat::Text => {
            for view in views {
                println!(
                    "{}\t{}\t{}\t{}\t{}\t{}",
                    view.id.as_inner(),
                    view.name.as_inner(),
                    view.client_type.as_str(),
                    client_status(view),
                    view.origin.as_str(),
                    view.deleted_at.map(rfc3339).unwrap_or_default()
                );
            }
        }
    }
    Ok(())
}

/// Prints one user with all its fields.
pub fn print_user_details(format: OutputFormat, view: &UserView) -> Result<(), Exit> {
    match format {
        OutputFormat::Json => println!("{}", to_json(&UserJson::new(view))?),
        OutputFormat::Text => {
            println!("user_id: {}", view.id.as_inner().hyphenated());
            println!("username: {}", view.username.as_str());
            println!("active: {}", view.active);
            println!("created_at: {}", rfc3339(view.created_at));
            println!("updated_at: {}", rfc3339(view.updated_at));
        }
    }
    Ok(())
}

/// Prints a list of users: a JSON array, or `<username>\t<active|disabled>` per line.
pub fn print_user_list(format: OutputFormat, views: &[UserView]) -> Result<(), Exit> {
    match format {
        OutputFormat::Json => {
            let items: Vec<_> = views.iter().map(UserJson::new).collect();
            println!("{}", to_json(&items)?);
        }
        OutputFormat::Text => {
            for view in views {
                println!("{}\t{}", view.username.as_str(), status(view.active));
            }
        }
    }
    Ok(())
}

/// Prints one issuer with all its fields (`create`, `show`, `update`).
pub fn print_issuer_details(format: OutputFormat, view: &IssuerView) -> Result<(), Exit> {
    match format {
        OutputFormat::Json => println!("{}", to_json(&IssuerJson::new(view))?),
        OutputFormat::Text => {
            let clients: Vec<&str> = view
                .allowed_clients
                .iter()
                .map(|c| c.as_inner().as_str())
                .collect();
            println!("id: {}", view.id.as_inner());
            println!("status: {}", view.status.as_str());
            println!("clients: {}", clients.join(","));
            println!(
                "software_statements: {}",
                if view.software_statements_allowed {
                    "allow"
                } else {
                    "deny"
                }
            );
            println!("{}", keys_line(&view.keys));
            println!("created_at: {}", rfc3339(view.created_at));
            println!("updated_at: {}", rfc3339(view.updated_at));
        }
    }
    Ok(())
}

/// Prints a list of issuers: a JSON array, or one tab-separated line per issuer.
pub fn print_issuer_list(format: OutputFormat, views: &[IssuerView]) -> Result<(), Exit> {
    match format {
        OutputFormat::Json => {
            let items: Vec<_> = views.iter().map(IssuerJson::new).collect();
            println!("{}", to_json(&items)?);
        }
        OutputFormat::Text => {
            for view in views {
                println!(
                    "{}\t{}\t{}",
                    view.id.as_inner(),
                    view.status.as_str(),
                    if view.software_statements_allowed {
                        "allow"
                    } else {
                        "deny"
                    }
                );
            }
        }
    }
    Ok(())
}

/// Prints one subject mapping (`map-subject`).
pub fn print_subject_mapping(format: OutputFormat, view: &SubjectMappingView) -> Result<(), Exit> {
    match format {
        OutputFormat::Json => println!("{}", to_json(&SubjectMappingJson::new(view))?),
        OutputFormat::Text => {
            println!("subject: {}", view.subject.as_inner());
            println!("username: {}", view.username.as_str());
            println!("user_id: {}", view.user_id.as_inner().hyphenated());
            println!("updated_at: {}", rfc3339(view.updated_at));
        }
    }
    Ok(())
}

/// Prints a list of subject mappings: a JSON array, or one tab-separated line per mapping.
pub fn print_subject_mapping_list(
    format: OutputFormat,
    views: &[SubjectMappingView],
) -> Result<(), Exit> {
    match format {
        OutputFormat::Json => {
            let items: Vec<_> = views.iter().map(SubjectMappingJson::new).collect();
            println!("{}", to_json(&items)?);
        }
        OutputFormat::Text => {
            for view in views {
                println!(
                    "{}\t{}\t{}\t{}",
                    view.subject.as_inner(),
                    view.username.as_str(),
                    view.user_id.as_inner().hyphenated(),
                    rfc3339(view.updated_at)
                );
            }
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct AccessTokenJson<'a> {
    id: String,
    /// Only `create` sets it.
    #[serde(skip_serializing_if = "Option::is_none")]
    initial_access_token: Option<&'a str>,
    label: &'a str,
    uses: u32,
    max_uses: Option<u32>,
    expires_at: Option<String>,
    status: &'static str,
    created_at: String,
    revoked_at: Option<String>,
}

impl<'a> AccessTokenJson<'a> {
    fn new(view: &'a InitialAccessTokenView, token: Option<&'a OpaqueToken>) -> Self {
        Self {
            id: view.id.to_string(),
            initial_access_token: token.map(OpaqueToken::expose),
            label: &view.label,
            uses: view.uses,
            max_uses: view.max_uses,
            expires_at: view.expires_at.map(rfc3339),
            status: view.status.as_str(),
            created_at: rfc3339(view.created_at),
            revoked_at: view.revoked_at.map(rfc3339),
        }
    }
}

/// Prints the id and the plaintext token of `access-token create`. This is the only place the
/// plaintext appears.
pub fn print_issued_access_token(
    format: OutputFormat,
    issued: &IssuedInitialAccessToken,
) -> Result<(), Exit> {
    match format {
        OutputFormat::Json => println!(
            "{}",
            to_json(&AccessTokenJson::new(&issued.view, Some(&issued.token)))?
        ),
        OutputFormat::Text => {
            println!("id: {}", issued.view.id);
            println!("initial_access_token: {}", issued.token.expose());
            eprintln!("Store the initial access token now. It cannot be shown again.");
        }
    }
    Ok(())
}

/// Prints a list of initial access tokens: a JSON array, or one tab-separated line per token.
/// The tokens themselves are never printed.
pub fn print_access_token_list(
    format: OutputFormat,
    views: &[InitialAccessTokenView],
) -> Result<(), Exit> {
    match format {
        OutputFormat::Json => {
            let items: Vec<_> = views
                .iter()
                .map(|v| AccessTokenJson::new(v, None))
                .collect();
            println!("{}", to_json(&items)?);
        }
        OutputFormat::Text => {
            for view in views {
                println!(
                    "{}\t{}\t{}\t{}/{}\t{}",
                    view.id,
                    view.label,
                    view.status.as_str(),
                    view.uses,
                    view.max_uses
                        .map_or("unlimited".to_owned(), |n| n.to_string()),
                    view.expires_at.map(rfc3339).unwrap_or_default()
                );
            }
        }
    }
    Ok(())
}
