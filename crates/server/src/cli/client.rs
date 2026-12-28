//! `komainu client ...`

use std::collections::BTreeSet;
use std::path::PathBuf;

use clap::{Args, Subcommand};
use komainu::application::{AdminService, ListPage, RegisterClient};
use komainu::domain::{
    AccessTokenFormat, AccessTokenSettings, AccessTokenUpdate, AuthorizationDetailType,
    AuthorizationSettings, AuthorizationUpdate, ClientId, ClientKeys, ClientName, ClientType,
    ClientUpdate, GrantType, IntrospectionSettings, IntrospectionUpdate, JweSettings, JwksDocument,
    JwksUri, Origin, RedirectUri, ResourceUri, ResponseMode, ScopeSet, SecurityProfile,
    SigningAlgorithm, TlsClientAuthSubject, TokenEndpointAuthMethod,
};

use super::admin_exit;
use super::output::{self, OutputFormat};
use super::resource_server::{Alg, Enc};
use crate::Exit;
use crate::wiring::background_context;

const CLIENT_TYPES: [&str; 2] = ["confidential", "public"];
const AUTH_METHODS: [&str; 8] = [
    "client_secret_basic",
    "client_secret_post",
    "private_key_jwt",
    "tls_client_auth",
    "self_signed_tls_client_auth",
    "none",
    "attest_jwt_client_auth",
    "attest_jwt_client_auth_dpop",
];
const RESPONSE_MODES: [&str; 3] = ["query", "query.jwt", "jwt"];
const ACCESS_TOKEN_FORMATS: [&str; 2] = ["opaque", "jwt"];
const SECURITY_PROFILES: [&str; 1] = ["fapi2"];
const SECURITY_PROFILES_OR_NONE: [&str; 2] = ["fapi2", "none"];
const ACCESS_TOKEN_ALGS: [&str; 2] = ["RS256", "ES256"];
const GRANT_TYPES: [&str; 5] = [
    "authorization_code",
    "client_credentials",
    "refresh_token",
    "urn:ietf:params:oauth:grant-type:jwt-bearer",
    "urn:ietf:params:oauth:grant-type:device_code",
];

#[derive(Debug, Subcommand)]
pub enum ClientCommand {
    /// Register a client. The secret is shown once.
    Create(Box<CreateArgs>),
    /// List clients ordered by client id.
    List {
        #[arg(long, default_value_t = 100)]
        limit: u32,
        #[arg(long, value_name = "CLIENT_ID")]
        after: Option<String>,
        #[arg(long, value_enum, default_value = "text")]
        output: OutputFormat,
    },
    /// Show a client.
    Show {
        client_id: String,
        #[arg(long, value_enum, default_value = "text")]
        output: OutputFormat,
    },
    /// Change a client. A list option replaces the whole list; omitted items stay as they are.
    Update(Box<UpdateArgs>),
    /// Replace the secret of a confidential client. The new secret is shown once.
    RotateSecret {
        client_id: String,
        #[arg(long, value_enum, default_value = "text")]
        output: OutputFormat,
    },
    /// Disable a client and revoke its tokens.
    Disable { client_id: String },
    /// Enable a client.
    Enable { client_id: String },
    /// Delete a client logically and revoke its grants. This cannot be undone.
    Delete { client_id: String },
}

#[derive(Debug, Args)]
pub struct CreateArgs {
    #[arg(long)]
    name: String,
    #[arg(long = "type", value_parser = CLIENT_TYPES, default_value = "confidential")]
    client_type: String,
    /// Default: client_secret_basic for confidential clients, none for public clients. The
    /// attest_jwt_client_auth methods work only when `[wallet_attestation]` is set.
    #[arg(long, value_parser = AUTH_METHODS)]
    auth_method: Option<String>,
    /// The client_id. Default: a new UUID. A wallet using attest_jwt_client_auth registers its
    /// own identifier here, which may be a URL.
    #[arg(long = "client-id")]
    client_id: Option<String>,
    #[arg(long = "redirect-uri", value_name = "URI")]
    redirect_uris: Vec<String>,
    #[arg(long = "allowed-origin", value_name = "ORIGIN")]
    allowed_origins: Vec<String>,
    /// Origin that may show the login and consent screens in a frame (repeatable). Framing works
    /// only from the same site as the server, and it weakens clickjacking protection; see
    /// docs/security/rfc9700.md.
    #[arg(long = "frame-ancestor", value_name = "ORIGIN")]
    frame_ancestors: Vec<String>,
    #[arg(long, value_parser = ACCESS_TOKEN_FORMATS, default_value = "opaque")]
    access_token_format: String,
    /// Resource servers this client may request (RFC 8707); also the aud of JWT access tokens.
    #[arg(long = "access-token-audience", value_name = "URI")]
    access_token_audiences: Vec<String>,
    /// `authorization_details` types (RFC 9396) the client may use, space separated. Each must
    /// be a type the server supports.
    #[arg(long, value_name = "TYPES")]
    authorization_details_types: Option<String>,
    /// Default: RS256, or ES256 with --security-profile fapi2.
    #[arg(long, value_parser = ACCESS_TOKEN_ALGS)]
    access_token_signing_alg: Option<String>,
    /// Default: authorization_code.
    #[arg(long = "grant-type", value_parser = GRANT_TYPES)]
    grant_types: Vec<String>,
    /// Allowed scopes, space separated.
    #[arg(long, value_name = "SCOPES")]
    scope: Option<String>,
    /// Scopes granted when a request names none, space separated.
    #[arg(long, value_name = "SCOPES")]
    default_scope: Option<String>,
    #[arg(long)]
    skip_consent: bool,
    /// Allow the client to call the introspection endpoint (confidential clients only).
    #[arg(long)]
    introspection_allowed: bool,
    /// Resource server identifier this introspection client may introspect tokens for
    /// (required with --introspection-allowed).
    #[arg(long = "introspection-resource", value_name = "URI")]
    introspection_resources: Vec<String>,
    /// Algorithm for signing JWT introspection responses (RFC 9701). Must be in
    /// `[signing].algorithms` when signing is on. Default: ES256.
    #[arg(long, value_parser = ACCESS_TOKEN_ALGS)]
    introspection_signed_response_alg: Option<String>,
    /// Encrypt JWT introspection responses with this JWE `alg` (RFC 9701 §5). Needs
    /// --introspection-encrypted-response-enc and --jwks-file or --jwks-uri.
    #[arg(long, value_enum, requires = "introspection_encrypted_response_enc")]
    introspection_encrypted_response_alg: Option<Alg>,
    /// The JWE `enc` for encrypted introspection responses.
    #[arg(long, value_enum, requires = "introspection_encrypted_response_alg")]
    introspection_encrypted_response_enc: Option<Enc>,
    /// Require DPoP-bound access tokens (RFC 9449 `dpop_bound_access_tokens`). Default: false;
    /// with --security-profile fapi2, true unless the authentication method is tls_client_auth
    /// or self_signed_tls_client_auth.
    #[arg(long, value_name = "true|false")]
    dpop_bound_access_tokens: Option<bool>,
    /// Bind access tokens to the client certificate (RFC 8705
    /// `tls_client_certificate_bound_access_tokens`). Needs `proxy.client_cert`. Default: false; with --security-profile fapi2, true for
    /// tls_client_auth and self_signed_tls_client_auth.
    #[arg(long, value_name = "true|false")]
    tls_client_certificate_bound_access_tokens: Option<bool>,
    /// Require the client to push its authorization requests to /par (RFC 9126).
    #[arg(long)]
    require_pushed_authorization_requests: bool,
    /// Require the client to push a signed request object to /par (RFC 9101).
    #[arg(long)]
    require_signed_request_object: bool,
    /// Response modes the client may use (FAPI 2.0 Message Signing). Repeat it. Omit it to
    /// allow every mode; give only jwt to require signed responses (JARM).
    #[arg(long = "response-mode", value_name = "MODE", value_parser = RESPONSE_MODES)]
    response_modes: Vec<String>,
    /// Algorithm for signing authorization responses (JARM). Must be in `[signing].algorithms`
    /// when the client uses jwt. Default: ES256.
    #[arg(long, value_parser = ACCESS_TOKEN_ALGS)]
    authorization_signed_response_alg: Option<String>,
    /// FAPI mode. fapi2 defaults the authentication method to private_key_jwt, DPoP binding (or
    /// certificate binding for tls_client_auth and self_signed_tls_client_auth) and PAR to on,
    /// and both signing algorithms to ES256.
    #[arg(long, value_parser = SECURITY_PROFILES)]
    security_profile: Option<String>,
    /// JWK Set file with the public keys (private_key_jwt, or encrypted introspection responses).
    #[arg(long, value_name = "PATH", conflicts_with = "jwks_uri")]
    jwks_file: Option<PathBuf>,
    /// URL of the client's JWK Set (private_key_jwt, or encrypted introspection responses).
    #[arg(long, value_name = "URL")]
    jwks_uri: Option<String>,
    #[command(flatten)]
    tls_client_auth: TlsClientAuthArgs,
    #[arg(long, value_enum, default_value = "text")]
    output: OutputFormat,
}

#[derive(Debug, Args)]
pub struct UpdateArgs {
    client_id: String,
    #[arg(long)]
    name: Option<String>,
    #[arg(
        long = "redirect-uri",
        value_name = "URI",
        conflicts_with = "clear_redirect_uris"
    )]
    redirect_uris: Vec<String>,
    /// Remove all redirect URIs.
    #[arg(long)]
    clear_redirect_uris: bool,
    #[arg(
        long = "allowed-origin",
        value_name = "ORIGIN",
        conflicts_with = "clear_allowed_origins"
    )]
    allowed_origins: Vec<String>,
    /// Remove all allowed origins.
    #[arg(long)]
    clear_allowed_origins: bool,
    /// Origin that may show the login and consent screens in a frame (repeatable). Framing works
    /// only from the same site as the server, and it weakens clickjacking protection; see
    /// docs/security/rfc9700.md.
    #[arg(
        long = "frame-ancestor",
        value_name = "ORIGIN",
        conflicts_with = "clear_frame_ancestors"
    )]
    frame_ancestors: Vec<String>,
    /// Remove all frame ancestors.
    #[arg(long)]
    clear_frame_ancestors: bool,
    #[arg(long, value_parser = ACCESS_TOKEN_FORMATS)]
    access_token_format: Option<String>,
    /// Replaces the resource servers this client may request (RFC 8707); also the aud of JWT
    /// access tokens.
    #[arg(
        long = "access-token-audience",
        value_name = "URI",
        conflicts_with = "clear_access_token_audiences"
    )]
    access_token_audiences: Vec<String>,
    /// Remove all access token audiences.
    #[arg(long)]
    clear_access_token_audiences: bool,
    /// Replaces the `authorization_details` types (RFC 9396) the client may use, space separated.
    /// An empty string removes them all.
    #[arg(long, value_name = "TYPES")]
    authorization_details_types: Option<String>,
    #[arg(long, value_parser = ACCESS_TOKEN_ALGS)]
    access_token_signing_alg: Option<String>,
    #[arg(long = "grant-type", value_parser = GRANT_TYPES)]
    grant_types: Vec<String>,
    #[arg(long, value_name = "SCOPES")]
    scope: Option<String>,
    #[arg(long, value_name = "SCOPES")]
    default_scope: Option<String>,
    #[arg(long, value_name = "true|false")]
    skip_consent: Option<bool>,
    #[arg(long, value_name = "true|false")]
    introspection_allowed: Option<bool>,
    #[arg(long, value_name = "true|false")]
    require_pushed_authorization_requests: Option<bool>,
    #[arg(long, value_name = "true|false")]
    require_signed_request_object: Option<bool>,
    /// Replaces the response modes the client may use.
    #[arg(
        long = "response-mode",
        value_name = "MODE",
        value_parser = RESPONSE_MODES,
        conflicts_with = "clear_response_modes"
    )]
    response_modes: Vec<String>,
    /// Remove the response modes (every mode is allowed).
    #[arg(long)]
    clear_response_modes: bool,
    /// Algorithm for signing authorization responses (JARM).
    #[arg(long, value_parser = ACCESS_TOKEN_ALGS)]
    authorization_signed_response_alg: Option<String>,
    /// Replaces the resource servers this introspection client may introspect tokens for.
    #[arg(
        long = "introspection-resource",
        value_name = "URI",
        conflicts_with = "clear_introspection_resources"
    )]
    introspection_resources: Vec<String>,
    /// Remove all introspection resources.
    #[arg(long)]
    clear_introspection_resources: bool,
    /// Algorithm for signing JWT introspection responses (RFC 9701).
    #[arg(long, value_parser = ACCESS_TOKEN_ALGS)]
    introspection_signed_response_alg: Option<String>,
    /// Encrypt JWT introspection responses with this JWE `alg` (RFC 9701 §5). Needs
    /// --introspection-encrypted-response-enc and keys (--jwks-file, --jwks-uri or already set).
    #[arg(
        long,
        value_enum,
        requires = "introspection_encrypted_response_enc",
        conflicts_with = "no_introspection_encryption"
    )]
    introspection_encrypted_response_alg: Option<Alg>,
    /// The JWE `enc` for encrypted introspection responses.
    #[arg(
        long,
        value_enum,
        requires = "introspection_encrypted_response_alg",
        conflicts_with = "no_introspection_encryption"
    )]
    introspection_encrypted_response_enc: Option<Enc>,
    /// Stop encrypting introspection responses. A secret-authenticated client also loses its keys.
    #[arg(long)]
    no_introspection_encryption: bool,
    /// Require DPoP-bound access tokens (RFC 9449 `dpop_bound_access_tokens`).
    #[arg(long, value_name = "true|false")]
    dpop_bound_access_tokens: Option<bool>,
    /// Bind access tokens to the client certificate (RFC 8705
    /// `tls_client_certificate_bound_access_tokens`). Needs `proxy.client_cert` to change it from
    /// false to true.
    #[arg(long, value_name = "true|false")]
    tls_client_certificate_bound_access_tokens: Option<bool>,
    /// FAPI mode. fapi2 fills the omitted PAR and signing algorithm values with the profile's,
    /// and the sender constraint (DPoP, or the certificate for mutual TLS) only when the client
    /// has neither now; none removes the profile and leaves the values as they are.
    #[arg(long, value_parser = SECURITY_PROFILES_OR_NONE)]
    security_profile: Option<String>,
    #[arg(long, value_parser = AUTH_METHODS)]
    auth_method: Option<String>,
    /// JWK Set file with the public keys (private_key_jwt, or encrypted introspection responses).
    #[arg(long, value_name = "PATH", conflicts_with = "jwks_uri")]
    jwks_file: Option<PathBuf>,
    /// URL of the client's JWK Set (private_key_jwt, or encrypted introspection responses).
    #[arg(long, value_name = "URL")]
    jwks_uri: Option<String>,
    #[command(flatten)]
    tls_client_auth: TlsClientAuthArgs,
    #[arg(long, value_enum, default_value = "text")]
    output: OutputFormat,
}

/// How a `tls_client_auth` client is identified (RFC 8705 §2.1.2). At most one is given.
#[derive(Debug, Args)]
#[group(multiple = false)]
pub struct TlsClientAuthArgs {
    /// Expected subject DN (RFC 4514 string) of the client certificate (tls_client_auth).
    #[arg(long, value_name = "DN")]
    tls_client_auth_subject_dn: Option<String>,
    /// dNSName SAN of the client certificate (tls_client_auth).
    #[arg(long, value_name = "NAME")]
    tls_client_auth_san_dns: Option<String>,
    /// uniformResourceIdentifier SAN of the client certificate (tls_client_auth).
    #[arg(long, value_name = "URI")]
    tls_client_auth_san_uri: Option<String>,
    /// iPAddress SAN of the client certificate (tls_client_auth).
    #[arg(long, value_name = "IP")]
    tls_client_auth_san_ip: Option<String>,
    /// rfc822Name SAN of the client certificate (tls_client_auth).
    #[arg(long, value_name = "EMAIL")]
    tls_client_auth_san_email: Option<String>,
}

impl TlsClientAuthArgs {
    fn subject(&self) -> Result<Option<TlsClientAuthSubject>, Exit> {
        let given = [
            (
                "tls_client_auth_subject_dn",
                &self.tls_client_auth_subject_dn,
            ),
            ("tls_client_auth_san_dns", &self.tls_client_auth_san_dns),
            ("tls_client_auth_san_uri", &self.tls_client_auth_san_uri),
            ("tls_client_auth_san_ip", &self.tls_client_auth_san_ip),
            ("tls_client_auth_san_email", &self.tls_client_auth_san_email),
        ];
        given
            .into_iter()
            .find_map(|(member, value)| value.as_deref().map(|v| (member, v)))
            .map(|(member, value)| TlsClientAuthSubject::new(member, value).map_err(Exit::usage))
            .transpose()
    }
}

/// The key source given on the command line, if any. A file is read here; whether it is a
/// usable JWK Set is checked by the use case.
pub(super) fn client_keys(
    jwks_file: Option<&PathBuf>,
    jwks_uri: Option<&String>,
) -> Result<Option<ClientKeys>, Exit> {
    if let Some(path) = jwks_file {
        let text = std::fs::read_to_string(path)
            .map_err(|e| Exit::new(2, format!("cannot read {}: {e}", path.display())))?;
        let doc = JwksDocument::try_new(text).map_err(Exit::usage)?;
        return Ok(Some(ClientKeys::Jwks(doc)));
    }
    if let Some(uri) = jwks_uri {
        let uri = JwksUri::try_new(uri.clone()).map_err(Exit::usage)?;
        return Ok(Some(ClientKeys::JwksUri(uri)));
    }
    Ok(None)
}

/// The `alg` and `enc` of the two options (clap makes them come together).
fn introspection_encryption(alg: Option<Alg>, enc: Option<Enc>) -> Option<JweSettings> {
    match (alg, enc) {
        (Some(alg), Some(enc)) => Some(JweSettings {
            alg: alg.into(),
            enc: enc.into(),
        }),
        _ => None,
    }
}

fn parse<T: std::str::FromStr<Err = komainu::domain::DomainError>>(value: &str) -> Result<T, Exit> {
    value.parse().map_err(Exit::usage)
}

fn response_modes(values: &[String]) -> Result<Vec<ResponseMode>, Exit> {
    values.iter().map(|v| parse(v)).collect()
}

fn client_id(value: &str) -> Result<ClientId, Exit> {
    ClientId::try_new(value.to_owned()).map_err(Exit::usage)
}

/// Space separated scopes; an empty string is the empty set.
fn scopes(value: &str) -> Result<ScopeSet, Exit> {
    if value.is_empty() {
        Ok(ScopeSet::empty())
    } else {
        ScopeSet::parse(value).map_err(Exit::usage)
    }
}

fn detail_types(value: &str) -> Result<Vec<AuthorizationDetailType>, Exit> {
    value
        .split_whitespace()
        .map(|t| AuthorizationDetailType::try_new(t).map_err(Exit::usage))
        .collect()
}

fn redirect_uris(values: &[String]) -> Result<Vec<RedirectUri>, Exit> {
    values
        .iter()
        .map(|value| RedirectUri::try_new(value.clone()).map_err(Exit::usage))
        .collect()
}

fn origins(values: &[String]) -> Result<Vec<Origin>, Exit> {
    values
        .iter()
        .map(|value| Origin::try_new(value.clone()).map_err(Exit::usage))
        .collect()
}

fn resource_uris(values: &[String]) -> Result<Vec<ResourceUri>, Exit> {
    values
        .iter()
        .map(|value| ResourceUri::try_new(value.clone()).map_err(Exit::usage))
        .collect()
}

fn grant_types(values: &[String]) -> Result<BTreeSet<GrantType>, Exit> {
    values
        .iter()
        .map(|value| GrantType::parse_builtin(value).map_err(Exit::usage))
        .collect()
}

pub async fn run(admin: &AdminService, command: ClientCommand) -> Result<(), Exit> {
    let ctx = background_context();
    match command {
        ClientCommand::Create(args) => {
            let client_type: ClientType = parse(&args.client_type)?;
            let security_profile = args
                .security_profile
                .as_deref()
                .map(parse::<SecurityProfile>)
                .transpose()?;
            let fapi2 = security_profile == Some(SecurityProfile::Fapi2);
            let auth_method = match &args.auth_method {
                Some(value) => value
                    .parse::<TokenEndpointAuthMethod>()
                    .map_err(Exit::usage)?,
                None if fapi2 => SecurityProfile::FAPI2_AUTH_METHOD,
                None => match client_type {
                    ClientType::Confidential => TokenEndpointAuthMethod::ClientSecretBasic,
                    ClientType::Public => TokenEndpointAuthMethod::None,
                },
            };
            let grant_types = if args.grant_types.is_empty() {
                BTreeSet::from([GrantType::AuthorizationCode])
            } else {
                grant_types(&args.grant_types)?
            };
            let keys = client_keys(args.jwks_file.as_ref(), args.jwks_uri.as_ref())?;
            let private_key_jwt = auth_method == TokenEndpointAuthMethod::PrivateKeyJwt;
            let introspection_encryption = introspection_encryption(
                args.introspection_encrypted_response_alg,
                args.introspection_encrypted_response_enc,
            );
            let keys_required = private_key_jwt
                || auth_method == TokenEndpointAuthMethod::SelfSignedTlsClientAuth
                || introspection_encryption.is_some();
            let keys_optional = auth_method == TokenEndpointAuthMethod::TlsClientAuth
                && introspection_encryption.is_none();
            if !keys_optional && keys_required != keys.is_some() {
                return Err(Exit::new(
                    2,
                    "exactly one of --jwks-file and --jwks-uri is required with, and only allowed with, --auth-method private_key_jwt, --auth-method self_signed_tls_client_auth or --introspection-encrypted-response-alg (optional with --auth-method tls_client_auth)",
                ));
            }
            let (dpop_bound_access_tokens, tls_client_certificate_bound_access_tokens) = if fapi2 {
                SecurityProfile::fapi2_sender_constraint(
                    &auth_method,
                    args.dpop_bound_access_tokens,
                    args.tls_client_certificate_bound_access_tokens,
                )
            } else {
                (
                    args.dpop_bound_access_tokens.unwrap_or(false),
                    args.tls_client_certificate_bound_access_tokens
                        .unwrap_or(false),
                )
            };
            // The arguments are parsed in this order, so that the first invalid one is the error
            // the user sees. Keep it when a field moves.
            let client_id = args.client_id.as_deref().map(client_id).transpose()?;
            let name = ClientName::try_new(args.name).map_err(Exit::usage)?;
            let redirect_uris = redirect_uris(&args.redirect_uris)?;
            let allowed_scopes = scopes(args.scope.as_deref().unwrap_or(""))?;
            let default_scopes = scopes(args.default_scope.as_deref().unwrap_or(""))?;
            let allowed_origins = origins(&args.allowed_origins)?;
            let frame_ancestors = origins(&args.frame_ancestors)?;
            let access_token_format = parse::<AccessTokenFormat>(&args.access_token_format)?;
            let access_token_audiences = resource_uris(&args.access_token_audiences)?;
            let authorization_details_types =
                detail_types(args.authorization_details_types.as_deref().unwrap_or(""))?;
            let access_token_signing_alg = match &args.access_token_signing_alg {
                Some(value) => parse::<SigningAlgorithm>(value)?,
                None if fapi2 => SecurityProfile::FAPI2_SIGNING_ALG,
                None => SigningAlgorithm::Rs256,
            };
            let introspection_signed_response_alg = match &args.introspection_signed_response_alg {
                Some(value) => parse::<SigningAlgorithm>(value)?,
                None if fapi2 => SecurityProfile::FAPI2_SIGNING_ALG,
                None => SigningAlgorithm::Es256,
            };
            let introspection_resources = resource_uris(&args.introspection_resources)?;
            let response_modes = if args.response_modes.is_empty() {
                None
            } else {
                Some(response_modes(&args.response_modes)?)
            };
            let authorization_signed_response_alg = match &args.authorization_signed_response_alg {
                Some(value) => parse::<SigningAlgorithm>(value)?,
                None => SigningAlgorithm::Es256,
            };
            let tls_client_auth_subject = args.tls_client_auth.subject()?;
            let input = RegisterClient {
                client_id,
                name,
                client_type,
                auth_method,
                redirect_uris,
                grant_types,
                allowed_scopes,
                default_scopes,
                skip_consent: args.skip_consent,
                keys,
                allowed_origins,
                frame_ancestors,
                authorization_details_types,
                security_profile,
                tls_client_auth_subject,
                access_token: AccessTokenSettings {
                    format: access_token_format,
                    audiences: access_token_audiences,
                    signing_alg: access_token_signing_alg,
                    dpop_bound: dpop_bound_access_tokens,
                    tls_client_certificate_bound: tls_client_certificate_bound_access_tokens,
                },
                introspection: IntrospectionSettings {
                    allowed: args.introspection_allowed,
                    signed_response_alg: introspection_signed_response_alg,
                    encryption: introspection_encryption,
                    resources: introspection_resources,
                },
                authorization: AuthorizationSettings {
                    require_pushed_requests: fapi2 || args.require_pushed_authorization_requests,
                    require_signed_request_object: args.require_signed_request_object,
                    response_modes,
                    signed_response_alg: authorization_signed_response_alg,
                },
            };
            let registered = admin
                .register_client(&ctx, input)
                .await
                .map_err(admin_exit)?;
            output::print_client(args.output, &registered.client, registered.secret.as_ref())
        }
        ClientCommand::List {
            limit,
            after,
            output: format,
        } => {
            let after = after.as_deref().map(client_id).transpose()?;
            let views = admin
                .list_clients(&ctx, ListPage { after, limit })
                .await
                .map_err(admin_exit)?;
            output::print_client_list(format, &views)
        }
        ClientCommand::Show {
            client_id: id,
            output: format,
        } => {
            let view = admin
                .get_client(&ctx, &client_id(&id)?)
                .await
                .map_err(admin_exit)?;
            output::print_client_details(format, &view)
        }
        ClientCommand::Update(args) => {
            let id = client_id(&args.client_id)?;
            // The arguments are parsed in this order, so that the first invalid one is the error
            // the user sees. Keep it when a field moves.
            let name = args
                .name
                .map(|name| ClientName::try_new(name).map_err(Exit::usage))
                .transpose()?;
            let redirect_uris = if args.clear_redirect_uris {
                Some(Vec::new())
            } else if args.redirect_uris.is_empty() {
                None
            } else {
                Some(redirect_uris(&args.redirect_uris)?)
            };
            let grant_types = if args.grant_types.is_empty() {
                None
            } else {
                Some(grant_types(&args.grant_types)?)
            };
            let allowed_scopes = args.scope.as_deref().map(scopes).transpose()?;
            let default_scopes = args.default_scope.as_deref().map(scopes).transpose()?;
            let auth_method = args
                .auth_method
                .as_deref()
                .map(|v| v.parse::<TokenEndpointAuthMethod>().map_err(Exit::usage))
                .transpose()?;
            let keys = client_keys(args.jwks_file.as_ref(), args.jwks_uri.as_ref())?;
            let allowed_origins = if args.clear_allowed_origins {
                Some(Vec::new())
            } else if args.allowed_origins.is_empty() {
                None
            } else {
                Some(origins(&args.allowed_origins)?)
            };
            let frame_ancestors = if args.clear_frame_ancestors {
                Some(Vec::new())
            } else if args.frame_ancestors.is_empty() {
                None
            } else {
                Some(origins(&args.frame_ancestors)?)
            };
            let access_token_format = args
                .access_token_format
                .as_deref()
                .map(parse::<AccessTokenFormat>)
                .transpose()?;
            let access_token_audiences = if args.clear_access_token_audiences {
                Some(Vec::new())
            } else if args.access_token_audiences.is_empty() {
                None
            } else {
                Some(resource_uris(&args.access_token_audiences)?)
            };
            let authorization_details_types = args
                .authorization_details_types
                .as_deref()
                .map(detail_types)
                .transpose()?;
            let access_token_signing_alg = args
                .access_token_signing_alg
                .as_deref()
                .map(parse::<SigningAlgorithm>)
                .transpose()?;
            let introspection_signed_response_alg = args
                .introspection_signed_response_alg
                .as_deref()
                .map(parse::<SigningAlgorithm>)
                .transpose()?;
            let introspection_resources = if args.clear_introspection_resources {
                Some(Vec::new())
            } else if args.introspection_resources.is_empty() {
                None
            } else {
                Some(resource_uris(&args.introspection_resources)?)
            };
            let security_profile = match args.security_profile.as_deref() {
                None => None,
                Some("none") => Some(None),
                Some(value) => Some(Some(parse::<SecurityProfile>(value)?)),
            };
            let response_modes = if args.clear_response_modes {
                Some(None)
            } else if args.response_modes.is_empty() {
                None
            } else {
                Some(Some(response_modes(&args.response_modes)?))
            };
            let authorization_signed_response_alg = args
                .authorization_signed_response_alg
                .as_deref()
                .map(parse::<SigningAlgorithm>)
                .transpose()?;
            let tls_client_auth_subject = args.tls_client_auth.subject()?;
            let update = ClientUpdate {
                name,
                redirect_uris,
                grant_types,
                allowed_scopes,
                default_scopes,
                skip_consent: args.skip_consent,
                auth_method,
                keys,
                allowed_origins,
                frame_ancestors,
                authorization_details_types,
                security_profile,
                tls_client_auth_subject,
                access_token: AccessTokenUpdate {
                    format: access_token_format,
                    audiences: access_token_audiences,
                    signing_alg: access_token_signing_alg,
                    dpop_bound: args.dpop_bound_access_tokens,
                    tls_client_certificate_bound: args.tls_client_certificate_bound_access_tokens,
                },
                introspection: IntrospectionUpdate {
                    allowed: args.introspection_allowed,
                    signed_response_alg: introspection_signed_response_alg,
                    encryption: if args.no_introspection_encryption {
                        Some(None)
                    } else {
                        introspection_encryption(
                            args.introspection_encrypted_response_alg,
                            args.introspection_encrypted_response_enc,
                        )
                        .map(Some)
                    },
                    resources: introspection_resources,
                },
                authorization: AuthorizationUpdate {
                    require_pushed_requests: args.require_pushed_authorization_requests,
                    require_signed_request_object: args.require_signed_request_object,
                    response_modes,
                    signed_response_alg: authorization_signed_response_alg,
                },
            };
            let view = admin
                .update_client(&ctx, &id, update)
                .await
                .map_err(admin_exit)?;
            output::print_client_details(args.output, &view)
        }
        ClientCommand::RotateSecret {
            client_id: id,
            output: format,
        } => {
            let id = client_id(&id)?;
            let secret = admin
                .rotate_client_secret(&ctx, &id)
                .await
                .map_err(admin_exit)?;
            let view = admin.get_client(&ctx, &id).await.map_err(admin_exit)?;
            output::print_rotated(format, &view, &secret)
        }
        ClientCommand::Disable { client_id: id } => admin
            .disable_client(&ctx, &client_id(&id)?)
            .await
            .map(drop)
            .map_err(admin_exit),
        ClientCommand::Enable { client_id: id } => admin
            .enable_client(&ctx, &client_id(&id)?)
            .await
            .map(drop)
            .map_err(admin_exit),
        ClientCommand::Delete { client_id: id } => admin
            .delete_client(&ctx, &client_id(&id)?)
            .await
            .map_err(admin_exit),
    }
}
