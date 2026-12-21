//! A resource server of komainu for FAPI 2.0 (Security Profile). It has one protected resource,
//! `GET /resource`. It checks the access tokens by introspection (RFC 7662) on every request and
//! accepts only sender-constrained tokens. The answers of the introspection endpoint are JSON by
//! default; with two more variables they are signed JWTs (RFC 9701). By default the token must
//! be bound to the key of the DPoP proof (RFC 9449). If `RS_TRUSTED_PROXIES` is set, it may
//! instead be bound to the client certificate (RFC 8705): a reverse proxy that ends mutual TLS
//! passes the certificate in the `Client-Cert` header (RFC 9440).
//!
//! The resource returns the `client_id`, the `sub` (or `null`) and the scopes of the token as
//! JSON, with an `x-fapi-interaction-id` header. It does not check any scope.
//!
//! With two more variables, it also verifies the HTTP message signature of every request
//! (RFC 9421, as the draft FAPI 2.0 Http Signatures profile uses it) and signs the responses of the resource.
//!
//! # Prepare komainu
//!
//! Register two clients. The first is this server: a confidential client that may introspect
//! tokens issued for its Resource URI.
//!
//! ```text
//! komainu client create --name fapi-rs --grant-type client_credentials \
//!     --introspection-allowed --introspection-resource http://127.0.0.1:8090/resource \
//!     --output json
//! ```
//!
//! The second is the FAPI 2.0 client that calls the resource. Its access tokens are issued for
//! the Resource URI and are bound to its DPoP key.
//!
//! ```text
//! komainu client create --name fapi-client --security-profile fapi2 \
//!     --auth-method private_key_jwt --jwks-file <public JWK Set> \
//!     --grant-type authorization_code --redirect-uri <URI> \
//!     --access-token-audience http://127.0.0.1:8090/resource --scope <scope> \
//!     --output json
//! ```
//!
//! # Run
//!
//! ```text
//! RS_CLIENT_ID=<client_id> RS_CLIENT_SECRET=<client_secret> \
//!     cargo run -p komainu-resource-server --features introspection-jwt,dpop,mtls,http-signatures \
//!     --example fapi_resource_server
//! ```
//!
//! | Variable | Required | Default |
//! |---|---|---|
//! | `RS_CLIENT_ID` | yes | |
//! | `RS_CLIENT_SECRET` | yes | |
//! | `RS_INTROSPECTION_URL` | no | `http://127.0.0.1:8080/introspect` |
//! | `RS_RESOURCE` | no | `http://127.0.0.1:8090/resource` |
//! | `RS_ORIGIN` | no | the origin of `RS_RESOURCE` |
//! | `RS_LISTEN` | no | `127.0.0.1:8090` |
//! | `RS_TRUSTED_PROXIES` | no | not set (DPoP only) |
//! | `RS_INTROSPECTION_JWT_ISSUER` | no | not set (JSON answers) |
//! | `RS_JWKS_URL` | if the issuer is set | |
//! | `RS_SIGNATURE_CLIENTS` | no | not set (no HTTP signatures) |
//! | `RS_SIGNATURE_KEY` | if the clients are set | |
//!
//! `RS_RESOURCE` is the Resource URI: it must equal the audience of the tokens and the
//! `--introspection-resource` of the introspection client. The `htu` of a DPoP proof is checked
//! against `RS_ORIGIN` joined with the path of the request, so `RS_ORIGIN` is the origin the
//! client sees (for example behind a reverse proxy) and the proxy must not rewrite the path.
//!
//! `RS_TRUSTED_PROXIES` is a comma-separated list of CIDRs or addresses (for example
//! `10.0.0.0/8,192.168.1.5`) of the reverse proxies whose `Client-Cert` header is believed.
//! If it is not set or is an empty string, there are no proxies and only DPoP is accepted.
//! Otherwise an empty entry (`a,,b`, a trailing comma, a value of only spaces) is an error, and
//! so is a `/0` range. With proxies, the server accepts a token bound to a DPoP key or to a
//! client certificate, and nothing else.
//!
//! A certificate is public, so anyone can send a forged `Client-Cert` header. Use
//! `RS_TRUSTED_PROXIES` only when the following hold.
//!
//! - The proxy always removes or overwrites the `Client-Cert` and `Client-Cert-Chain` headers
//!   that come from outside.
//! - The listed ranges hold only such proxies, and the proxy checks in the TLS handshake that
//!   the client holds the private key of the certificate.
//!
//! `RS_INTROSPECTION_JWT_ISSUER` and `RS_JWKS_URL` turn on signed introspection answers
//! (RFC 9701): the server asks for `application/token-introspection+jwt` and checks the
//! signature (`ES256` only), the issuer (`iss`, compared with `RS_INTROSPECTION_JWT_ISSUER`) and
//! the audience (`aud`, the `client_id` of this server). `RS_JWKS_URL` is the `jwks_uri` of the
//! authorization server: https, or http on a loopback address. Set both or neither. An empty
//! string is the same as not set. A JSON answer is then an error, and the resource answers 500.
//!
//! `RS_SIGNATURE_CLIENTS` and `RS_SIGNATURE_KEY` turn on HTTP message signatures. Set both or
//! neither. An empty string is the same as not set.
//!
//! - `RS_SIGNATURE_CLIENTS` lists the clients whose request signatures are accepted, as
//!   `<client_id>=<JWK Set file>` entries separated by commas (the last `=` splits an entry).
//!   An empty entry, an entry without `=`, a repeated `client_id` and a file that cannot be
//!   read are errors.
//! - `RS_SIGNATURE_KEY` is a file with the P-256 private key (PKCS#8 PEM) that signs the
//!   responses. Its `kid` is the thumbprint of the public key.
//!
//! Then every request needs a valid signature (`RequestPolicy::fapi2`), and the signed target
//! URI is `RS_ORIGIN` joined with the path of the request. The response of `/resource` carries
//! `Signature` and `Signature-Input`, and `GET /jwks.json` publishes the response key. Without
//! the two variables, `/jwks.json` does not exist and requests need no signature.
//!
//! The responses of the signature layer itself (for example a 401) are not signed. A request
//! whose signature is missing or invalid gets a 401. Without `RS_TRUSTED_PROXIES`
//! (`DpopMode::Required`), its only challenge is `WWW-Authenticate: DPoP`. With it
//! (`DpopMode::Allowed`), there are two challenges, `Bearer` and `DPoP`.
//!
//! Exit code 2: a required variable is missing or a setting is invalid. Exit code 1: any other
//! failure (for example the port is in use).
//!
//! `conformance/fapi2/run.sh` runs this example behind a reverse proxy as the resource server
//! of the OpenID FAPI 2.0 conformance suite.

use std::process::ExitCode;
use std::sync::Arc;

use axum::Router;
use axum::http::{HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use komainu_resource_server::http_signatures::{
    HttpSignatureConfig, HttpSignatureLayer, InMemorySignatureNonceCache, JwkSet, RequestPolicy,
    RequestVerifier, ResponseSigner, SigningKey, StaticClientKeys, jwks_router,
};
use komainu_resource_server::introspection::{
    Algorithm, ClientCredentials, IntrospectionEndpoint, IntrospectionVerifier, KeySource,
    SignedResponse,
};
use komainu_resource_server::{
    Authenticated, BearerConfig, BearerLayer, DpopConfig, DpopMode, InMemoryDpopReplayCache,
    MtlsConfig, MtlsMode,
};

const INTERACTION_ID: &str = "x-fapi-interaction-id";

/// `GET /resource`: who the token is for. `Date` is added by hyper.
async fn resource(auth: Authenticated, headers: HeaderMap) -> Response {
    let token = auth.token();
    let scope = token
        .scopes
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(" ");
    let body = serde_json::json!({
        "client_id": token.client_id,
        "sub": token.subject,
        "scope": scope,
    });
    // Echo the interaction ID of the request; otherwise make one (the suite requires a UUID).
    let id = headers
        .get(INTERACTION_ID)
        .cloned()
        .or_else(|| HeaderValue::from_str(&uuid::Uuid::new_v4().to_string()).ok());
    let mut response = axum::Json(body).into_response();
    if let Some(id) = id {
        response.headers_mut().insert(INTERACTION_ID, id);
    }
    response
}

/// An environment variable; `Err` (to exit with 2) when it is required and not set.
fn var(name: &str, default: Option<&str>) -> Result<String, String> {
    match std::env::var(name) {
        Ok(v) if !v.is_empty() => Ok(v),
        _ => default
            .map(str::to_owned)
            .ok_or_else(|| format!("{name} is required")),
    }
}

/// An optional variable: `None` when it is not set or is an empty string.
fn optional(name: &str) -> Option<String> {
    var(name, None).ok()
}

/// The clients of `RS_SIGNATURE_CLIENTS` (`<client_id>=<file>,...`) with their keys.
fn signature_clients(value: &str) -> Result<StaticClientKeys, String> {
    let mut keys = StaticClientKeys::new();
    let mut seen = std::collections::HashSet::new();
    for entry in value.split(',') {
        let entry = entry.trim();
        let (client_id, path) = entry
            .rsplit_once('=')
            .filter(|(id, path)| !id.is_empty() && !path.is_empty())
            .ok_or_else(|| format!("RS_SIGNATURE_CLIENTS: `{entry}` is not <client_id>=<file>"))?;
        if !seen.insert(client_id.to_owned()) {
            return Err(format!("RS_SIGNATURE_CLIENTS: `{client_id}` is repeated"));
        }
        let json = std::fs::read_to_string(path)
            .map_err(|e| format!("RS_SIGNATURE_CLIENTS: {path}: {e}"))?;
        let set =
            JwkSet::from_json(&json).map_err(|e| format!("RS_SIGNATURE_CLIENTS: {path}: {e}"))?;
        keys = keys.with_client(client_id, set);
    }
    Ok(keys)
}

/// How the server stopped: an invalid setting (exit code 2) or a failure at run time (1).
enum Failure {
    Config(String),
    Runtime(String),
}

async fn run() -> Result<(), Failure> {
    let config_err = |e: &dyn std::fmt::Display| Failure::Config(e.to_string());
    let runtime_err = |e: &dyn std::fmt::Display| Failure::Runtime(e.to_string());

    let client_id = var("RS_CLIENT_ID", None).map_err(Failure::Config)?;
    let client_secret = var("RS_CLIENT_SECRET", None).map_err(Failure::Config)?;
    let introspection_url = var(
        "RS_INTROSPECTION_URL",
        Some("http://127.0.0.1:8080/introspect"),
    )
    .map_err(Failure::Config)?;
    let resource_uri =
        var("RS_RESOURCE", Some("http://127.0.0.1:8090/resource")).map_err(Failure::Config)?;
    let listen = var("RS_LISTEN", Some("127.0.0.1:8090")).map_err(Failure::Config)?;

    let listen: std::net::SocketAddr = listen
        .parse()
        .map_err(|e| Failure::Config(format!("RS_LISTEN: {e}")))?;
    let origin = match var("RS_ORIGIN", None) {
        Ok(v) => url::Url::parse(&v).map_err(|e| Failure::Config(format!("RS_ORIGIN: {e}")))?,
        Err(_) => {
            let mut url = url::Url::parse(&resource_uri)
                .map_err(|e| Failure::Config(format!("RS_RESOURCE: {e}")))?;
            url.set_path("/");
            url.set_query(None);
            url.set_fragment(None);
            url
        }
    };

    // Both or neither: a signed answer needs the issuer and the keys.
    let signed = match (
        var("RS_INTROSPECTION_JWT_ISSUER", None),
        var("RS_JWKS_URL", None),
    ) {
        (Ok(issuer), Ok(jwks_url)) => Some(SignedResponse::new(
            issuer,
            KeySource::JwksUri(jwks_url),
            [Algorithm::Es256],
        )),
        (Err(_), Err(_)) => None,
        (Ok(_), Err(_)) => {
            return Err(Failure::Config(
                "RS_JWKS_URL is required when RS_INTROSPECTION_JWT_ISSUER is set".to_owned(),
            ));
        }
        (Err(_), Ok(_)) => {
            return Err(Failure::Config(
                "RS_INTROSPECTION_JWT_ISSUER is required when RS_JWKS_URL is set".to_owned(),
            ));
        }
    };
    let format = if signed.is_some() { "jwt" } else { "json" };
    let mut builder = IntrospectionVerifier::builder(
        IntrospectionEndpoint::Url(introspection_url),
        ClientCredentials::new(client_id, client_secret),
    );
    if let Some(signed) = signed {
        builder = builder.signed_response(signed);
    }
    let verifier = builder.build().map_err(|e| config_err(&e))?;
    // Not set or an empty string means "no proxies". Otherwise entries are not filtered: an
    // empty one (`a,,b`, a trailing comma, a value of only spaces) is an error.
    let proxies = var("RS_TRUSTED_PROXIES", None).ok().map(|v| {
        v.split(',')
            .map(|e| e.trim().to_owned())
            .collect::<Vec<_>>()
    });
    let dpop = DpopConfig::new(
        if proxies.is_some() {
            DpopMode::Allowed
        } else {
            DpopMode::Required
        },
        origin.clone(),
        Arc::new(InMemoryDpopReplayCache::default()),
    )
    .map_err(|e| config_err(&e))?;
    let mut config = BearerConfig::new(&resource_uri)
        .map_err(|e| config_err(&e))?
        .with_dpop(dpop);
    if let Some(proxies) = proxies {
        let mtls = MtlsConfig::new(MtlsMode::Required, proxies)
            .map_err(|e| Failure::Config(format!("RS_TRUSTED_PROXIES: {e}")))?;
        config = config.with_mtls(mtls);
    }

    // Both or neither: verifying requests needs the clients, signing responses needs the key.
    let signatures = match (
        optional("RS_SIGNATURE_CLIENTS"),
        optional("RS_SIGNATURE_KEY"),
    ) {
        (Some(clients), Some(key_file)) => {
            let clients = signature_clients(&clients).map_err(Failure::Config)?;
            let pem = std::fs::read_to_string(&key_file).map_err(|e| {
                Failure::Config(format!("RS_SIGNATURE_KEY: cannot read the file: {e}"))
            })?;
            let key = SigningKey::from_pkcs8_pem(&komainu_jose::Secret::new(pem))
                .map_err(|e| {
                    Failure::Config(format!("RS_SIGNATURE_KEY: not a P-256 PKCS#8 PEM key: {e}"))
                })?
                .with_thumbprint_kid();
            let signer = ResponseSigner::fapi2(key)
                .map_err(|e| Failure::Config(format!("RS_SIGNATURE_KEY: {e}")))?;
            let jwks = JwkSet::new(vec![signer.verifying_key()]).map_err(|e| config_err(&e))?;
            let verifier = RequestVerifier::new(RequestPolicy::fapi2(), Arc::new(clients))
                .with_nonce_cache(Arc::new(InMemorySignatureNonceCache::new()));
            let layer = HttpSignatureLayer::new(
                HttpSignatureConfig::new(origin)
                    .map_err(|e| config_err(&e))?
                    .with_request_verifier(verifier)
                    .with_response_signer(signer),
            );
            Some((layer, jwks))
        }
        (None, None) => None,
        (Some(_), None) => {
            return Err(Failure::Config(
                "RS_SIGNATURE_KEY is required when RS_SIGNATURE_CLIENTS is set".to_owned(),
            ));
        }
        (None, Some(_)) => {
            return Err(Failure::Config(
                "RS_SIGNATURE_CLIENTS is required when RS_SIGNATURE_KEY is set".to_owned(),
            ));
        }
    };
    let signature_state = if signatures.is_some() { "on" } else { "off" };

    let mut resource_route = get(resource);
    let mut app = Router::new();
    if let Some((layer, jwks)) = signatures {
        // The signature layer is the inner one; the JWK Set is outside `BearerLayer`.
        resource_route = resource_route.layer(layer);
        app = app.merge(jwks_router("/jwks.json", jwks));
    }
    let app = app.merge(
        Router::new()
            .route("/resource", resource_route)
            .route_layer(BearerLayer::new(config, Arc::new(verifier))),
    );

    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|e| runtime_err(&e))?;
    eprintln!(
        "FAPI resource server on http://{listen} (resource {resource_uri}, introspection {format}, http signatures {signature_state})"
    );
    // `ConnectInfo<SocketAddr>` tells the layer which peer is connected.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
    .map_err(|e| runtime_err(&e))
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Config(message)) => {
            eprintln!("error: {message}");
            ExitCode::from(2)
        }
        Err(Failure::Runtime(message)) => {
            eprintln!("error: {message}");
            ExitCode::from(1)
        }
    }
}
