//! A resource server of komainu for FAPI 2.0 (Security Profile). It has one protected resource,
//! `GET /resource`. It checks the access tokens by introspection (RFC 7662) on every request and
//! requires DPoP (RFC 9449): the token must be sender-constrained to the key of the DPoP proof.
//!
//! The resource returns the `client_id`, the `sub` (or `null`) and the scopes of the token as
//! JSON, with an `x-fapi-interaction-id` header. It does not check any scope.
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
//!     cargo run -p komainu-resource-server --features introspection,dpop \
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
//!
//! `RS_RESOURCE` is the Resource URI: it must equal the audience of the tokens and the
//! `--introspection-resource` of the introspection client. The `htu` of a DPoP proof is checked
//! against `RS_ORIGIN` joined with the path of the request, so `RS_ORIGIN` is the origin the
//! client sees (for example behind a reverse proxy) and the proxy must not rewrite the path.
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
use komainu_resource_server::introspection::{
    ClientCredentials, IntrospectionEndpoint, IntrospectionVerifier,
};
use komainu_resource_server::{
    Authenticated, BearerConfig, BearerLayer, DpopConfig, DpopMode, InMemoryDpopReplayCache,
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

    let verifier = IntrospectionVerifier::builder(
        IntrospectionEndpoint::Url(introspection_url),
        ClientCredentials::new(client_id, client_secret),
    )
    .build()
    .map_err(|e| config_err(&e))?;
    let dpop = DpopConfig::new(
        DpopMode::Required,
        origin,
        Arc::new(InMemoryDpopReplayCache::default()),
    )
    .map_err(|e| config_err(&e))?;
    let config = BearerConfig::new(&resource_uri)
        .map_err(|e| config_err(&e))?
        .with_dpop(dpop);

    let app = Router::new()
        .route("/resource", get(resource))
        .route_layer(BearerLayer::new(config, Arc::new(verifier)));

    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|e| runtime_err(&e))?;
    eprintln!("FAPI resource server on http://{listen} (resource {resource_uri})");
    axum::serve(listener, app)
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
