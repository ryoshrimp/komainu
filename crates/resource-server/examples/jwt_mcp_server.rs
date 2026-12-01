//! An MCP server (Streamable HTTP, built with `rmcp`) that is an OAuth 2.1 resource server of
//! komainu. It checks JWT access tokens (RFC 9068) locally with the public keys of komainu and
//! publishes its protected resource metadata (RFC 9728), so an MCP client can find komainu and
//! get a token. It is the JWT counterpart of the `mcp_server` example of
//! `komainu-resource-server`.
//!
//! The server has one tool, `whoami`, which returns the `client_id`, the `sub` and the scopes of
//! the token of the request.
//!
//! # Prepare komainu
//!
//! Turn on `[signing]` and make the clients get JWT access tokens whose `aud` is the Resource URI
//! of this server. For MCP clients that register themselves, set the following in `komainu.toml`
//! (and define the scope `mcp` with `[[scopes]]`):
//!
//! ```text
//! [signing]
//! encryption_key = "<base64 of 32 random bytes>"
//! algorithms = ["ES256"]
//!
//! [clients]
//! allow_public = true
//!
//! [registration]
//! mode = "open"
//! allowed_scopes = ["mcp"]
//! access_token_audiences = ["http://127.0.0.1:8090/mcp"]
//! access_token_format = "jwt"
//! ```
//!
//! # Run
//!
//! ```text
//! cargo run -p komainu-resource-server --features jwt --example jwt_mcp_server
//! ```
//!
//! | Variable | Required | Default |
//! |---|---|---|
//! | `MCP_AS_ISSUER` | no | `http://127.0.0.1:8080` |
//! | `MCP_RESOURCE` | no | `http://127.0.0.1:8090/mcp` |
//! | `MCP_LISTEN` | no | `127.0.0.1:8090` |
//!
//! No client credentials are needed: the tokens are checked locally.
//!
//! Exit code 2: a setting is invalid (the verifier, the metadata, or `MCP_LISTEN`). Exit code 1:
//! any other failure at start-up (for example komainu is not reachable, or the port is in use)
//! or while serving.
//!
//! `scripts/mcp-e2e/run.sh jwt` starts komainu, this example and an MCP client, and runs the
//! whole flow (registration, authorization, the tool call).

use std::collections::HashMap;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::request::Parts;
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use komainu_resource_server::jwt::{Algorithm, JwtVerifier, KeySource};
use komainu_resource_server::{
    Authenticated, BearerConfig, BearerLayer, Challenge, ProtectedResourceMetadata, VerifiedToken,
};
use rmcp::handler::server::tool::Extension;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData, ServerHandler, tool, tool_handler, tool_router};

const SESSION_HEADER: &str = "mcp-session-id";

/// The MCP server: one tool.
#[derive(Debug, Clone)]
struct Whoami;

#[tool_router]
impl Whoami {
    #[tool(description = "Who is calling: the client_id, the sub and the scopes of the token")]
    fn whoami(&self, Extension(parts): Extension<Parts>) -> Result<String, ErrorData> {
        // `BearerLayer` put the verified token in the extensions of the HTTP request, and
        // `rmcp` hands the `Parts` of that request to the tool.
        let auth = parts
            .extensions
            .get::<Authenticated>()
            .ok_or_else(|| ErrorData::internal_error("no verified token", None))?;
        let token = auth.token();
        let scope = token
            .scopes
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(" ");
        Ok(format!(
            "client_id={} sub={} scope={scope}",
            token.client_id,
            token.subject.as_deref().unwrap_or("-"),
        ))
    }
}

#[tool_handler]
impl ServerHandler for Whoami {}

/// Session ID -> (`client_id`, `sub` or `-`) of the token that created the session.
///
/// An entry is not removed when `rmcp` closes an idle session; a real server must also sweep
/// expired sessions.
type Sessions = Arc<Mutex<HashMap<String, (String, String)>>>;

fn owner(token: &VerifiedToken) -> (String, String) {
    (
        token.client_id.clone(),
        token.subject.clone().unwrap_or_else(|| "-".to_owned()),
    )
}

/// 403 `insufficient_scope` unless the token has the scope `mcp`.
async fn require_mcp_scope(auth: Authenticated, req: Request, next: Next) -> Response {
    match auth.require_scopes(&["mcp"]) {
        Ok(()) => next.run(req).await,
        Err(rejection) => rejection.into_response(),
    }
}

/// Binds a session to the client and the subject of the token that created it: another token
/// gets 404 for the session (MCP Security Considerations).
async fn bind_session(
    State(sessions): State<Sessions>,
    auth: Authenticated,
    req: Request,
    next: Next,
) -> Response {
    let who = owner(auth.token());
    let session = req
        .headers()
        .get(SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    if let Some(id) = &session
        && sessions
            .lock()
            .expect("sessions lock")
            .get(id)
            .is_some_and(|bound| *bound != who)
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    let is_delete = req.method() == Method::DELETE;
    let response = next.run(req).await;
    if let Some(id) = session
        && is_delete
        && response.status().is_success()
    {
        sessions.lock().expect("sessions lock").remove(&id);
    }
    if let Some(id) = response
        .headers()
        .get(SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
    {
        sessions
            .lock()
            .expect("sessions lock")
            .entry(id.to_owned())
            .or_insert(who);
    }
    response
}

/// An environment variable, or the default when it is not set or empty.
fn var(name: &str, default: &str) -> String {
    match std::env::var(name) {
        Ok(v) if !v.is_empty() => v,
        _ => default.to_owned(),
    }
}

/// How the server stopped: an invalid setting (exit code 2) or a failure at run time (1).
enum Failure {
    Config(String),
    Runtime(String),
}

async fn run(issuer: String, resource: String, listen: String) -> Result<(), Failure> {
    let config_err = |e: &dyn std::fmt::Display| Failure::Config(e.to_string());
    let runtime_err = |e: &dyn std::fmt::Display| Failure::Runtime(e.to_string());

    let verifier = JwtVerifier::builder(issuer.clone(), resource.clone(), KeySource::Discover)
        .algorithms([Algorithm::Es256, Algorithm::Rs256])
        .build()
        .map_err(|e| config_err(&e))?;
    let listen: std::net::SocketAddr = listen
        .parse()
        .map_err(|e| Failure::Config(format!("MCP_LISTEN: {e}")))?;
    let resource_url = url::Url::parse(&resource).map_err(|e| config_err(&e))?;

    let metadata = ProtectedResourceMetadata::new(&resource)
        .and_then(|m| m.with_authorization_server(&issuer))
        .and_then(|m| m.with_scopes_supported(["mcp"]))
        .map_err(|e| config_err(&e))?;
    let challenge = Challenge::new()
        .with_scope(["mcp"])
        .map_err(|e| config_err(&e))?;
    let config = BearerConfig::new(&resource)
        .map(|c| c.with_challenge(challenge))
        .and_then(|c| c.with_metadata(metadata))
        .map_err(|e| config_err(&e))?;

    verifier.warm_up().await.map_err(|e| runtime_err(&e))?;
    let layer = BearerLayer::new(config.clone(), Arc::new(verifier));

    // `rmcp` allows only loopback hosts by default.
    let mut hosts = vec![
        "localhost".to_owned(),
        "127.0.0.1".to_owned(),
        "::1".to_owned(),
    ];
    if let Some(host) = resource_url.host_str() {
        hosts.push(host.to_owned());
    }
    let mcp = StreamableHttpService::new(
        || Ok(Whoami),
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default().with_allowed_hosts(hosts),
    );

    let sessions = Sessions::default();
    let prm_router = config.metadata().expect("metadata was set").router();
    // The last `route_layer` is the outermost: authenticate, then check the scope, then bind
    // the session. The metadata route is outside all of them.
    let app = Router::new()
        .route_service("/mcp", mcp)
        .route_layer(axum::middleware::from_fn_with_state(sessions, bind_session))
        .route_layer(axum::middleware::from_fn(require_mcp_scope))
        .route_layer(layer)
        .merge(prm_router);

    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|e| runtime_err(&e))?;
    eprintln!("MCP server on http://{listen}/mcp (resource {resource}, issuer {issuer})");
    axum::serve(listener, app)
        .await
        .map_err(|e| runtime_err(&e))?;
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let issuer = var("MCP_AS_ISSUER", "http://127.0.0.1:8080");
    let resource = var("MCP_RESOURCE", "http://127.0.0.1:8090/mcp");
    let listen = var("MCP_LISTEN", "127.0.0.1:8090");
    match run(issuer, resource, listen).await {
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
