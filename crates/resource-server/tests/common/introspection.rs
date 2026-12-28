//! Helpers for the integration tests: a test clock and a fake authorization server.
#![allow(dead_code)]

use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use komainu_resource_server::{BearerToken, Clock};
use serde_json::{Value, json};
use time::OffsetDateTime;

pub const RESOURCE: &str = "https://api.example";
pub const NOW: i64 = 1_800_000_000;

/// A clock that only moves when told to.
pub struct TestClock(AtomicI64);

impl TestClock {
    pub fn new(unix: i64) -> Arc<Self> {
        Arc::new(Self(AtomicI64::new(unix)))
    }

    pub fn advance(&self, secs: i64) {
        self.0.fetch_add(secs, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(self.0.load(Ordering::SeqCst)).unwrap()
    }
}

pub fn bearer(token: impl Into<String>) -> BearerToken {
    BearerToken::new(token).unwrap()
}

/// An active answer at [`NOW`] that maps to a token.
pub fn active() -> Value {
    json!({
        "active": true,
        "client_id": "app",
        "sub": "user-1",
        "scope": "read write",
        "aud": RESOURCE,
        "exp": NOW + 60,
        "token_type": "Bearer",
    })
}

/// What the fake authorization server answers.
#[derive(Clone)]
pub enum Reply {
    Json(String),
    Raw(Vec<u8>),
    Status(u16),
    /// 302 with a `Location`.
    Redirect,
    /// Never answers.
    Hang,
}

impl Reply {
    pub fn json(value: &Value) -> Self {
        Self::Json(value.to_string())
    }
}

/// One request that the server got.
#[derive(Clone, Debug)]
pub struct Recorded {
    pub method: String,
    pub path: String,
    pub content_type: Option<String>,
    pub accept: Option<String>,
    pub authorization: Option<String>,
    pub user_agent: Option<String>,
    pub body: String,
}

struct AsState {
    introspect: Mutex<Reply>,
    introspect_hits: AtomicUsize,
    meta_hits: AtomicUsize,
    meta: Mutex<Reply>,
    meta_paths: Mutex<Vec<String>>,
    last: Mutex<Option<Recorded>>,
    jwks: Mutex<String>,
    jwks_hits: AtomicUsize,
    jwks_hold: Mutex<Option<Hold>>,
}

/// Holds the answer of one `/jwks` request until it is released.
#[derive(Clone)]
pub struct Hold {
    /// Signaled when the request has arrived (its body is already decided).
    pub arrived: Arc<tokio::sync::Notify>,
    /// Wait for this before answering.
    pub release: Arc<tokio::sync::Notify>,
}

/// A fake authorization server on `127.0.0.1:0`: `/introspect`, `/jwks` (a string that the
/// test sets, and a counter), and a counter for requests to
/// `/.well-known/oauth-authorization-server*`.
pub struct FakeAs {
    pub base: String,
    state: Arc<AsState>,
}

async fn handle(
    axum::extract::State(s): axum::extract::State<Arc<AsState>>,
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: axum::http::HeaderMap,
    body: String,
) -> axum::response::Response {
    use axum::http::{StatusCode, header};
    use axum::response::IntoResponse;

    let path = uri.path().to_owned();
    let get = |name| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let reply = if path == "/introspect" {
        s.introspect_hits.fetch_add(1, Ordering::SeqCst);
        *s.last.lock().unwrap() = Some(Recorded {
            method: method.to_string(),
            path,
            content_type: get(header::CONTENT_TYPE),
            accept: get(header::ACCEPT),
            authorization: get(header::AUTHORIZATION),
            user_agent: get(header::USER_AGENT),
            body,
        });
        s.introspect.lock().unwrap().clone()
    } else if path == "/jwks" {
        s.jwks_hits.fetch_add(1, Ordering::SeqCst);
        let body = s.jwks.lock().unwrap().clone();
        let hold = s.jwks_hold.lock().unwrap().take();
        if let Some(hold) = hold {
            hold.arrived.notify_one();
            hold.release.notified().await;
        }
        Reply::Json(body)
    } else if path.starts_with("/.well-known/oauth-authorization-server") {
        s.meta_hits.fetch_add(1, Ordering::SeqCst);
        s.meta_paths.lock().unwrap().push(path);
        s.meta.lock().unwrap().clone()
    } else {
        Reply::Status(404)
    };
    match reply {
        Reply::Json(body) => ([(header::CONTENT_TYPE, "application/json")], body).into_response(),
        Reply::Raw(body) => body.into_response(),
        Reply::Status(code) => StatusCode::from_u16(code).unwrap().into_response(),
        Reply::Redirect => (StatusCode::FOUND, [(header::LOCATION, "/other")]).into_response(),
        Reply::Hang => std::future::pending().await,
    }
}

impl FakeAs {
    /// Starts it. `/introspect` answers with `reply`.
    pub async fn start(reply: Reply) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(AsState {
            introspect: Mutex::new(reply),
            introspect_hits: AtomicUsize::new(0),
            meta_hits: AtomicUsize::new(0),
            meta: Mutex::new(Reply::Status(404)),
            meta_paths: Mutex::new(Vec::new()),
            last: Mutex::new(None),
            jwks: Mutex::new(r#"{"keys":[]}"#.to_owned()),
            jwks_hits: AtomicUsize::new(0),
            jwks_hold: Mutex::new(None),
        });
        let app = axum::Router::new()
            .fallback(handle)
            .with_state(Arc::clone(&state));
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self { base, state }
    }

    pub fn url(&self) -> String {
        format!("{}/introspect", self.base)
    }

    pub fn jwks_url(&self) -> String {
        format!("{}/jwks", self.base)
    }

    /// What `/jwks` answers (a JSON string).
    pub fn set_jwks(&self, json: impl Into<String>) {
        *self.state.jwks.lock().unwrap() = json.into();
    }

    /// Holds the answer of the next `/jwks` request until `release` is signaled. The body is
    /// the one set when the request arrives.
    pub fn hold_next_jwks(&self) -> Hold {
        let hold = Hold {
            arrived: Arc::default(),
            release: Arc::default(),
        };
        *self.state.jwks_hold.lock().unwrap() = Some(hold.clone());
        hold
    }

    pub fn jwks_hits(&self) -> usize {
        self.state.jwks_hits.load(Ordering::SeqCst)
    }

    pub fn set(&self, reply: Reply) {
        *self.state.introspect.lock().unwrap() = reply;
    }

    /// What the metadata endpoint answers.
    pub fn set_meta(&self, reply: Reply) {
        *self.state.meta.lock().unwrap() = reply;
    }

    /// Makes the metadata endpoint answer with `issuer` and this server's `/introspect`.
    pub fn serve_metadata(&self, issuer: &str) {
        self.set_meta(Reply::json(&self.metadata(issuer)));
    }

    /// Valid metadata for `issuer`.
    pub fn metadata(&self, issuer: &str) -> Value {
        json!({ "issuer": issuer, "introspection_endpoint": self.url() })
    }

    /// The paths that the metadata requests used.
    pub fn meta_paths(&self) -> Vec<String> {
        self.state.meta_paths.lock().unwrap().clone()
    }

    pub fn hits(&self) -> usize {
        self.state.introspect_hits.load(Ordering::SeqCst)
    }

    pub fn meta_hits(&self) -> usize {
        self.state.meta_hits.load(Ordering::SeqCst)
    }

    pub fn last(&self) -> Recorded {
        self.state.last.lock().unwrap().clone().expect("no request")
    }
}
