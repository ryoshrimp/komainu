//! Helpers for the integration tests: a test clock, keys, tokens and a fake authorization
//! server.
#![allow(dead_code)]

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

use komainu_jose::jws::{self, SignOptions};
use komainu_jose::{Kid, Secret, SigningKey};
use komainu_resource_server::{BearerToken, Clock};
use serde_json::{Value, json};
use time::OffsetDateTime;

pub const ISSUER: &str = "https://as.example";
pub const RESOURCE: &str = "https://api.example";
pub const NOW: i64 = 1_800_000_000;

const RSA_PEM: &str = include_str!("../../../jose/tests/fixtures/rsa2048.pem");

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

pub fn es_key(kid: &str) -> SigningKey {
    SigningKey::generate_es256()
        .unwrap()
        .with_kid(Kid::try_new(kid.to_owned()).unwrap())
}

pub fn rsa_key(kid: &str) -> SigningKey {
    SigningKey::from_pkcs8_pem(&Secret::new(RSA_PEM.to_owned()))
        .unwrap()
        .with_kid(Kid::try_new(kid.to_owned()).unwrap())
}

/// Valid claims at [`NOW`].
pub fn claims() -> Value {
    json!({
        "iss": ISSUER,
        "sub": "user-1",
        "aud": RESOURCE,
        "exp": NOW + 600,
        "iat": NOW - 10,
        "client_id": "client-1",
        "scope": "read write",
    })
}

/// Signs `claims` with a `typ` of `at+jwt`.
pub fn sign(claims: &Value, key: &SigningKey) -> String {
    sign_typ(claims, key, Some("at+jwt"))
}

pub fn sign_typ(claims: &Value, key: &SigningKey, typ: Option<&str>) -> String {
    let mut options = SignOptions::new();
    if let Some(typ) = typ {
        options = options.typ(typ);
    }
    jws::sign(claims.to_string().as_bytes(), key, &options).unwrap()
}

pub fn bearer(token: impl Into<String>) -> BearerToken {
    BearerToken::new(token).unwrap()
}

pub fn b64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

/// A token with a hand-written header and a dummy signature. Because the signature is a
/// dummy, the reason for the rejection is not distinguished (header check or signature); the
/// detection of `cty` and `crit` is covered by the tests of komainu-jose.
pub fn forged(header: &Value, claims: &Value) -> String {
    format!(
        "{}.{}.{}",
        b64url(header.to_string().as_bytes()),
        b64url(claims.to_string().as_bytes()),
        b64url(b"signature")
    )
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

struct AsState {
    jwks: Mutex<Reply>,
    meta: Mutex<Reply>,
    jwks_hits: AtomicUsize,
    meta_hits: AtomicUsize,
    /// (path, `Accept` header) of every request.
    requests: Mutex<Vec<(String, Option<String>)>>,
    /// The `User-Agent` header of every request.
    user_agents: Mutex<Vec<Option<String>>>,
}

/// A fake authorization server on `127.0.0.1:0`: the metadata under
/// `/.well-known/oauth-authorization-server*` and the JWKS under `/jwks*`.
pub struct FakeAs {
    pub base: String,
    state: Arc<AsState>,
}

async fn handle(
    axum::extract::State(s): axum::extract::State<Arc<AsState>>,
    uri: axum::http::Uri,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    use axum::http::{StatusCode, header};
    use axum::response::IntoResponse;

    let path = uri.path().to_owned();
    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    s.requests.lock().unwrap().push((path.clone(), accept));
    s.user_agents.lock().unwrap().push(user_agent);
    let reply = if path.starts_with("/jwks") {
        s.jwks_hits.fetch_add(1, Ordering::SeqCst);
        s.jwks.lock().unwrap().clone()
    } else if path.starts_with("/.well-known/oauth-authorization-server") {
        s.meta_hits.fetch_add(1, Ordering::SeqCst);
        s.meta.lock().unwrap().clone()
    } else {
        Reply::Status(404)
    };
    match reply {
        Reply::Json(body) => ([(header::CONTENT_TYPE, "application/json")], body).into_response(),
        Reply::Raw(body) => body.into_response(),
        Reply::Status(code) => StatusCode::from_u16(code).unwrap().into_response(),
        Reply::Redirect => (StatusCode::FOUND, [(header::LOCATION, "/jwks")]).into_response(),
        Reply::Hang => std::future::pending().await,
    }
}

pub fn jwks_json(keys: &[&SigningKey]) -> String {
    komainu_jose::JwkSet::new(keys.iter().map(|k| k.verifying_key()).collect())
        .unwrap()
        .to_json()
}

impl FakeAs {
    /// Starts it. The metadata names `{base}` as its issuer and `{base}/jwks`; the JWKS holds
    /// `keys`.
    pub async fn start(keys: &[&SigningKey]) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(AsState {
            jwks: Mutex::new(Reply::Json(jwks_json(keys))),
            meta: Mutex::new(Reply::Json(meta_json(&base, &base, "/jwks"))),
            jwks_hits: AtomicUsize::new(0),
            meta_hits: AtomicUsize::new(0),
            requests: Mutex::new(Vec::new()),
            user_agents: Mutex::new(Vec::new()),
        });
        let app = axum::Router::new()
            .fallback(handle)
            .with_state(Arc::clone(&state));
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self { base, state }
    }

    pub fn jwks_url(&self) -> String {
        format!("{}/jwks", self.base)
    }

    pub fn set_jwks(&self, reply: Reply) {
        *self.state.jwks.lock().unwrap() = reply;
    }

    pub fn set_keys(&self, keys: &[&SigningKey]) {
        self.set_jwks(Reply::Json(jwks_json(keys)));
    }

    pub fn set_meta(&self, reply: Reply) {
        *self.state.meta.lock().unwrap() = reply;
    }

    /// Metadata with the given `issuer` and a `jwks_uri` of `{base}{jwks_path}`.
    pub fn meta(&self, issuer: &str, jwks_path: &str) -> String {
        meta_json(&self.base, issuer, jwks_path)
    }

    pub fn jwks_hits(&self) -> usize {
        self.state.jwks_hits.load(Ordering::SeqCst)
    }

    pub fn meta_hits(&self) -> usize {
        self.state.meta_hits.load(Ordering::SeqCst)
    }

    pub fn user_agents(&self) -> Vec<Option<String>> {
        self.state.user_agents.lock().unwrap().clone()
    }

    pub fn requests(&self) -> Vec<(String, Option<String>)> {
        self.state.requests.lock().unwrap().clone()
    }
}

fn meta_json(base: &str, issuer: &str, jwks_path: &str) -> String {
    json!({"issuer": issuer, "jwks_uri": format!("{base}{jwks_path}")}).to_string()
}
