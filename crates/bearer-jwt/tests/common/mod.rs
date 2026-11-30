//! Helpers for the integration tests: a test clock, keys and tokens.
#![allow(dead_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use komainu_bearer::BearerToken;
use komainu_bearer_jwt::Clock;
use komainu_jose::jws::{self, SignOptions};
use komainu_jose::{Kid, Secret, SigningKey};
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
