use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use komainu_jose::jwe::{self, ContentEncryptionAlgorithm, DecryptionKey};
use komainu_jose::jwt::{self, DEFAULT_LEEWAY, MAX_LEEWAY, Validation};
use komainu_jose::{Algorithm, JoseError, JwkSet, VerifyingKey, jws};

use super::claims::{AccessTokenClaims, to_verified};
use super::error::{BuildError, KeyFetchError};
use super::keys::{KeyStore, KeysOutcome, Remote, State, Target};
use crate::remote;
use crate::server_url::{ServerUrlKind, authorization_server_metadata_url, check_server_url};
use crate::{
    BearerToken, BoxFuture, Clock, SystemClock, TokenVerifier, VerifiedToken, VerifyError,
};

const ONE_SECOND: Duration = Duration::from_secs(1);

/// Where the verifier gets the authorization server's public keys.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum KeySource {
    /// Fetches the JWKS at this URL (the authorization server's `jwks_uri`).
    JwksUri(String),
    /// Fetches the authorization server metadata (RFC 8414) of the issuer and uses its
    /// `jwks_uri`.
    Discover,
    /// Uses these keys and never fetches anything.
    Static(JwkSet),
}

impl KeySource {
    fn kind(&self) -> &'static str {
        match self {
            Self::JwksUri(_) => "JwksUri",
            Self::Discover => "Discover",
            Self::Static(_) => "Static",
        }
    }
}

/// A [`TokenVerifier`] for RFC 9068 JWT access tokens, checked locally with the authorization
/// server's public keys. Cloning shares the key cache.
#[derive(Clone)]
pub struct JwtVerifier {
    inner: Arc<Inner>,
}

struct Inner {
    issuer: String,
    resource: String,
    algorithms: Vec<Algorithm>,
    source_kind: &'static str,
    validation: Validation,
    max_token_len: usize,
    decryption_keys: Vec<DecryptionKey>,
    decryption_enc: Vec<ContentEncryptionAlgorithm>,
    clock: Arc<dyn Clock>,
    keys: KeyStore,
}

impl fmt::Debug for JwtVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtVerifier")
            .field("issuer", &self.inner.issuer)
            .field("resource", &self.inner.resource)
            .field("algorithms", &self.inner.algorithms)
            .field("source", &self.inner.source_kind)
            .finish()
    }
}

impl JwtVerifier {
    /// `issuer` is compared byte for byte with `iss` (and with the metadata's `issuer` for
    /// [`KeySource::Discover`]). `resource` is this resource server's Resource URI and must be
    /// in `aud`; give it the same value as `BearerConfig::new`.
    pub fn builder(
        issuer: impl Into<String>,
        resource: impl Into<String>,
        source: KeySource,
    ) -> JwtVerifierBuilder {
        JwtVerifierBuilder {
            issuer: issuer.into(),
            resource: resource.into(),
            source,
            algorithms: Vec::new(),
            leeway: DEFAULT_LEEWAY,
            max_token_len: crate::DEFAULT_MAX_ACCESS_TOKEN_LEN,
            decryption_keys: Vec::new(),
            decryption_enc: vec![
                ContentEncryptionAlgorithm::A128Gcm,
                ContentEncryptionAlgorithm::A256Gcm,
            ],
            cache_ttl: Duration::from_secs(3600),
            min_refetch_interval: Duration::from_secs(60),
            http_timeout: Duration::from_secs(5),
            max_body_bytes: 65536,
            clock: Arc::new(SystemClock),
        }
    }

    /// Makes sure that keys are cached: does nothing while the cache is valid, fetches
    /// otherwise. Does nothing for [`KeySource::Static`]. Call it at start-up to fail early.
    pub async fn warm_up(&self) -> Result<(), KeyFetchError> {
        self.inner.keys.cached().await.map(|_| ())
    }

    fn decode(&self, token: &str, keys: &JwkSet) -> Result<Option<VerifiedToken>, JoseError> {
        let usable: Vec<VerifyingKey> = keys
            .keys()
            .iter()
            .filter(|k| self.inner.algorithms.contains(&k.algorithm()))
            .cloned()
            .collect();
        let decoded = jwt::decode::<AccessTokenClaims>(
            token,
            &usable,
            &self.inner.validation,
            self.inner.clock.now(),
        )?;
        Ok(to_verified(decoded))
    }

    async fn verify_str(&self, t: &str) -> Result<Option<VerifiedToken>, VerifyError> {
        let inner = &self.inner;
        // A JWE has five parts (a JWS has three). Decrypt it first, then verify the JWT in it.
        if t.bytes().filter(|b| *b == b'.').count() == 4 {
            let inner_jwt = if t.len() > inner.max_token_len || inner.decryption_keys.is_empty() {
                None
            } else {
                match jwe::decrypt_with_any(t, &inner.decryption_keys, &inner.decryption_enc) {
                    Ok(d)
                        if d.header
                            .cty
                            .as_deref()
                            .is_some_and(|c| c.eq_ignore_ascii_case("JWT")) =>
                    {
                        std::str::from_utf8(&d.plaintext).ok().map(str::to_owned)
                    }
                    _ => None,
                }
            };
            return match inner_jwt {
                Some(jwt) => self.verify_jws(&jwt).await,
                None => Ok(None),
            };
        }
        self.verify_jws(t).await
    }

    async fn verify_jws(&self, t: &str) -> Result<Option<VerifiedToken>, VerifyError> {
        let inner = &self.inner;
        let Ok(header) = jws::peek_header(t, inner.max_token_len) else {
            return Ok(None);
        };
        if !inner.algorithms.contains(&header.algorithm()) {
            return Ok(None);
        }
        let keys = inner.keys.cached().await.map_err(VerifyError::new)?;
        match self.decode(t, &keys) {
            Ok(mapped) => Ok(mapped),
            Err(JoseError::KeyNotFound) if !inner.keys.is_static() => {
                match inner.keys.refresh().await.map_err(VerifyError::new)? {
                    KeysOutcome::RefetchTooSoon => Ok(None),
                    KeysOutcome::Keys(keys) => Ok(self.decode(t, &keys).ok().flatten()),
                }
            }
            Err(_) => Ok(None),
        }
    }
}

impl TokenVerifier for JwtVerifier {
    fn verify<'a>(
        &'a self,
        token: &'a BearerToken,
    ) -> BoxFuture<'a, Result<Option<VerifiedToken>, VerifyError>> {
        Box::pin(self.verify_str(token.as_str()))
    }
}

/// Settings of [`JwtVerifier`]. Every setter replaces the previous value.
#[derive(Clone)]
pub struct JwtVerifierBuilder {
    issuer: String,
    resource: String,
    source: KeySource,
    algorithms: Vec<Algorithm>,
    leeway: Duration,
    max_token_len: usize,
    decryption_keys: Vec<DecryptionKey>,
    decryption_enc: Vec<ContentEncryptionAlgorithm>,
    cache_ttl: Duration,
    min_refetch_interval: Duration,
    http_timeout: Duration,
    max_body_bytes: usize,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for JwtVerifierBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtVerifierBuilder")
            .field("issuer", &self.issuer)
            .field("resource", &self.resource)
            .field("source", &self.source)
            .field("algorithms", &self.algorithms)
            .field("leeway", &self.leeway)
            .field("max_token_len", &self.max_token_len)
            .field("cache_ttl", &self.cache_ttl)
            .field("min_refetch_interval", &self.min_refetch_interval)
            .field("http_timeout", &self.http_timeout)
            .field("max_body_bytes", &self.max_body_bytes)
            .finish_non_exhaustive()
    }
}

impl JwtVerifierBuilder {
    /// The accepted `alg` values. Required: [`build`](Self::build) fails without at least one.
    /// Duplicates are ignored.
    pub fn algorithms(mut self, algorithms: impl IntoIterator<Item = Algorithm>) -> Self {
        self.algorithms.clear();
        for alg in algorithms {
            if !self.algorithms.contains(&alg) {
                self.algorithms.push(alg);
            }
        }
        self
    }

    /// Clock skew allowance for `exp`, `nbf` and `iat`. Default 60 s, at most 3600 s.
    /// Sub-second parts are dropped.
    pub fn leeway(mut self, leeway: Duration) -> Self {
        self.leeway = leeway;
        self
    }

    /// The private keys that decrypt an encrypted access token (a JWE whose `cty` is `JWT`).
    /// With keys, the verifier accepts JWEs as well as plain JWTs; without any, it rejects
    /// every JWE. Default none.
    ///
    /// ```no_run
    /// use komainu_resource_server::{DecryptionKey, KeyManagementAlgorithm};
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let pem = komainu_jose::Secret::new(String::new());
    /// let key = DecryptionKey::from_pkcs8_pem(&pem, KeyManagementAlgorithm::EcdhEs)?
    ///     .with_kid(komainu_jose::Kid::try_new("rs-key-1".to_owned())?);
    /// # Ok(())
    /// # }
    /// ```
    pub fn decryption_keys(mut self, keys: Vec<DecryptionKey>) -> Self {
        self.decryption_keys = keys;
        self
    }

    /// The accepted `enc` values of an encrypted access token. Default `A128GCM` and
    /// `A256GCM`.
    pub fn decryption_enc(
        mut self,
        values: impl IntoIterator<Item = ContentEncryptionAlgorithm>,
    ) -> Self {
        self.decryption_enc.clear();
        for enc in values {
            if !self.decryption_enc.contains(&enc) {
                self.decryption_enc.push(enc);
            }
        }
        self
    }

    /// Longest token accepted, in bytes. Default 16384 ([`DEFAULT_MAX_ACCESS_TOKEN_LEN`](crate::DEFAULT_MAX_ACCESS_TOKEN_LEN)), at least 1.
    pub fn max_token_len(mut self, len: usize) -> Self {
        self.max_token_len = len;
        self
    }

    /// How long fetched keys (and metadata) are used. Default 3600 s, at least 1 s.
    pub fn cache_ttl(mut self, ttl: Duration) -> Self {
        self.cache_ttl = ttl;
        self
    }

    /// Shortest time between two fetches of the same document. Default 60 s, at least 1 s and
    /// at most `cache_ttl`.
    pub fn min_refetch_interval(mut self, interval: Duration) -> Self {
        self.min_refetch_interval = interval;
        self
    }

    /// Limit for one HTTP exchange, from connecting to reading the body. Default 5 s, more
    /// than 0.
    pub fn http_timeout(mut self, timeout: Duration) -> Self {
        self.http_timeout = timeout;
        self
    }

    /// Largest response body, in bytes. Default 65536, at least 1.
    pub fn max_body_bytes(mut self, bytes: usize) -> Self {
        self.max_body_bytes = bytes;
        self
    }

    /// The clock. Default [`SystemClock`].
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Checks the settings and builds the verifier. Fetches nothing.
    ///
    /// # Errors
    ///
    /// Returns the first [`BuildError`] found: an empty issuer or resource, no algorithm, a
    /// setting out of range, a URL that breaks the rules, or a static key set without a key of
    /// an allowed algorithm.
    pub fn build(self) -> Result<JwtVerifier, BuildError> {
        if self.issuer.is_empty() {
            return Err(BuildError::EmptyIssuer);
        }
        if self.resource.is_empty() {
            return Err(BuildError::EmptyResource);
        }
        if self.algorithms.is_empty() {
            return Err(BuildError::NoAlgorithms);
        }
        let invalid = |name| Err(BuildError::InvalidSetting { name });
        if self.leeway > MAX_LEEWAY {
            return invalid("leeway");
        }
        if self.max_token_len == 0 {
            return invalid("max_token_len");
        }
        if self.cache_ttl < ONE_SECOND {
            return invalid("cache_ttl");
        }
        if self.min_refetch_interval < ONE_SECOND || self.min_refetch_interval > self.cache_ttl {
            return invalid("min_refetch_interval");
        }
        if self.http_timeout.is_zero() {
            return invalid("http_timeout");
        }
        if self.max_body_bytes == 0 {
            return invalid("max_body_bytes");
        }
        let to_time =
            |name, d| time::Duration::try_from(d).map_err(|_| BuildError::InvalidSetting { name });
        let cache_ttl = to_time("cache_ttl", self.cache_ttl)?;
        let min_refetch_interval = to_time("min_refetch_interval", self.min_refetch_interval)?;
        let http_client =
            || remote::client(self.http_timeout).map_err(|e| BuildError::HttpClient(e.to_string()));
        let source_kind = self.source.kind();
        let prepared = match &self.source {
            KeySource::Discover => {
                let issuer =
                    check_server_url(&self.issuer, ServerUrlKind::Issuer).map_err(|reason| {
                        BuildError::InvalidUrl {
                            field: "issuer",
                            reason,
                        }
                    })?;
                let client = http_client()?;
                let target = Target::Discover(Box::new(remote::Discovery::new(
                    self.issuer.clone(),
                    authorization_server_metadata_url(&issuer),
                    "jwks_uri",
                    remote::DiscoveryConfig {
                        cache_ttl,
                        min_refetch_interval,
                        max_body_bytes: self.max_body_bytes,
                    },
                    Arc::clone(&self.clock),
                    client.clone(),
                )));
                Err((target, client))
            }
            KeySource::JwksUri(uri) => {
                check_server_url(uri, ServerUrlKind::Endpoint).map_err(|reason| {
                    BuildError::InvalidUrl {
                        field: "jwks_uri",
                        reason,
                    }
                })?;
                Err((Target::Fixed(uri.clone()), http_client()?))
            }
            KeySource::Static(set) => {
                if !set
                    .keys()
                    .iter()
                    .any(|k| self.algorithms.contains(&k.algorithm()))
                {
                    return Err(BuildError::NoUsableStaticKey);
                }
                Ok(Arc::new(set.clone()))
            }
        };

        // `Ok` is a static key set, `Err` a place to fetch from.
        let keys = match prepared {
            Ok(set) => KeyStore::Static(set),
            Err((target, client)) => KeyStore::Remote(Box::new(Remote {
                client,
                target,
                algorithms: self.algorithms.clone(),
                cache_ttl,
                min_refetch_interval,
                max_body_bytes: self.max_body_bytes,
                clock: Arc::clone(&self.clock),
                state: Mutex::new(State::default()),
            })),
        };
        let validation = Validation::new(self.issuer.clone(), self.resource.clone())
            .require_typ("at+jwt")
            .leeway(self.leeway)
            .max_token_len(self.max_token_len);
        Ok(JwtVerifier {
            inner: Arc::new(Inner {
                issuer: self.issuer,
                resource: self.resource,
                algorithms: self.algorithms,
                source_kind,
                validation,
                max_token_len: self.max_token_len,
                decryption_keys: self.decryption_keys,
                decryption_enc: self.decryption_enc,
                clock: self.clock,
                keys,
            }),
        })
    }
}
