use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{ACCEPT, CONTENT_TYPE};

use super::endpoint::EndpointResolver;
use super::error::{BuildError, IntrospectionError, from_fetch};
use super::response::{Parsed, parse_response, to_verified};
#[cfg(feature = "introspection-jwt")]
use super::signed::{Request, Signed, SignedResponse};
#[cfg(feature = "introspection-jwt")]
use crate::keys::StoreSettings;
use crate::remote;
use crate::server_url::{ServerUrlKind, authorization_server_metadata_url, check_server_url};
use crate::{
    BearerToken, BoxFuture, Clock, SystemClock, TokenVerifier, VerifiedToken, VerifyError,
};

const ONE_SECOND: Duration = Duration::from_secs(1);
const MAX_LEEWAY: Duration = Duration::from_secs(3600);

/// Where the verifier finds the introspection endpoint.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum IntrospectionEndpoint {
    /// The endpoint URL itself, for example `https://auth.example/introspect`.
    Url(String),
    /// Fetches the authorization server metadata (RFC 8414) of this issuer and uses its
    /// `introspection_endpoint`. The metadata's `issuer` must equal it byte for byte.
    Discover {
        /// The issuer identifier.
        issuer: String,
    },
}

/// How the resource server authenticates to the introspection endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ClientAuthMethod {
    /// `Authorization: Basic` (RFC 6749 §2.3.1). The default.
    #[default]
    ClientSecretBasic,
    /// `client_id` and `client_secret` in the form body.
    ClientSecretPost,
}

/// The resource server's own client credentials. `Debug` hides the secret.
#[derive(Clone)]
pub struct ClientCredentials {
    client_id: String,
    client_secret: String,
    method: ClientAuthMethod,
}

impl ClientCredentials {
    /// Credentials sent with [`ClientAuthMethod::ClientSecretBasic`].
    pub fn new(client_id: impl Into<String>, client_secret: impl Into<String>) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            method: ClientAuthMethod::default(),
        }
    }

    /// Replaces the authentication method.
    pub fn method(mut self, method: ClientAuthMethod) -> Self {
        self.method = method;
        self
    }
}

impl fmt::Debug for ClientCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientCredentials")
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("method", &self.method)
            .finish()
    }
}

/// A [`TokenVerifier`] that asks the authorization server's introspection endpoint (RFC 7662)
/// about every token. Answers are not cached, so a revoked token is rejected on the next
/// request. Cloning shares the metadata cache.
#[derive(Clone)]
pub struct IntrospectionVerifier {
    inner: Arc<Inner>,
}

struct Inner {
    /// For `Debug`: the URL, or the issuer for `Discover`.
    target: String,
    credentials: ClientCredentials,
    resolver: EndpointResolver,
    client: reqwest::Client,
    leeway: time::Duration,
    max_token_len: usize,
    max_body_bytes: usize,
    clock: Arc<dyn Clock>,
    #[cfg(feature = "introspection-jwt")]
    signed: Option<Signed>,
}

impl fmt::Debug for IntrospectionVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntrospectionVerifier")
            .field("endpoint", &self.inner.target)
            .field("client_id", &self.inner.credentials.client_id)
            .field("method", &self.inner.credentials.method)
            .finish()
    }
}

/// `application/x-www-form-urlencoded` encoding of a client id or secret (RFC 6749 §2.3.1).
fn enc(s: &str) -> String {
    form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// The request body (§5.2). The client id and secret go in it only for `ClientSecretPost`.
fn form_body(token: &str, creds: &ClientCredentials) -> String {
    let mut form = form_urlencoded::Serializer::new(String::new());
    form.append_pair("token", token)
        .append_pair("token_type_hint", "access_token");
    match creds.method {
        ClientAuthMethod::ClientSecretPost => {
            form.append_pair("client_id", &creds.client_id)
                .append_pair("client_secret", &creds.client_secret);
        }
        ClientAuthMethod::ClientSecretBasic => {}
    }
    form.finish()
}

impl IntrospectionVerifier {
    /// Starts the settings. `credentials` are the resource server's own client
    /// credentials; the client must be allowed to introspect.
    pub fn builder(
        endpoint: IntrospectionEndpoint,
        credentials: ClientCredentials,
    ) -> IntrospectionVerifierBuilder {
        IntrospectionVerifierBuilder {
            endpoint,
            credentials,
            leeway: Duration::from_secs(60),
            max_token_len: crate::DEFAULT_MAX_ACCESS_TOKEN_LEN,
            cache_ttl: Duration::from_secs(3600),
            min_refetch_interval: Duration::from_secs(60),
            http_timeout: Duration::from_secs(5),
            max_body_bytes: 65536,
            clock: Arc::new(SystemClock),
            #[cfg(feature = "introspection-jwt")]
            signed: None,
        }
    }

    /// Makes sure that what a request needs is cached: for [`IntrospectionEndpoint::Discover`],
    /// the metadata, and with a `SignedResponse` (feature `introspection-jwt`), the keys that
    /// verify the answers (not for `KeySource::Static`). Does nothing while the caches are
    /// valid and fetches otherwise. Call it at start-up to fail early.
    ///
    /// # Errors
    ///
    /// Returns the [`IntrospectionError`] of the fetch.
    pub async fn warm_up(&self) -> Result<(), IntrospectionError> {
        if let EndpointResolver::Discover(_) = self.inner.resolver {
            self.inner.resolver.endpoint().await?;
        }
        #[cfg(feature = "introspection-jwt")]
        if let Some(signed) = &self.inner.signed {
            signed.warm_up().await?;
        }
        Ok(())
    }

    async fn verify_str(&self, t: &str) -> Result<Option<VerifiedToken>, VerifyError> {
        let inner = &self.inner;
        if t.len() > inner.max_token_len {
            return Ok(None);
        }
        let url = inner.resolver.endpoint().await.map_err(VerifyError::new)?;
        let creds = &inner.credentials;
        #[cfg(feature = "introspection-jwt")]
        let accept = if inner.signed.is_some() {
            "application/token-introspection+jwt"
        } else {
            "application/json"
        };
        #[cfg(not(feature = "introspection-jwt"))]
        let accept = "application/json";
        let mut request = inner
            .client
            .post(&url)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(ACCEPT, accept);
        match creds.method {
            ClientAuthMethod::ClientSecretBasic => {
                request =
                    request.basic_auth(enc(&creds.client_id), Some(enc(&creds.client_secret)));
            }
            ClientAuthMethod::ClientSecretPost => {}
        }
        let form = form_body(t, creds);
        #[cfg(feature = "introspection-jwt")]
        let started = inner.clock.now();
        let body = remote::read_body(request.body(form), inner.max_body_bytes)
            .await
            .map_err(|e| VerifyError::new(from_fetch(&url, e)))?;
        #[cfg(feature = "introspection-jwt")]
        if let Some(signed) = &inner.signed {
            let request = Request {
                url: &url,
                client_id: &creds.client_id,
                started,
                received: inner.clock.now(),
                leeway: inner.leeway,
                max_body_bytes: inner.max_body_bytes,
            };
            return signed
                .verify(&body, &request)
                .await
                .map_err(VerifyError::new);
        }
        match parse_response(&body, &url).map_err(VerifyError::new)? {
            Parsed::Inactive => Ok(None),
            Parsed::Active(members) => Ok(to_verified(&members, inner.clock.now(), inner.leeway)),
        }
    }
}

impl TokenVerifier for IntrospectionVerifier {
    fn verify<'a>(
        &'a self,
        token: &'a BearerToken,
    ) -> BoxFuture<'a, Result<Option<VerifiedToken>, VerifyError>> {
        Box::pin(self.verify_str(token.as_str()))
    }
}

/// Settings of [`IntrospectionVerifier`]. Every setter replaces the previous value.
#[derive(Clone)]
pub struct IntrospectionVerifierBuilder {
    endpoint: IntrospectionEndpoint,
    credentials: ClientCredentials,
    leeway: Duration,
    max_token_len: usize,
    cache_ttl: Duration,
    min_refetch_interval: Duration,
    http_timeout: Duration,
    max_body_bytes: usize,
    clock: Arc<dyn Clock>,
    #[cfg(feature = "introspection-jwt")]
    signed: Option<SignedResponse>,
}

impl fmt::Debug for IntrospectionVerifierBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("IntrospectionVerifierBuilder");
        d.field("endpoint", &self.endpoint)
            .field("credentials", &self.credentials)
            .field("leeway", &self.leeway)
            .field("max_token_len", &self.max_token_len)
            .field("cache_ttl", &self.cache_ttl)
            .field("min_refetch_interval", &self.min_refetch_interval)
            .field("http_timeout", &self.http_timeout)
            .field("max_body_bytes", &self.max_body_bytes);
        #[cfg(feature = "introspection-jwt")]
        d.field("signed_response", &self.signed);
        d.finish_non_exhaustive()
    }
}

impl IntrospectionVerifierBuilder {
    /// Clock skew allowance for `exp`. Default 60 s, at most 3600 s. Sub-second parts are
    /// dropped.
    pub fn leeway(mut self, leeway: Duration) -> Self {
        self.leeway = leeway;
        self
    }

    /// Longest token sent to the endpoint, in bytes. Longer tokens are rejected without a
    /// request. Default 16384, at least 1.
    pub fn max_token_len(mut self, len: usize) -> Self {
        self.max_token_len = len;
        self
    }

    /// How long fetched metadata is used. Default 3600 s, at least 1 s.
    pub fn cache_ttl(mut self, ttl: Duration) -> Self {
        self.cache_ttl = ttl;
        self
    }

    /// Shortest time between two metadata fetches. Default 60 s, at least 1 s and at most
    /// `cache_ttl`.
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

    /// Asks for signed JWT answers (RFC 9701) and verifies them. Default: not set (JSON
    /// answers). See [`SignedResponse`] for what is checked and for an example.
    #[cfg(feature = "introspection-jwt")]
    pub fn signed_response(mut self, signed: SignedResponse) -> Self {
        self.signed = Some(signed);
        self
    }

    /// Checks the settings and builds the verifier. Fetches nothing.
    ///
    /// # Errors
    ///
    /// Returns the first [`BuildError`] found: an empty client id or secret, a setting out of
    /// range, a URL that breaks the rules, or (with a `SignedResponse`) a problem with it.
    pub fn build(self) -> Result<IntrospectionVerifier, BuildError> {
        if self.credentials.client_id.is_empty() {
            return Err(BuildError::EmptyClientId);
        }
        if self.credentials.client_secret.is_empty() {
            return Err(BuildError::EmptyClientSecret);
        }
        let invalid = |name| Err(BuildError::InvalidSetting { name });
        // The `time` durations are what the verifier keeps; a value too large for them is out
        // of range too.
        let to_time =
            |name, d| time::Duration::try_from(d).map_err(|_| BuildError::InvalidSetting { name });
        if self.leeway > MAX_LEEWAY {
            return invalid("leeway");
        }
        let leeway = to_time("leeway", Duration::from_secs(self.leeway.as_secs()))?;
        if self.max_token_len == 0 {
            return invalid("max_token_len");
        }
        if self.cache_ttl < ONE_SECOND {
            return invalid("cache_ttl");
        }
        let cache_ttl = to_time("cache_ttl", self.cache_ttl)?;
        if self.min_refetch_interval < ONE_SECOND || self.min_refetch_interval > self.cache_ttl {
            return invalid("min_refetch_interval");
        }
        let min_refetch_interval = to_time("min_refetch_interval", self.min_refetch_interval)?;
        if self.http_timeout.is_zero() {
            return invalid("http_timeout");
        }
        if self.max_body_bytes == 0 {
            return invalid("max_body_bytes");
        }

        // The URLs are checked before the HTTP client is built (§5.1).
        let (target, metadata_url) = match &self.endpoint {
            IntrospectionEndpoint::Discover { issuer } => {
                let parsed = check_server_url(issuer, ServerUrlKind::Issuer).map_err(|reason| {
                    BuildError::InvalidUrl {
                        field: "issuer",
                        reason,
                    }
                })?;
                (
                    issuer.clone(),
                    Some(authorization_server_metadata_url(&parsed)),
                )
            }
            IntrospectionEndpoint::Url(url) => {
                check_server_url(url, ServerUrlKind::Endpoint).map_err(|reason| {
                    BuildError::InvalidUrl {
                        field: "introspection_endpoint",
                        reason,
                    }
                })?;
                (url.clone(), None)
            }
        };
        #[cfg(feature = "introspection-jwt")]
        if let Some(signed) = &self.signed {
            signed.check(&self.endpoint)?;
        }
        let client =
            remote::client(self.http_timeout).map_err(|e| BuildError::HttpClient(e.to_string()))?;
        #[cfg(feature = "introspection-jwt")]
        let signed = self
            .signed
            .map(|signed| {
                signed.build(
                    StoreSettings {
                        cache_ttl,
                        min_refetch_interval,
                        max_body_bytes: self.max_body_bytes,
                        clock: Arc::clone(&self.clock),
                    },
                    &client,
                )
            })
            .transpose()?;
        let resolver = match metadata_url {
            Some(metadata_url) => EndpointResolver::Discover(Box::new(remote::Discovery::new(
                target.clone(),
                metadata_url,
                "introspection_endpoint",
                remote::DiscoveryConfig {
                    cache_ttl,
                    min_refetch_interval,
                    max_body_bytes: self.max_body_bytes,
                },
                Arc::clone(&self.clock),
                client.clone(),
            ))),
            None => EndpointResolver::Fixed(target.clone()),
        };
        Ok(IntrospectionVerifier {
            inner: Arc::new(Inner {
                target,
                credentials: self.credentials,
                resolver,
                client,
                leeway,
                max_token_len: self.max_token_len,
                max_body_bytes: self.max_body_bytes,
                clock: self.clock,
                #[cfg(feature = "introspection-jwt")]
                signed,
            }),
        })
    }
}
