//! Credential Issuer metadata (OID4VCI §12.2.4) and its well-known document (§12.2.2).

use std::sync::Arc;

use axum::{
    Router,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};
use url::{Host, Url};

use crate::configuration::CredentialConfiguration;
use crate::display::{IssuerDisplay, check_issuer_displays, is_plain};
use crate::encryption::{DecryptionKeyError, RequestEncryption, ResponseEncryption};
use crate::error::MetadataError;

const WELL_KNOWN_PREFIX: &str = "/.well-known/openid-credential-issuer";
const JSON_CONTENT_TYPE: &str = "application/json;charset=UTF-8";

/// OID4VCI §12.2.4 Credential Issuer metadata. Built only through the builder, so every value
/// has passed the checks of [`build`](CredentialIssuerMetadataBuilder::build).
///
/// ```
/// use axum::Router;
/// use komainu_vci::{
///     ClaimDescription, ClaimPathElement, CredentialConfiguration, CredentialIssuerMetadata,
///     CredentialSigningAlg, IssuerDisplay,
/// };
///
/// # fn main() -> Result<(), komainu_vci::MetadataError> {
/// let metadata = CredentialIssuerMetadata::builder("https://issuer.example")
///     .authorization_server("https://auth.example")
///     .display(IssuerDisplay::new("Example Issuer").locale("en-US"))
///     .credential_configuration(
///         "identity_sd_jwt",
///         CredentialConfiguration::sd_jwt_vc("https://credentials.example/identity")
///             .scope("identity")
///             .credential_signing_algs([CredentialSigningAlg::jose("ES256")])
///             .key_binding(["ES256"])
///             .claim(ClaimDescription::new([ClaimPathElement::name("given_name")]).mandatory(true)),
///     )
///     .build()?;
///
/// assert_eq!(metadata.well_known_path(), "/.well-known/openid-credential-issuer");
/// assert_eq!(metadata.credential_endpoint().as_str(), "https://issuer.example/credential");
///
/// let app: Router = Router::new().merge(metadata.router());
/// # let _ = app;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CredentialIssuerMetadata {
    credential_issuer: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    authorization_servers: Vec<String>,
    #[serde(serialize_with = "serialize_url")]
    credential_endpoint: Url,
    #[serde(
        serialize_with = "serialize_url_opt",
        skip_serializing_if = "Option::is_none"
    )]
    nonce_endpoint: Option<Url>,
    #[serde(
        serialize_with = "serialize_url_opt",
        skip_serializing_if = "Option::is_none"
    )]
    deferred_credential_endpoint: Option<Url>,
    #[serde(
        serialize_with = "serialize_url_opt",
        skip_serializing_if = "Option::is_none"
    )]
    notification_endpoint: Option<Url>,
    #[serde(skip_serializing_if = "Option::is_none")]
    batch_credential_issuance: Option<BatchCredentialIssuance>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    display: Vec<IssuerDisplay>,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential_request_encryption: Option<RequestEncryption>,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential_response_encryption: Option<ResponseEncryption>,
    credential_configurations_supported: Configurations,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
struct BatchCredentialIssuance {
    batch_size: u32,
}

fn serialize_url<S: Serializer>(url: &Url, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(url.as_str())
}

fn serialize_url_opt<S: Serializer>(url: &Option<Url>, s: S) -> Result<S::Ok, S::Error> {
    match url {
        Some(url) => serialize_url(url, s),
        None => s.serialize_none(),
    }
}

/// The configurations in the order they were added, serialized as a JSON object.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Configurations(Vec<(String, CredentialConfiguration)>);

impl Serialize for Configurations {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(self.0.len()))?;
        for (id, configuration) in &self.0 {
            map.serialize_entry(id, configuration)?;
        }
        map.end()
    }
}

/// Parses `s` when it is a valid identifier URL: canonical form, `https` (or loopback `http`),
/// no query, fragment or userinfo, and no path segment axum would read as a parameter.
pub(crate) fn parse_identifier(s: &str) -> Option<Url> {
    let url = Url::parse(s).ok()?;
    let canonical =
        s == url.as_str() || (url.path() == "/" && s == url.as_str().trim_end_matches('/'));
    let ok = canonical
        && is_https_or_loopback_http(&url)
        && url.query().is_none()
        && url.fragment().is_none()
        && !s.contains(['?', '#'])
        && url.username().is_empty()
        && url.password().is_none()
        && url
            .path_segments()
            .is_some_and(|mut segments| !segments.any(|x| x.starts_with([':', '*'])));
    ok.then_some(url)
}

fn is_https_or_loopback_http(url: &Url) -> bool {
    match url.scheme() {
        "https" => true,
        "http" => match url.host() {
            Some(Host::Domain(d)) => d == "localhost",
            Some(Host::Ipv4(a)) => a.octets() == [127, 0, 0, 1],
            Some(Host::Ipv6(a)) => a.is_loopback(),
            None => false,
        },
        _ => false,
    }
}

impl CredentialIssuerMetadata {
    /// Starts a builder. `credential_issuer` is checked in
    /// [`build`](CredentialIssuerMetadataBuilder::build).
    pub fn builder(credential_issuer: impl Into<String>) -> CredentialIssuerMetadataBuilder {
        CredentialIssuerMetadataBuilder {
            credential_issuer: credential_issuer.into(),
            authorization_servers: Vec::new(),
            display: Vec::new(),
            configurations: Vec::new(),
            batch_size: None,
            deferred: false,
            notification: false,
            request_encryption: None,
            response_encryption: None,
        }
    }

    /// The identifier exactly as given.
    pub fn credential_issuer(&self) -> &str {
        &self.credential_issuer
    }

    /// The authorization server identifiers exactly as given, in order. Empty when none was added.
    pub fn authorization_servers(&self) -> &[String] {
        &self.authorization_servers
    }

    /// `{credential_issuer}/credential`.
    ///
    /// With the `credential-endpoint` feature, serve it with `CredentialEndpoint::router`.
    /// Without the feature, this crate does not answer at this URL (a 404 unless the embedding
    /// application provides one).
    pub fn credential_endpoint(&self) -> &Url {
        &self.credential_endpoint
    }

    /// `{credential_issuer}/nonce` when at least one configuration has `key_binding`, otherwise
    /// `None` (and the member is left out of the metadata).
    ///
    /// Serve it with [`NonceIssuer::router`](crate::NonceIssuer::router).
    pub fn nonce_endpoint(&self) -> Option<&Url> {
        self.nonce_endpoint.as_ref()
    }

    /// `{credential_issuer}/deferred_credential` when the builder declared it with
    /// [`deferred_credential_endpoint`](CredentialIssuerMetadataBuilder::deferred_credential_endpoint),
    /// otherwise `None` (and the member is left out of the metadata).
    pub fn deferred_credential_endpoint(&self) -> Option<&Url> {
        self.deferred_credential_endpoint.as_ref()
    }

    /// `{credential_issuer}/notification` when the builder declared it with
    /// [`notification_endpoint`](CredentialIssuerMetadataBuilder::notification_endpoint),
    /// otherwise `None` (and the member is left out of the metadata).
    pub fn notification_endpoint(&self) -> Option<&Url> {
        self.notification_endpoint.as_ref()
    }

    /// `batch_credential_issuance.batch_size`, if declared.
    pub fn batch_size(&self) -> Option<u32> {
        self.batch_credential_issuance.map(|b| b.batch_size)
    }

    /// The ids of the configurations in the order they were added.
    pub fn credential_configuration_ids(&self) -> impl Iterator<Item = &str> {
        self.credential_configurations_supported
            .0
            .iter()
            .map(|(id, _)| id.as_str())
    }

    pub(crate) fn configurations(&self) -> impl Iterator<Item = (&str, &CredentialConfiguration)> {
        self.credential_configurations_supported
            .0
            .iter()
            .map(|(id, c)| (id.as_str(), c))
    }

    /// `/.well-known/openid-credential-issuer` followed by the identifier's path (OID4VCI
    /// §12.2.2). The path `/` of an identifier such as `https://issuer.example/` adds nothing, and
    /// any other path is kept as it is, including a trailing `/`.
    pub fn well_known_path(&self) -> String {
        let path = self.parsed_issuer().path().to_owned();
        if path == "/" {
            WELL_KNOWN_PREFIX.to_owned()
        } else {
            format!("{WELL_KNOWN_PREFIX}{path}")
        }
    }

    /// The identifier's origin with [`well_known_path`](Self::well_known_path).
    pub fn well_known_url(&self) -> Url {
        let mut url = self.parsed_issuer();
        url.set_path(&self.well_known_path());
        url
    }

    /// A router that answers `GET` (and `HEAD`) at [`well_known_path`](Self::well_known_path) only.
    ///
    /// The answer is 200 with `Content-Type: application/json;charset=UTF-8`,
    /// `Cache-Control: public, max-age=3600` and `Access-Control-Allow-Origin: *`. Every locale of
    /// every display object is returned; `Accept-Language` is not used.
    pub fn router<S>(&self) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        let metadata = Arc::new(self.clone());
        Router::new().route(
            &self.well_known_path(),
            get(move || {
                let metadata = Arc::clone(&metadata);
                async move { metadata.response().await }
            }),
        )
    }

    fn parsed_issuer(&self) -> Url {
        Url::parse(&self.credential_issuer).expect("validated by `build`")
    }

    async fn response(&self) -> Response {
        match self.document_bytes().await {
            Ok(document) => json_response(document),
            Err(_error) => {
                #[cfg(feature = "credential-endpoint")]
                tracing::error!(error = %_error, "the Credential Issuer metadata could not be built");
                let mut response = StatusCode::INTERNAL_SERVER_ERROR.into_response();
                response
                    .headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                response
            }
        }
    }

    /// A copy whose `credential_request_encryption` has its `jwks`.
    async fn with_keys(&self) -> Result<Self, DecryptionKeyError> {
        let mut document = self.clone();
        if let Some(settings) = &mut document.credential_request_encryption {
            let keys: Vec<serde_json::Value> = settings
                .keys
                .keys()
                .await?
                .iter()
                .filter(|key| key.kid().is_some())
                .map(|key| key.public_jwk())
                .collect();
            #[cfg(feature = "credential-endpoint")]
            if keys.is_empty() {
                tracing::warn!("credential_request_encryption has no key with a kid");
            }
            settings.jwks = Some(keys);
        }
        Ok(document)
    }

    /// The bytes that [`router`](Self::router) serves at [`well_known_path`](Self::well_known_path):
    /// the JSON of the metadata with the `jwks` of `credential_request_encryption` filled in.
    ///
    /// They are the same bytes as `serde_json::to_vec` of the metadata would give, with the
    /// `jwks` (not through [`serde_json::Value`], which would reorder the keys).
    ///
    /// # Errors
    ///
    /// Returns the error of the key source.
    pub async fn document_bytes(&self) -> Result<Vec<u8>, DecryptionKeyError> {
        let document = self.with_keys().await?;
        Ok(serde_json::to_vec(&document).expect("the metadata serializes to JSON"))
    }

    /// The document that [`router`](Self::router) serves.
    ///
    /// `Serialize` gives the same document except that `credential_request_encryption` has no
    /// `jwks`, because the keys are read asynchronously; this is the one to serve. `jwks.keys` are
    /// the public JWKs of [`DecryptionKeySource::keys`](crate::DecryptionKeySource::keys), in its
    /// order, with `use`, `alg` and `kid`. A key without a `kid` is left out.
    ///
    /// # Errors
    ///
    /// Returns the error of the key source.
    pub async fn document(&self) -> Result<serde_json::Value, DecryptionKeyError> {
        let document = self.with_keys().await?;
        Ok(serde_json::to_value(&document).expect("the metadata serializes to JSON"))
    }

    /// The `credential_request_encryption` setting, if any.
    pub fn credential_request_encryption(&self) -> Option<&RequestEncryption> {
        self.credential_request_encryption.as_ref()
    }

    /// The `credential_response_encryption` setting, if any.
    pub fn credential_response_encryption(&self) -> Option<&ResponseEncryption> {
        self.credential_response_encryption.as_ref()
    }
}

/// A 200 response with the JSON `body`, `Content-Type`, `Cache-Control` and
/// `Access-Control-Allow-Origin` of a well-known metadata document.
pub(crate) fn json_response(body: Vec<u8>) -> Response {
    let mut response = Response::new(axum::body::Body::from(body));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(JSON_CONTENT_TYPE),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    response
}

/// A builder of [`CredentialIssuerMetadata`]. Nothing is checked until
/// [`build`](Self::build).
#[derive(Debug, Clone)]
#[must_use]
pub struct CredentialIssuerMetadataBuilder {
    credential_issuer: String,
    authorization_servers: Vec<String>,
    display: Vec<IssuerDisplay>,
    configurations: Vec<(String, CredentialConfiguration)>,
    batch_size: Option<u32>,
    deferred: bool,
    notification: bool,
    request_encryption: Option<RequestEncryption>,
    response_encryption: Option<ResponseEncryption>,
}

impl CredentialIssuerMetadataBuilder {
    /// Appends an authorization server identifier.
    ///
    /// Call it for every authorization server that issues access tokens for this issuer. When it
    /// is never called, `authorization_servers` is left out of the metadata, and a wallet treats
    /// the `credential_issuer` itself as the issuer of the authorization server. So it must be
    /// called whenever the authorization server's issuer differs from the `credential_issuer`.
    pub fn authorization_server(mut self, issuer: impl Into<String>) -> Self {
        self.authorization_servers.push(issuer.into());
        self
    }

    /// Appends a display object of the issuer.
    pub fn display(mut self, display: IssuerDisplay) -> Self {
        self.display.push(display);
        self
    }

    /// Appends a credential configuration under `id`.
    pub fn credential_configuration(
        mut self,
        id: impl Into<String>,
        configuration: CredentialConfiguration,
    ) -> Self {
        self.configurations.push((id.into(), configuration));
        self
    }

    /// Declares batch issuance (OID4VCI 1.0 section 12.2.4): a Credential Request may carry up
    /// to `batch_size` proofs. Must be 2 or more.
    pub fn batch_size(mut self, batch_size: u32) -> Self {
        self.batch_size = Some(batch_size);
        self
    }

    /// Declares the Deferred Credential Endpoint at `{credential_issuer}/deferred_credential`
    /// (OID4VCI 1.0 section 9).
    pub fn deferred_credential_endpoint(mut self) -> Self {
        self.deferred = true;
        self
    }

    /// Declares that Credential Requests can be encrypted (`credential_request_encryption`,
    /// OID4VCI 1.0 section 12.2.4). Call it before
    /// [`credential_response_encryption`](Self::credential_response_encryption).
    pub fn credential_request_encryption(mut self, settings: RequestEncryption) -> Self {
        self.request_encryption = Some(settings);
        self
    }

    /// Declares that Credential Responses can be encrypted (`credential_response_encryption`).
    /// [`build`](Self::build) fails without a
    /// [`credential_request_encryption`](Self::credential_request_encryption).
    pub fn credential_response_encryption(mut self, settings: ResponseEncryption) -> Self {
        self.response_encryption = Some(settings);
        self
    }

    /// Declares the Notification Endpoint at `{credential_issuer}/notification` (OID4VCI 1.0
    /// section 11).
    pub fn notification_endpoint(mut self) -> Self {
        self.notification = true;
        self
    }

    /// Checks everything and returns the metadata, or the first error found: the issuer, the
    /// authorization servers in order, the issuer's display, the presence of a configuration, then
    /// each configuration in order (its id, then its own checks, then its `scope` against the
    /// earlier configurations: two configurations with the same `scope` must have the same format
    /// and `vct` or `doctype`), then the batch size, then the encryption settings (a response
    /// encryption needs a request encryption; the `enc_values` and `alg_values` are not empty).
    ///
    /// # Errors
    ///
    /// Returns a [`MetadataError`] for the first value that breaks a rule.
    pub fn build(self) -> Result<CredentialIssuerMetadata, MetadataError> {
        let issuer = parse_identifier(&self.credential_issuer)
            .ok_or(MetadataError::InvalidCredentialIssuer)?;
        for (i, server) in self.authorization_servers.iter().enumerate() {
            if parse_identifier(server).is_none() {
                return Err(MetadataError::InvalidAuthorizationServer);
            }
            if self.authorization_servers[..i].contains(server) {
                return Err(MetadataError::DuplicateAuthorizationServer);
            }
        }
        check_issuer_displays(&self.display).map_err(MetadataError::InvalidDisplay)?;
        if self.configurations.is_empty() {
            return Err(MetadataError::NoCredentialConfiguration);
        }
        for (i, (id, configuration)) in self.configurations.iter().enumerate() {
            if !is_plain(id) {
                return Err(MetadataError::InvalidConfigurationId);
            }
            if self.configurations[..i]
                .iter()
                .any(|(other, _)| other == id)
            {
                return Err(MetadataError::DuplicateConfigurationId(id.clone()));
            }
            configuration
                .check()
                .map_err(|source| MetadataError::InvalidConfiguration {
                    id: id.clone(),
                    source,
                })?;
            if let Some(scope) = configuration.scope_value()
                && let Some((first, _)) = self.configurations[..i].iter().find(|(_, other)| {
                    other.scope_value() == Some(scope) && !other.same_credential_type(configuration)
                })
            {
                return Err(MetadataError::ScopeForSeveralCredentialTypes {
                    scope: scope.to_owned(),
                    first: first.clone(),
                    second: id.clone(),
                });
            }
        }
        if self.batch_size.is_some_and(|n| n < 2) {
            return Err(MetadataError::InvalidBatchSize);
        }
        if self.response_encryption.is_some() && self.request_encryption.is_none() {
            return Err(MetadataError::ResponseEncryptionWithoutRequestEncryption);
        }
        if self
            .request_encryption
            .as_ref()
            .is_some_and(|e| e.enc_values.is_empty())
            || self
                .response_encryption
                .as_ref()
                .is_some_and(|e| e.enc_values.is_empty())
        {
            return Err(MetadataError::EmptyEncryptionValues("enc_values"));
        }
        if self
            .response_encryption
            .as_ref()
            .is_some_and(|e| e.alg_values.is_empty())
        {
            return Err(MetadataError::EmptyEncryptionValues("alg_values"));
        }
        let has_key_binding = self
            .configurations
            .iter()
            .any(|(_, c)| c.proof_signing_algs().is_some());
        Ok(CredentialIssuerMetadata {
            credential_endpoint: endpoint_url(&issuer, "credential"),
            nonce_endpoint: has_key_binding.then(|| endpoint_url(&issuer, "nonce")),
            deferred_credential_endpoint: self
                .deferred
                .then(|| endpoint_url(&issuer, "deferred_credential")),
            notification_endpoint: self
                .notification
                .then(|| endpoint_url(&issuer, "notification")),
            batch_credential_issuance: self
                .batch_size
                .map(|batch_size| BatchCredentialIssuance { batch_size }),
            credential_issuer: self.credential_issuer,
            authorization_servers: self.authorization_servers,
            display: self.display,
            credential_request_encryption: self.request_encryption,
            credential_response_encryption: self.response_encryption,
            credential_configurations_supported: Configurations(self.configurations),
        })
    }
}

/// `segment` appended to the path of `issuer`.
pub(crate) fn endpoint_url(issuer: &Url, segment: &str) -> Url {
    let mut url = issuer.clone();
    let path = if issuer.path().ends_with('/') {
        format!("{}{segment}", issuer.path())
    } else {
        format!("{}/{segment}", issuer.path())
    };
    url.set_path(&path);
    url
}
