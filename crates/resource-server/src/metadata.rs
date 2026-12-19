//! RFC 9728 protected resource metadata.

use std::sync::Arc;

use axum::{
    Router,
    http::{HeaderValue, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::{Serialize, Serializer};
use url::Url;

use crate::challenge::{is_https_or_loopback_http, is_scope_token};

const WELL_KNOWN_PREFIX: &str = "/.well-known/oauth-protected-resource";
const JSON_CONTENT_TYPE: &str = "application/json;charset=UTF-8";

/// RFC 9728 protected resource metadata of one resource.
///
/// `resource` and `authorization_servers` keep the strings exactly as given, so they can be
/// compared byte for byte with a token's audience and an authorization server's `issuer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtectedResourceMetadata {
    resource: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    authorization_servers: Vec<String>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_url"
    )]
    jwks_uri: Option<Url>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    scopes_supported: Vec<String>,
    bearer_methods_supported: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource_name: Option<String>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_url"
    )]
    resource_documentation: Option<Url>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_url"
    )]
    resource_policy_uri: Option<Url>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_url"
    )]
    resource_tos_uri: Option<Url>,
    #[cfg(feature = "dpop")]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    dpop_signing_alg_values_supported: Vec<&'static str>,
    #[cfg(feature = "dpop")]
    #[serde(skip_serializing_if = "is_false")]
    dpop_bound_access_tokens_required: bool,
    #[cfg(feature = "mtls")]
    #[serde(skip_serializing_if = "is_false")]
    tls_client_certificate_bound_access_tokens: bool,
}

#[cfg(any(feature = "dpop", feature = "mtls"))]
fn is_false(value: &bool) -> bool {
    !*value
}

fn serialize_url<S: Serializer>(url: &Option<Url>, s: S) -> Result<S::Ok, S::Error> {
    match url {
        Some(url) => s.serialize_str(url.as_str()),
        None => s.serialize_none(),
    }
}

/// Why a [`ProtectedResourceMetadata`] value was rejected.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProtectedResourceMetadataError {
    /// The resource identifier is not acceptable.
    #[error(
        "resource must be an https URL (http only for loopback) in canonical form, without query, fragment, userinfo or path segments starting with ':' or '*'"
    )]
    InvalidResource,
    /// An authorization server identifier is not acceptable.
    #[error(
        "authorization server must be an https URL (http only for loopback) in canonical form, without query, fragment, userinfo or path segments starting with ':' or '*'"
    )]
    InvalidAuthorizationServer,
    /// The same authorization server was added twice.
    #[error("authorization server is listed twice")]
    DuplicateAuthorizationServer,
    /// A scope is not an RFC 6749 scope-token.
    #[error("scope must be a non-empty scope-token")]
    InvalidScope,
    /// The same scope is listed twice.
    #[error("scope is listed twice")]
    DuplicateScope,
    /// The `resource_name` is empty or has a control character.
    #[error("resource_name must be non-empty and have no control characters")]
    InvalidResourceName,
    /// A documentation, policy or terms of service URL is not `http` or `https`.
    #[error("documentation, policy and terms of service URLs must be http or https")]
    InvalidDocumentUrl,
    /// `jwks_uri` is not acceptable.
    #[error("jwks_uri must be an https URL (http only for loopback) without fragment or userinfo")]
    InvalidJwksUri,
}

/// Parses `s` when it is a valid identifier URL: canonical form, `https` (or loopback `http`),
/// no query, fragment or userinfo, and no path segment axum would read as a parameter.
fn parse_identifier(s: &str) -> Option<Url> {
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

fn check_document_url(url: &Url) -> Result<(), ProtectedResourceMetadataError> {
    if matches!(url.scheme(), "http" | "https") {
        Ok(())
    } else {
        Err(ProtectedResourceMetadataError::InvalidDocumentUrl)
    }
}

impl ProtectedResourceMetadata {
    /// A metadata document for `resource`, with `bearer_methods_supported` set to `["header"]`
    /// and every other member empty.
    ///
    /// `resource` is kept exactly as given (a trailing `/` is neither added nor removed).
    ///
    /// # Errors
    ///
    /// Returns [`ProtectedResourceMetadataError::InvalidResource`] unless `resource` is an `https`
    /// URL (`http` only for `localhost`, `127.0.0.1` and `[::1]`) in canonical form, without
    /// query, fragment, userinfo, or path segments starting with `:` or `*`.
    pub fn new(resource: &str) -> Result<Self, ProtectedResourceMetadataError> {
        parse_identifier(resource).ok_or(ProtectedResourceMetadataError::InvalidResource)?;
        Ok(Self {
            resource: resource.to_owned(),
            authorization_servers: Vec::new(),
            jwks_uri: None,
            scopes_supported: Vec::new(),
            bearer_methods_supported: vec!["header"],
            resource_name: None,
            resource_documentation: None,
            resource_policy_uri: None,
            resource_tos_uri: None,
            #[cfg(feature = "dpop")]
            dpop_signing_alg_values_supported: Vec::new(),
            #[cfg(feature = "dpop")]
            dpop_bound_access_tokens_required: false,
            #[cfg(feature = "mtls")]
            tls_client_certificate_bound_access_tokens: false,
        })
    }

    /// Appends an authorization server issuer identifier, kept exactly as given.
    ///
    /// # Errors
    ///
    /// Returns [`ProtectedResourceMetadataError::InvalidAuthorizationServer`] when `issuer` breaks
    /// the rules of [`new`](Self::new), and
    /// [`ProtectedResourceMetadataError::DuplicateAuthorizationServer`] when the same string is
    /// already listed.
    pub fn with_authorization_server(
        mut self,
        issuer: &str,
    ) -> Result<Self, ProtectedResourceMetadataError> {
        parse_identifier(issuer)
            .ok_or(ProtectedResourceMetadataError::InvalidAuthorizationServer)?;
        if self.authorization_servers.iter().any(|s| s == issuer) {
            return Err(ProtectedResourceMetadataError::DuplicateAuthorizationServer);
        }
        self.authorization_servers.push(issuer.to_owned());
        Ok(self)
    }

    /// Sets `jwks_uri` (RFC 9728 §2): the JWK Set of the keys the resource server signs
    /// responses with, replacing an earlier value.
    ///
    /// The value is kept as a parsed [`Url`], so it is normalized (`https://api.example` is
    /// served as `https://api.example/`).
    ///
    /// # Errors
    ///
    /// Returns [`ProtectedResourceMetadataError::InvalidJwksUri`] unless `url` is an `https` URL
    /// (`http` only for loopback) without a fragment or user information. A query is allowed.
    pub fn with_jwks_uri(mut self, url: &str) -> Result<Self, ProtectedResourceMetadataError> {
        let parsed = Url::parse(url).map_err(|_| ProtectedResourceMetadataError::InvalidJwksUri)?;
        if !is_https_or_loopback_http(&parsed)
            || parsed.fragment().is_some()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(ProtectedResourceMetadataError::InvalidJwksUri);
        }
        self.jwks_uri = Some(parsed);
        Ok(self)
    }

    /// Replaces `scopes_supported`. An empty list leaves the member out.
    ///
    /// # Errors
    ///
    /// Returns [`ProtectedResourceMetadataError::InvalidScope`] when a scope is not an RFC 6749
    /// scope-token, and [`ProtectedResourceMetadataError::DuplicateScope`] when one is repeated.
    pub fn with_scopes_supported<I, S>(
        mut self,
        scopes: I,
    ) -> Result<Self, ProtectedResourceMetadataError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut list: Vec<String> = Vec::new();
        for scope in scopes {
            let scope = scope.into();
            if !is_scope_token(&scope) {
                return Err(ProtectedResourceMetadataError::InvalidScope);
            }
            if list.contains(&scope) {
                return Err(ProtectedResourceMetadataError::DuplicateScope);
            }
            list.push(scope);
        }
        self.scopes_supported = list;
        Ok(self)
    }

    /// Sets `resource_name`, replacing an earlier value.
    ///
    /// # Errors
    ///
    /// Returns [`ProtectedResourceMetadataError::InvalidResourceName`] when `name` is empty or has
    /// a control character.
    pub fn with_resource_name(
        mut self,
        name: impl Into<String>,
    ) -> Result<Self, ProtectedResourceMetadataError> {
        let name = name.into();
        if name.is_empty() || name.chars().any(char::is_control) {
            return Err(ProtectedResourceMetadataError::InvalidResourceName);
        }
        self.resource_name = Some(name);
        Ok(self)
    }

    /// Sets `resource_documentation`, replacing an earlier value.
    ///
    /// # Errors
    ///
    /// Returns [`ProtectedResourceMetadataError::InvalidDocumentUrl`] unless the scheme is `http`
    /// or `https`.
    pub fn with_resource_documentation(
        mut self,
        url: Url,
    ) -> Result<Self, ProtectedResourceMetadataError> {
        check_document_url(&url)?;
        self.resource_documentation = Some(url);
        Ok(self)
    }

    /// Sets `resource_policy_uri`, replacing an earlier value.
    ///
    /// # Errors
    ///
    /// Returns [`ProtectedResourceMetadataError::InvalidDocumentUrl`] unless the scheme is `http`
    /// or `https`.
    pub fn with_resource_policy_uri(
        mut self,
        url: Url,
    ) -> Result<Self, ProtectedResourceMetadataError> {
        check_document_url(&url)?;
        self.resource_policy_uri = Some(url);
        Ok(self)
    }

    /// Sets `resource_tos_uri`, replacing an earlier value.
    ///
    /// # Errors
    ///
    /// Returns [`ProtectedResourceMetadataError::InvalidDocumentUrl`] unless the scheme is `http`
    /// or `https`.
    pub fn with_resource_tos_uri(
        mut self,
        url: Url,
    ) -> Result<Self, ProtectedResourceMetadataError> {
        check_document_url(&url)?;
        self.resource_tos_uri = Some(url);
        Ok(self)
    }

    /// The resource identifier, exactly as given to [`new`](Self::new).
    pub fn resource(&self) -> &str {
        &self.resource
    }

    /// The authorization server issuer identifiers, in the order they were added.
    pub fn authorization_servers(&self) -> &[String] {
        &self.authorization_servers
    }

    /// The `jwks_uri`, if set.
    pub fn jwks_uri(&self) -> Option<&Url> {
        self.jwks_uri.as_ref()
    }

    /// The supported scopes.
    pub fn scopes_supported(&self) -> &[String] {
        &self.scopes_supported
    }

    /// Keeps `bearer_methods_supported` in step with the form body setting of a
    /// [`BearerConfig`](crate::BearerConfig).
    pub(crate) fn set_form_body_method(&mut self, allow: bool) {
        self.bearer_methods_supported = if allow {
            vec!["header", "body"]
        } else {
            vec!["header"]
        };
    }

    /// Keeps the DPoP members in step with the mode of a [`BearerConfig`](crate::BearerConfig).
    #[cfg(feature = "dpop")]
    pub(crate) fn set_dpop(&mut self, mode: crate::DpopMode) {
        use crate::DpopMode;
        self.dpop_signing_alg_values_supported = if mode == DpopMode::Disabled {
            Vec::new()
        } else {
            komainu_jose::dpop::DPOP_ALGORITHMS
                .iter()
                .map(|a| a.as_str())
                .collect()
        };
        self.dpop_bound_access_tokens_required = mode == DpopMode::Required;
    }

    /// Keeps `tls_client_certificate_bound_access_tokens` in step with
    /// [`BearerConfig::with_mtls`](crate::BearerConfig::with_mtls).
    #[cfg(feature = "mtls")]
    pub(crate) fn set_mtls(&mut self, on: bool) {
        self.tls_client_certificate_bound_access_tokens = on;
    }

    /// `tls_client_certificate_bound_access_tokens` (RFC 8705 §3.3): true when
    /// [`BearerConfig::with_mtls`](crate::BearerConfig::with_mtls) is set, and then the
    /// member is serialized. Otherwise it is false and left out.
    #[cfg(feature = "mtls")]
    #[cfg_attr(docsrs, doc(cfg(feature = "mtls")))]
    pub fn tls_client_certificate_bound_access_tokens(&self) -> bool {
        self.tls_client_certificate_bound_access_tokens
    }

    /// `dpop_signing_alg_values_supported`: empty unless DPoP is enabled with
    /// [`BearerConfig::with_dpop`](crate::BearerConfig::with_dpop).
    #[cfg(feature = "dpop")]
    #[cfg_attr(docsrs, doc(cfg(feature = "dpop")))]
    pub fn dpop_signing_alg_values_supported(&self) -> &[&'static str] {
        &self.dpop_signing_alg_values_supported
    }

    /// `dpop_bound_access_tokens_required`: true when DPoP is `Required`.
    #[cfg(feature = "dpop")]
    #[cfg_attr(docsrs, doc(cfg(feature = "dpop")))]
    pub fn dpop_bound_access_tokens_required(&self) -> bool {
        self.dpop_bound_access_tokens_required
    }

    /// `"header"`, then `"body"` when the form body is allowed.
    pub fn bearer_methods_supported(&self) -> &[&'static str] {
        &self.bearer_methods_supported
    }

    /// The human-readable resource name.
    pub fn resource_name(&self) -> Option<&str> {
        self.resource_name.as_deref()
    }

    /// The documentation URL.
    pub fn resource_documentation(&self) -> Option<&Url> {
        self.resource_documentation.as_ref()
    }

    /// The policy URL.
    pub fn resource_policy_uri(&self) -> Option<&Url> {
        self.resource_policy_uri.as_ref()
    }

    /// The terms of service URL.
    pub fn resource_tos_uri(&self) -> Option<&Url> {
        self.resource_tos_uri.as_ref()
    }

    /// The path of the well-known document (RFC 9728 §3.1), for example
    /// `/.well-known/oauth-protected-resource/mcp`.
    pub fn well_known_path(&self) -> String {
        let path = self.parsed_resource().path().to_owned();
        if path == "/" {
            WELL_KNOWN_PREFIX.to_owned()
        } else {
            format!("{WELL_KNOWN_PREFIX}{path}")
        }
    }

    /// The URL of the well-known document, for example
    /// `https://api.example/.well-known/oauth-protected-resource/mcp`.
    pub fn well_known_url(&self) -> Url {
        let mut url = self.parsed_resource();
        url.set_path(&self.well_known_path());
        url
    }

    /// A router that answers `GET` at [`well_known_path`](Self::well_known_path) only.
    ///
    /// Merge it at the root of the app, outside the `BearerLayer`.
    pub fn router<S>(&self) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        let metadata = Arc::new(self.clone());
        Router::new().route(
            &self.well_known_path(),
            get(move || {
                let metadata = Arc::clone(&metadata);
                async move { metadata.response() }
            }),
        )
    }

    fn parsed_resource(&self) -> Url {
        Url::parse(&self.resource).expect("validated by `new`")
    }

    fn response(&self) -> Response {
        let body = serde_json::to_vec(self).expect("strings and lists of strings serialize");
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
}

/// The 200 response of the metadata document: the JSON body, `Content-Type`, `Cache-Control` and
/// `Access-Control-Allow-Origin`.
impl IntoResponse for ProtectedResourceMetadata {
    fn into_response(self) -> Response {
        self.response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{Method, Request, StatusCode},
    };
    use tower::ServiceExt;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn accepts_and_rejects_resources() {
        for ok in [
            "https://api.example",
            "https://api.example/",
            "https://api.example/mcp",
            "https://api.example/mcp/",
            "https://api.example:8443/a/b",
            "http://localhost:3000/api",
            "http://127.0.0.1/api",
            "http://[::1]:8080",
            "https://api.example/a:b",
        ] {
            let m = ProtectedResourceMetadata::new(ok).unwrap_or_else(|_| panic!("{ok}"));
            assert_eq!(m.resource(), ok);
        }
        let json =
            serde_json::to_string(&ProtectedResourceMetadata::new("https://api.example").unwrap())
                .unwrap();
        assert!(
            json.contains(r#""resource":"https://api.example""#),
            "{json}"
        );
        for bad in [
            "http://api.example/mcp",
            "ftp://api.example",
            "https://api.example/mcp?x=1",
            "https://api.example/mcp?",
            "https://api.example/mcp#f",
            "https://api.example/mcp#",
            "https://API.example/mcp",
            "https://api.example/a/../b",
            "https://api.example/a b",
            "https://user@api.example/mcp",
            "https://user:pw@api.example/mcp",
            "https://api.example/:v1",
            "https://api.example/a/*x",
            "not a url",
            "",
        ] {
            assert_eq!(
                ProtectedResourceMetadata::new(bad).unwrap_err(),
                ProtectedResourceMetadataError::InvalidResource,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn well_known_path_and_url() {
        for (resource, path, url) in [
            (
                "https://api.example/mcp",
                "/.well-known/oauth-protected-resource/mcp",
                "https://api.example/.well-known/oauth-protected-resource/mcp",
            ),
            (
                "https://api.example",
                "/.well-known/oauth-protected-resource",
                "https://api.example/.well-known/oauth-protected-resource",
            ),
            (
                "https://api.example/",
                "/.well-known/oauth-protected-resource",
                "https://api.example/.well-known/oauth-protected-resource",
            ),
            (
                "http://127.0.0.1:3000/api/",
                "/.well-known/oauth-protected-resource/api/",
                "http://127.0.0.1:3000/.well-known/oauth-protected-resource/api/",
            ),
            (
                "https://api.example/%E3%81%82",
                "/.well-known/oauth-protected-resource/%E3%81%82",
                "https://api.example/.well-known/oauth-protected-resource/%E3%81%82",
            ),
        ] {
            let m = ProtectedResourceMetadata::new(resource).unwrap();
            assert_eq!(m.well_known_path(), path);
            assert_eq!(m.well_known_url().as_str(), url);
        }
    }

    #[test]
    fn authorization_servers() {
        let m = ProtectedResourceMetadata::new("https://api.example").unwrap();
        for bad in ["https://u@auth.example", "http://auth.example"] {
            assert_eq!(
                m.clone().with_authorization_server(bad).unwrap_err(),
                ProtectedResourceMetadataError::InvalidAuthorizationServer,
                "{bad}"
            );
        }
        let one = m.with_authorization_server("https://auth.example").unwrap();
        assert_eq!(
            one.clone()
                .with_authorization_server("https://auth.example")
                .unwrap_err(),
            ProtectedResourceMetadataError::DuplicateAuthorizationServer
        );
        let both = one
            .with_authorization_server("https://auth.example/")
            .unwrap();
        assert_eq!(
            both.authorization_servers(),
            ["https://auth.example", "https://auth.example/"]
        );
    }

    #[test]
    fn scopes() {
        let m = ProtectedResourceMetadata::new("https://api.example").unwrap();
        let m2 = m.clone().with_scopes_supported(["read", "write"]).unwrap();
        assert_eq!(m2.scopes_supported(), ["read", "write"]);
        assert_eq!(
            m.clone()
                .with_scopes_supported(["read", "read"])
                .unwrap_err(),
            ProtectedResourceMetadataError::DuplicateScope
        );
        for bad in ["", "a b", "a\"b"] {
            assert_eq!(
                m.clone().with_scopes_supported([bad]).unwrap_err(),
                ProtectedResourceMetadataError::InvalidScope,
                "{bad:?}"
            );
        }
        let empty = m2.with_scopes_supported(Vec::<String>::new()).unwrap();
        assert!(empty.scopes_supported().is_empty());
    }

    #[test]
    fn human_readable_members() {
        let m = ProtectedResourceMetadata::new("https://api.example").unwrap();
        for bad in ["", "a\nb"] {
            assert_eq!(
                m.clone().with_resource_name(bad).unwrap_err(),
                ProtectedResourceMetadataError::InvalidResourceName
            );
        }
        let bad = u("mailto:x@example.com");
        assert_eq!(
            m.clone()
                .with_resource_documentation(bad.clone())
                .unwrap_err(),
            ProtectedResourceMetadataError::InvalidDocumentUrl
        );
        assert_eq!(
            m.clone().with_resource_policy_uri(bad.clone()).unwrap_err(),
            ProtectedResourceMetadataError::InvalidDocumentUrl
        );
        assert_eq!(
            m.clone().with_resource_tos_uri(bad).unwrap_err(),
            ProtectedResourceMetadataError::InvalidDocumentUrl
        );
        let m = m
            .with_resource_name("a")
            .unwrap()
            .with_resource_name("b")
            .unwrap();
        assert_eq!(m.resource_name(), Some("b"));
    }

    fn full() -> ProtectedResourceMetadata {
        ProtectedResourceMetadata::new("https://api.example/mcp")
            .unwrap()
            .with_authorization_server("https://auth.example")
            .unwrap()
            .with_scopes_supported(["mcp:read", "mcp:write"])
            .unwrap()
            .with_resource_name("Example MCP server")
            .unwrap()
            .with_resource_documentation(u("https://api.example/docs"))
            .unwrap()
            .with_resource_policy_uri(u("https://api.example/policy"))
            .unwrap()
            .with_resource_tos_uri(u("https://api.example/tos"))
            .unwrap()
    }

    const FULL_JSON: &str = r#"{"resource":"https://api.example/mcp","authorization_servers":["https://auth.example"],"scopes_supported":["mcp:read","mcp:write"],"bearer_methods_supported":["header"],"resource_name":"Example MCP server","resource_documentation":"https://api.example/docs","resource_policy_uri":"https://api.example/policy","resource_tos_uri":"https://api.example/tos"}"#;

    #[test]
    fn json_matches_the_design() {
        assert_eq!(serde_json::to_string(&full()).unwrap(), FULL_JSON);
        let minimal = ProtectedResourceMetadata::new("https://api.example/mcp").unwrap();
        assert_eq!(
            serde_json::to_string(&minimal).unwrap(),
            r#"{"resource":"https://api.example/mcp","bearer_methods_supported":["header"]}"#
        );
    }

    async fn call(router: &Router, method: Method, path: &str) -> Response {
        router
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    fn check_headers(r: &Response) {
        let h = r.headers();
        assert_eq!(h[header::CONTENT_TYPE], "application/json;charset=UTF-8");
        assert_eq!(h[header::CACHE_CONTROL], "public, max-age=3600");
        assert_eq!(h[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
    }

    #[tokio::test]
    async fn router_serves_get_and_head_only() {
        let router: Router = full().router();
        let path = "/.well-known/oauth-protected-resource/mcp";

        let r = call(&router, Method::GET, path).await;
        assert_eq!(r.status(), StatusCode::OK);
        check_headers(&r);
        let body = axum::body::to_bytes(r.into_body(), 4096).await.unwrap();
        assert_eq!(body, FULL_JSON.as_bytes());

        let r = call(&router, Method::HEAD, path).await;
        assert_eq!(r.status(), StatusCode::OK);
        check_headers(&r);
        assert!(
            axum::body::to_bytes(r.into_body(), 4096)
                .await
                .unwrap()
                .is_empty()
        );

        let r = call(&router, Method::POST, path).await;
        assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);

        let r = call(
            &router,
            Method::GET,
            "/.well-known/oauth-protected-resource",
        )
        .await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn router_matches_percent_encoding_byte_for_byte() {
        let m = ProtectedResourceMetadata::new("https://api.example/%E3%81%82").unwrap();
        let router: Router = m.router();
        let base = "/.well-known/oauth-protected-resource";
        let r = call(&router, Method::GET, &format!("{base}/%E3%81%82")).await;
        assert_eq!(r.status(), StatusCode::OK);
        let r = call(&router, Method::GET, &format!("{base}/%e3%81%82")).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }
}
