use axum::{
    http::{HeaderValue, header},
    response::Response,
};
use url::{Host, Url};

use crate::AuthScheme;
use crate::error::BearerError;

/// The `realm`, `scope` and `resource_metadata` attributes shared by every challenge of one resource.
#[derive(Debug, Clone, Default)]
pub struct Challenge {
    realm: Option<String>,
    scope: Vec<String>,
    resource_metadata: Option<Url>,
    /// Set by `BearerConfig::with_dpop`.
    #[cfg(feature = "dpop")]
    pub(crate) dpop: crate::DpopMode,
}

/// Why a [`Challenge`] setting was rejected.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChallengeError {
    /// The realm is empty or has a character that needs escaping.
    #[error("realm must be non-empty printable ASCII without '\"' or '\\'")]
    InvalidRealm,
    /// The `resource_metadata` URL is not `https` (nor loopback `http`).
    #[error("resource_metadata must be an https URL (http only for loopback)")]
    InvalidResourceMetadata,
    /// A scope is not an RFC 6749 scope-token.
    #[error("scope must be an RFC 6749 scope-token")]
    InvalidScope,
    /// A scope is given twice.
    #[error("scope must not be repeated")]
    DuplicateScope,
}

impl Challenge {
    /// A challenge without `realm`, `scope` and `resource_metadata`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the `realm` attribute.
    ///
    /// # Errors
    ///
    /// Returns [`ChallengeError::InvalidRealm`] when `realm` is empty or has a character outside
    /// `%x20-21 / %x23-5B / %x5D-7E`.
    pub fn with_realm(mut self, realm: impl Into<String>) -> Result<Self, ChallengeError> {
        let realm = realm.into();
        let valid = !realm.is_empty()
            && realm
                .bytes()
                .all(|b| matches!(b, 0x20..=0x21 | 0x23..=0x5B | 0x5D..=0x7E));
        if !valid {
            return Err(ChallengeError::InvalidRealm);
        }
        self.realm = Some(realm);
        Ok(self)
    }

    /// Sets the `scope` attribute of the 401 responses (`Missing` and `InvalidToken`),
    /// replacing an earlier value. An empty list removes it.
    ///
    /// # Errors
    ///
    /// Returns [`ChallengeError::InvalidScope`] when a scope is not an RFC 6749 scope-token,
    /// and [`ChallengeError::DuplicateScope`] when one is repeated.
    pub fn with_scope<I, S>(mut self, scopes: I) -> Result<Self, ChallengeError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut list: Vec<String> = Vec::new();
        for scope in scopes {
            let scope = scope.into();
            if !is_scope_token(&scope) {
                return Err(ChallengeError::InvalidScope);
            }
            if list.contains(&scope) {
                return Err(ChallengeError::DuplicateScope);
            }
            list.push(scope);
        }
        self.scope = list;
        Ok(self)
    }

    /// The scopes set with [`with_scope`](Self::with_scope), in order.
    pub fn scope(&self) -> &[String] {
        &self.scope
    }

    /// Sets the `resource_metadata` attribute (RFC 9728 §5.1).
    ///
    /// # Errors
    ///
    /// Returns [`ChallengeError::InvalidResourceMetadata`] unless the scheme is `https`, or
    /// `http` with a loopback host (`localhost`, `127.0.0.1`, `[::1]`), or when the serialized
    /// URL contains `\` or `"` (they would break the quoted-string attribute).
    pub fn with_resource_metadata(mut self, url: Url) -> Result<Self, ChallengeError> {
        let ok = is_https_or_loopback_http(&url);
        if !ok || url.as_str().contains(['\\', '"']) {
            return Err(ChallengeError::InvalidResourceMetadata);
        }
        self.resource_metadata = Some(url);
        Ok(self)
    }

    /// The `WWW-Authenticate` value for `error`: the Bearer challenge.
    ///
    /// Attributes are `realm`, `error`, `error_description`, `scope` and `resource_metadata`, in
    /// that order; attributes that are not set or do not apply are left out. `scope` is the list
    /// set with [`with_scope`](Self::with_scope) for a 401 (`Missing`, `InvalidToken`), `required`
    /// for a 403, and absent for a 400.
    ///
    /// This is the only challenge when DPoP is not enabled. Use
    /// [`header_values`](Self::header_values) to get the challenges of the DPoP mode too.
    pub fn header_value(&self, error: &BearerError) -> HeaderValue {
        self.render("Bearer", error, true, false)
    }

    /// Every `WWW-Authenticate` value for `error`, as the DPoP mode of the resource requires.
    ///
    /// Without DPoP (the default, or without the `dpop` feature) this is
    /// [`header_value`](Self::header_value) alone. With `DpopMode::Allowed` there are two, `Bearer`
    /// and `DPoP`; with `DpopMode::Required` only `DPoP`. The `DPoP` challenge ends with
    /// `algs="ES256 RS256"`. `error` and `error_description` are put on the challenge of `scheme`
    /// only (on `DPoP` in `Required` mode whatever `scheme` is), and nowhere for
    /// [`BearerError::Missing`]. `realm`, `scope` and `resource_metadata` are on every challenge.
    pub fn header_values(&self, error: &BearerError, scheme: AuthScheme) -> Vec<HeaderValue> {
        #[cfg(feature = "dpop")]
        {
            use crate::DpopMode;
            let algs = true;
            match self.dpop {
                DpopMode::Disabled => {}
                DpopMode::Allowed => {
                    return vec![
                        self.render("Bearer", error, scheme == AuthScheme::Bearer, false),
                        self.render("DPoP", error, scheme == AuthScheme::Dpop, algs),
                    ];
                }
                DpopMode::Required => {
                    return vec![self.render("DPoP", error, true, algs)];
                }
            }
        }
        let _ = scheme;
        vec![self.header_value(error)]
    }

    /// The whole response: `error.status()`, an empty body, `WWW-Authenticate` (one header per
    /// value of [`header_values`](Self::header_values)) and `Cache-Control: no-store`.
    pub fn response_for(&self, error: &BearerError, scheme: AuthScheme) -> Response {
        let mut response = Response::new(axum::body::Body::empty());
        *response.status_mut() = error.status();
        let headers = response.headers_mut();
        for value in self.header_values(error, scheme) {
            headers.append(header::WWW_AUTHENTICATE, value);
        }
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    }

    /// The whole response with the Bearer challenge: `error.status()`, an empty body,
    /// `WWW-Authenticate` and `Cache-Control: no-store`.
    pub fn response(&self, error: &BearerError) -> Response {
        let mut response = Response::new(axum::body::Body::empty());
        *response.status_mut() = error.status();
        let headers = response.headers_mut();
        headers.insert(header::WWW_AUTHENTICATE, self.header_value(error));
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    }

    /// One challenge. `error` shapes `scope`; `with_error` puts `error` and `error_description`
    /// on it; `algs` adds the `DPoP` `algs` attribute.
    fn render(
        &self,
        scheme: &str,
        error: &BearerError,
        with_error: bool,
        algs: bool,
    ) -> HeaderValue {
        let mut attrs: Vec<String> = Vec::new();
        if let Some(realm) = &self.realm {
            attrs.push(format!("realm=\"{realm}\""));
        }
        if with_error {
            if let Some(code) = error.code() {
                attrs.push(format!("error=\"{code}\""));
            }
            if let Some(description) = error.description() {
                attrs.push(format!("error_description=\"{description}\""));
            }
        }
        // The scheme that did not fail is challenged as if no credential had come.
        let error = if with_error {
            error
        } else {
            &BearerError::Missing
        };
        match error {
            BearerError::Missing
            | BearerError::InvalidToken
            | BearerError::InvalidDpopProof
            | BearerError::UseDpopNonce => {
                if !self.scope.is_empty() {
                    attrs.push(format!("scope=\"{}\"", self.scope.join(" ")));
                }
            }
            BearerError::InsufficientScope { required } => {
                let mut scopes: Vec<&str> = Vec::new();
                for scope in required {
                    if is_scope_token(scope) && !scopes.contains(&scope.as_str()) {
                        scopes.push(scope);
                    }
                }
                if !scopes.is_empty() {
                    attrs.push(format!("scope=\"{}\"", scopes.join(" ")));
                }
            }
            BearerError::InvalidRequest(_) => {}
        }
        if let Some(url) = &self.resource_metadata {
            attrs.push(format!("resource_metadata=\"{}\"", url.as_str()));
        }
        #[cfg(feature = "dpop")]
        if algs {
            let names: Vec<&str> = komainu_jose::dpop::DPOP_ALGORITHMS
                .iter()
                .map(|a| a.as_str())
                .collect();
            attrs.push(format!("algs=\"{}\"", names.join(" ")));
        }
        #[cfg(not(feature = "dpop"))]
        let _ = algs;
        let value = if attrs.is_empty() {
            scheme.to_owned()
        } else {
            format!("{scheme} {}", attrs.join(", "))
        };
        HeaderValue::from_str(&value).expect("all parts are printable ASCII")
    }
}

/// Why `origin` is not acceptable as the origin clients see, `None` when it is.
#[cfg(any(feature = "dpop", feature = "http-signatures"))]
pub(crate) fn origin_problem(origin: &Url) -> Option<&'static str> {
    if !is_https_or_loopback_http(origin) {
        Some("must be https (http only for loopback)")
    } else if origin.path() != "/" {
        Some("must not have a path")
    } else if origin.query().is_some() || origin.fragment().is_some() {
        Some("must not have a query or a fragment")
    } else if !origin.username().is_empty() || origin.password().is_some() {
        Some("must not have user information")
    } else {
        None
    }
}

/// `https`, or `http` with a loopback host (`localhost`, `127.0.0.1`, `[::1]`).
pub(crate) fn is_https_or_loopback_http(url: &Url) -> bool {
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

/// RFC 6749 §3.3: `1*( %x21 / %x23-5B / %x5D-7E )`.
pub(crate) fn is_scope_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| matches!(b, 0x21 | 0x23..=0x5B | 0x5D..=0x7E))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::InvalidRequestReason;

    fn value(c: &Challenge, e: &BearerError) -> String {
        c.header_value(e).to_str().unwrap().to_owned()
    }

    fn scope_err(scopes: &[&str]) -> BearerError {
        BearerError::InsufficientScope {
            required: scopes.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    #[test]
    fn missing_without_attributes_is_bare_bearer() {
        assert_eq!(value(&Challenge::new(), &BearerError::Missing), "Bearer");
    }

    #[test]
    fn missing_with_realm_and_metadata_has_no_error() {
        let c = Challenge::new()
            .with_realm("api")
            .unwrap()
            .with_resource_metadata(Url::parse("https://api.example/m").unwrap())
            .unwrap();
        assert_eq!(
            value(&c, &BearerError::Missing),
            "Bearer realm=\"api\", resource_metadata=\"https://api.example/m\""
        );
    }

    #[test]
    fn full_example_of_the_design() {
        let c = Challenge::new()
            .with_realm("api")
            .unwrap()
            .with_resource_metadata(
                Url::parse("https://api.example/.well-known/oauth-protected-resource").unwrap(),
            )
            .unwrap();
        assert_eq!(
            value(&c, &scope_err(&["read", "write"])),
            "Bearer realm=\"api\", error=\"insufficient_scope\", error_description=\"The access token does not have the required scope.\", scope=\"read write\", resource_metadata=\"https://api.example/.well-known/oauth-protected-resource\""
        );
    }

    #[test]
    fn scope_dedupe_and_filtering() {
        let c = Challenge::new();
        let scope = |s: &[&str]| value(&c, &scope_err(s));
        assert!(scope(&["write", "write"]).ends_with("scope=\"write\""));
        assert!(scope(&["read", ""]).ends_with("scope=\"read\""));
        assert!(scope(&["a b", "c"]).ends_with("scope=\"c\""));
        assert!(!scope(&[""]).contains("scope="));
        assert!(!scope(&[]).contains("scope="));
    }

    #[test]
    fn scope_on_401_only() {
        let c = Challenge::new().with_scope(["read", "write"]).unwrap();
        assert_eq!(c.scope(), ["read", "write"]);
        assert!(Challenge::new().scope().is_empty());
        assert_eq!(
            value(&c, &BearerError::Missing),
            "Bearer scope=\"read write\""
        );
        let full = c
            .clone()
            .with_realm("api")
            .unwrap()
            .with_resource_metadata(Url::parse("https://api.example/m").unwrap())
            .unwrap();
        assert_eq!(
            value(&full, &BearerError::Missing),
            "Bearer realm=\"api\", scope=\"read write\", resource_metadata=\"https://api.example/m\""
        );
        assert_eq!(
            value(&c, &BearerError::InvalidToken),
            "Bearer error=\"invalid_token\", error_description=\"The access token is invalid, expired, revoked, or not for this resource.\", scope=\"read write\""
        );
        let bad = BearerError::InvalidRequest(InvalidRequestReason::MalformedHeader);
        assert!(!value(&c, &bad).contains("scope="));
        assert_eq!(
            value(&c, &scope_err(&["admin"])),
            "Bearer error=\"insufficient_scope\", error_description=\"The access token does not have the required scope.\", scope=\"admin\""
        );
    }

    #[test]
    fn scope_replace_and_clear() {
        let c = Challenge::new().with_scope(["a"]).unwrap();
        let cleared = c.clone().with_scope(Vec::<String>::new()).unwrap();
        assert!(cleared.scope().is_empty());
        assert_eq!(value(&cleared, &BearerError::Missing), "Bearer");
        let c = Challenge::new()
            .with_scope(["b"])
            .unwrap()
            .with_scope(["c"])
            .unwrap();
        assert_eq!(c.scope(), ["c"]);
    }

    #[test]
    fn scope_validation() {
        for bad in ["", "a b", "a\"b", "a\\b", "é"] {
            assert_eq!(
                Challenge::new().with_scope([bad]).unwrap_err(),
                ChallengeError::InvalidScope,
                "{bad:?}"
            );
        }
        assert_eq!(
            Challenge::new().with_scope(["a", "a"]).unwrap_err(),
            ChallengeError::DuplicateScope
        );
        assert_eq!(
            Challenge::new().with_scope(["a b", "x", "x"]).unwrap_err(),
            ChallengeError::InvalidScope
        );
    }

    #[test]
    fn invalid_request_has_error_and_description() {
        let e = BearerError::InvalidRequest(InvalidRequestReason::MalformedHeader);
        assert_eq!(
            value(&Challenge::new(), &e),
            "Bearer error=\"invalid_request\", error_description=\"The Authorization header is not a valid Bearer credential.\""
        );
    }

    #[tokio::test]
    async fn response_has_status_headers_and_empty_body() {
        let c = Challenge::new();
        for e in [
            BearerError::Missing,
            BearerError::InvalidToken,
            BearerError::InvalidRequest(InvalidRequestReason::MultipleMethods),
            scope_err(&["a"]),
        ] {
            let r = c.response(&e);
            assert_eq!(r.status(), e.status());
            assert_eq!(r.headers()[header::WWW_AUTHENTICATE], c.header_value(&e));
            assert_eq!(r.headers()[header::CACHE_CONTROL], "no-store");
            let body = axum::body::to_bytes(r.into_body(), 1024).await.unwrap();
            assert!(body.is_empty());
        }
    }

    #[test]
    fn realm_validation() {
        assert!(Challenge::new().with_realm("my realm!").is_ok());
        for bad in ["", "a\"b", "a\\b", "a\nb", "é"] {
            assert_eq!(
                Challenge::new().with_realm(bad).unwrap_err(),
                ChallengeError::InvalidRealm,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn resource_metadata_validation() {
        let try_url = |u: &str| Challenge::new().with_resource_metadata(Url::parse(u).unwrap());
        for ok in [
            "https://api.example/m",
            "http://localhost:3000/m",
            "http://127.0.0.1/m",
            "http://[::1]:8080/m",
        ] {
            assert!(try_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://api.example/m",
            "ftp://localhost/m",
            "http://127.0.0.2/m",
        ] {
            assert_eq!(
                try_url(bad).unwrap_err(),
                ChallengeError::InvalidResourceMetadata,
                "{bad}"
            );
        }
    }
}
