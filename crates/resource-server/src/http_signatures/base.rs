//! The signature base (RFC 9421 §2.5).

use std::fmt;

use axum::http::{HeaderMap, Method, StatusCode, Uri};
use sfv::{InnerList, ListEntry};

use super::component::{ComponentId, serialize_entry};
use super::error::SignatureError;
use super::fields::field_value;

/// The parts of a request that a signature base can cover.
#[derive(Clone)]
pub struct RequestView<'a> {
    method: &'a Method,
    target_uri: &'a str,
    uri: Uri,
    headers: &'a HeaderMap,
}

/// Shows the method, the target URI and the header names only (no header values).
impl fmt::Debug for RequestView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestView")
            .field("method", &self.method)
            .field("target_uri", &self.target_uri)
            .field("headers", &self.headers.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl<'a> RequestView<'a> {
    /// `target_uri` is the absolute `http` or `https` URI the client sent the request to
    /// (RFC 9110 §7.1), kept as given (not normalized).
    ///
    /// # Errors
    /// `SignatureError::Malformed("target uri")` unless `target_uri` parses as an absolute
    /// `http::Uri` with the scheme `http` or `https` and an authority, or when it has a
    /// fragment (`#`) or user information (`@` in the authority).
    pub fn new(
        method: &'a Method,
        target_uri: &'a str,
        headers: &'a HeaderMap,
    ) -> Result<Self, SignatureError> {
        let uri: Uri = target_uri
            .parse()
            .map_err(|_| SignatureError::Malformed("target uri"))?;
        let scheme_ok = matches!(uri.scheme_str(), Some("http" | "https"));
        let has_userinfo = uri.authority().is_some_and(|a| a.as_str().contains('@'));
        if !scheme_ok || uri.authority().is_none() || has_userinfo || target_uri.contains('#') {
            return Err(SignatureError::Malformed("target uri"));
        }
        Ok(Self {
            method,
            target_uri,
            uri,
            headers,
        })
    }

    pub(crate) fn headers(&self) -> &'a HeaderMap {
        self.headers
    }

    fn scheme(&self) -> String {
        self.uri
            .scheme_str()
            .unwrap_or_default()
            .to_ascii_lowercase()
    }

    fn authority(&self) -> String {
        let default_port = if self.scheme() == "https" { 443 } else { 80 };
        let Some(authority) = self.uri.authority() else {
            return String::new();
        };
        let host = authority.host().to_ascii_lowercase();
        match authority.port_u16() {
            Some(port) if port != default_port => format!("{host}:{port}"),
            _ => host,
        }
    }

    fn path(&self) -> &str {
        match self.uri.path() {
            "" => "/",
            path => path,
        }
    }

    fn query(&self) -> Option<&str> {
        self.uri.query()
    }

    /// The value of a derived component of a request, `None` for any other name.
    fn derived(&self, name: &str) -> Option<String> {
        Some(match name {
            "@method" => self.method.as_str().to_owned(),
            "@target-uri" => self.target_uri.to_owned(),
            "@authority" => self.authority(),
            "@scheme" => self.scheme(),
            "@request-target" => match self.query() {
                Some(query) => format!("{}?{query}", self.path()),
                None => self.path().to_owned(),
            },
            "@path" => self.path().to_owned(),
            "@query" => format!("?{}", self.query().unwrap_or_default()),
            _ => return None,
        })
    }
}

/// What a signature base is built from.
pub(crate) enum MessageView<'a> {
    Request(RequestView<'a>),
    /// `request` is needed only for components with `req`.
    Response {
        status: StatusCode,
        headers: &'a HeaderMap,
        request: Option<RequestView<'a>>,
    },
}

/// Why a signature base could not be built. Mapped to `SignatureError` by the verifier and to
/// `SigningError` by the signers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BaseError {
    /// → `SignatureError::UnsupportedComponent` / `SigningError::Signing`
    Unsupported(String),
    /// → `SignatureError::ComponentNotFound` / `SigningError::ComponentNotFound`
    NotFound(String),
    /// → `SignatureError::Malformed` / `SigningError::Malformed`
    Malformed(&'static str),
}

impl From<BaseError> for SignatureError {
    fn from(error: BaseError) -> Self {
        match error {
            BaseError::Unsupported(id) => Self::UnsupportedComponent(id),
            BaseError::NotFound(id) => Self::ComponentNotFound(id),
            BaseError::Malformed(what) => Self::Malformed(what),
        }
    }
}

fn component_value(message: &MessageView<'_>, id: &ComponentId) -> Result<String, BaseError> {
    let unsupported = || BaseError::Unsupported(id.to_string());
    // The request that the component is read from, or the response itself.
    let (request, response) = match message {
        MessageView::Request(request) => {
            if id.is_req() {
                return Err(unsupported());
            }
            (Some(request), None)
        }
        MessageView::Response {
            status,
            headers,
            request,
        } => {
            if id.is_req() {
                let request = request
                    .as_ref()
                    .ok_or_else(|| BaseError::NotFound(id.to_string()))?;
                (Some(request), None)
            } else {
                (None, Some((*status, *headers)))
            }
        }
    };
    if id.is_derived() {
        if id.name() == "@status" {
            return match response {
                Some((status, _)) => Ok(format!("{:03}", status.as_u16())),
                None => Err(unsupported()),
            };
        }
        return request
            .and_then(|request| request.derived(id.name()))
            .ok_or_else(unsupported);
    }
    let headers = match (request, response) {
        (Some(request), _) => request.headers(),
        (None, Some((_, headers))) => headers,
        (None, None) => return Err(unsupported()),
    };
    field_value(headers, id)
}

/// The signature base (RFC 9421 §2.5) of `message` for `components`; `params` is the Inner
/// List of the label in `Signature-Input` (its items are the components, its parameters the
/// signature parameters).
pub(crate) fn signature_base(
    message: &MessageView<'_>,
    components: &[ComponentId],
    params: &InnerList,
) -> Result<String, BaseError> {
    let mut base = String::new();
    for id in components {
        let value = component_value(message, id)?;
        base.push_str(&id.to_string());
        base.push_str(": ");
        base.push_str(&value);
        base.push('\n');
    }
    base.push_str("\"@signature-params\": ");
    base.push_str(&serialize_entry(&ListEntry::InnerList(params.clone())));
    Ok(base)
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;
    use sfv::{Dictionary, Parser};

    use super::*;
    use crate::http_signatures::VerifyingKey;

    /// Parses the Inner List `list` (as in `Signature-Input`) into components and the list.
    fn parse_list(list: &str) -> (Vec<ComponentId>, InnerList) {
        let dict: Dictionary = Parser::new(&format!("s={list}")).parse().unwrap();
        let ListEntry::InnerList(inner) = dict.get("s").unwrap().clone() else {
            panic!("not an inner list")
        };
        let components = inner
            .items
            .iter()
            .map(|item| ComponentId::from_received(item).unwrap())
            .collect();
        (components, inner)
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    fn request_base(
        method: &str,
        uri: &str,
        headers: &HeaderMap,
        list: &str,
    ) -> Result<String, BaseError> {
        let method: Method = method.parse().unwrap();
        let view = RequestView::new(&method, uri, headers).unwrap();
        let (components, inner) = parse_list(list);
        signature_base(&MessageView::Request(view), &components, &inner)
    }

    /// The value line of the first component of a request base.
    fn first_line(uri: &str, component: &str) -> String {
        let h = headers(&[]);
        let base = request_base("GET", uri, &h, &format!("(\"{component}\")")).unwrap();
        base.lines().next().unwrap().to_owned()
    }

    #[test]
    fn rfc9421_b_2_4_response() {
        const PUBLIC_KEY: &str = "-----BEGIN PUBLIC KEY-----\n\
            MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqIVYZVLCrPZHGHjP17CTW0/+D9Lf\n\
            w0EkjqF7xB4FivAxzic30tMM4GF+hR6Dxh71Z50VGGdldkkDXZCnTNnoXQ==\n\
            -----END PUBLIC KEY-----\n";
        let h = headers(&[
            ("content-type", "application/json"),
            (
                "content-digest",
                "sha-512=:mEWXIS7MaLRuGgxOBdODa3xqM1XdEvxoYhvlCFJ41QJgJc4GTsPp29l5oGX69wWdXymyU0rjJuahq4l5aGgfLQ==:",
            ),
            ("content-length", "23"),
        ]);
        let signature_input = "sig-b24=(\"@status\" \"content-type\" \"content-digest\" \
            \"content-length\");created=1618884473;keyid=\"test-key-ecc-p256\"";
        let signature = "sig-b24=:wNmSUAhwb5LxtOtOpNa6W5xj067m5hFrj0XQ4fvpaCLx0NKocgPquLgyahnzDnDAUy5eCdlYUEkLIj+32oiasw==:";

        let dict: Dictionary = Parser::new(signature_input).parse().unwrap();
        let ListEntry::InnerList(inner) = dict.get("sig-b24").unwrap().clone() else {
            panic!("not an inner list")
        };
        let components: Vec<ComponentId> = inner
            .items
            .iter()
            .map(|item| ComponentId::from_received(item).unwrap())
            .collect();
        let message = MessageView::Response {
            status: StatusCode::OK,
            headers: &h,
            request: None,
        };
        let base = signature_base(&message, &components, &inner).unwrap();
        let expected = "\"@status\": 200\n\
            \"content-type\": application/json\n\
            \"content-digest\": sha-512=:mEWXIS7MaLRuGgxOBdODa3xqM1XdEvxoYhvlCFJ41QJgJc4GTsPp29l5oGX69wWdXymyU0rjJuahq4l5aGgfLQ==:\n\
            \"content-length\": 23\n\
            \"@signature-params\": (\"@status\" \"content-type\" \"content-digest\" \"content-length\");created=1618884473;keyid=\"test-key-ecc-p256\"";
        assert_eq!(base, expected);

        let sig: Dictionary = Parser::new(signature).parse().unwrap();
        let ListEntry::Item(item) = sig.get("sig-b24").unwrap() else {
            panic!("not an item")
        };
        let bytes = item.bare_item.as_byte_sequence().unwrap();
        let key = VerifyingKey::from_spki_pem(PUBLIC_KEY).unwrap();
        key.verify_message(base.as_bytes(), bytes).unwrap();
        // A changed base does not verify.
        assert!(key.verify_message(b"x", bytes).is_err());
    }

    #[test]
    fn derived_components_of_rfc9421_section_2_2() {
        let h = headers(&[("host", "www.example.com")]);
        let uri = "https://www.example.com/path?param=value";
        let cases = [
            ("@method", "\"@method\": POST"),
            (
                "@target-uri",
                "\"@target-uri\": https://www.example.com/path?param=value",
            ),
            ("@authority", "\"@authority\": www.example.com"),
            ("@scheme", "\"@scheme\": https"),
            ("@request-target", "\"@request-target\": /path?param=value"),
            ("@path", "\"@path\": /path"),
            ("@query", "\"@query\": ?param=value"),
        ];
        for (component, line) in cases {
            let base = request_base("POST", uri, &h, &format!("(\"{component}\")")).unwrap();
            assert_eq!(base.lines().next().unwrap(), line);
        }
        assert_eq!(
            first_line(
                "https://www.example.com/path?param=value&foo=bar&baz=bat%2Dman",
                "@query"
            ),
            "\"@query\": ?param=value&foo=bar&baz=bat%2Dman"
        );
        assert_eq!(
            first_line("https://www.example.com/?queryString", "@query"),
            "\"@query\": ?queryString"
        );
    }

    #[test]
    fn method_keeps_its_case() {
        let h = headers(&[]);
        let base = request_base("get", "https://a.example/", &h, "(\"@method\")").unwrap();
        assert!(base.starts_with("\"@method\": get\n"));
    }

    #[test]
    fn authority_default_ports() {
        let line = |uri| first_line(uri, "@authority");
        assert_eq!(
            line("https://www.example.com:443/"),
            "\"@authority\": www.example.com"
        );
        assert_eq!(
            line("http://www.example.com:80/"),
            "\"@authority\": www.example.com"
        );
        assert_eq!(
            line("http://www.example.com:8080/"),
            "\"@authority\": www.example.com:8080"
        );
        assert_eq!(
            line("https://www.example.com:80/"),
            "\"@authority\": www.example.com:80"
        );
        assert_eq!(
            line("http://www.example.com:443/"),
            "\"@authority\": www.example.com:443"
        );
        assert_eq!(
            line("HTTPS://WWW.Example.COM/"),
            "\"@authority\": www.example.com"
        );
        assert_eq!(line("https://[::1]:8443/"), "\"@authority\": [::1]:8443");
    }

    #[test]
    fn path_and_query_edge_cases() {
        assert_eq!(first_line("https://a.example", "@path"), "\"@path\": /");
        assert_eq!(first_line("https://a.example/", "@query"), "\"@query\": ?");
        assert_eq!(
            first_line("https://a.example/p?", "@query"),
            "\"@query\": ?"
        );
        assert_eq!(
            first_line("https://a.example", "@request-target"),
            "\"@request-target\": /"
        );
        assert_eq!(
            first_line("https://a.example/p?", "@request-target"),
            "\"@request-target\": /p?"
        );
        assert_eq!(
            first_line("http://a.example:8080/a/b", "@scheme"),
            "\"@scheme\": http"
        );
    }

    #[test]
    fn request_view_rejects_bad_target_uris() {
        let h = headers(&[]);
        for uri in [
            "/path",
            "ftp://a.example/",
            "https:///x",
            "not a uri",
            "",
            "https://a.example/p#frag",
            "https://user:pw@a.example/",
            "https://user@a.example/",
        ] {
            assert_eq!(
                RequestView::new(&Method::GET, uri, &h).unwrap_err(),
                SignatureError::Malformed("target uri"),
                "{uri}"
            );
        }
        let h = headers(&[("authorization", "secret")]);
        let view = RequestView::new(&Method::GET, "https://a.example/", &h).unwrap();
        let shown = format!("{view:?}");
        assert!(shown.contains("authorization") && !shown.contains("secret"));
    }

    #[test]
    fn fields_are_trimmed_and_joined() {
        let h = headers(&[("x-a", "1"), ("x-a", " 2 ")]);
        let base = request_base("GET", "https://a.example/", &h, "(\"x-a\")").unwrap();
        assert!(base.starts_with("\"x-a\": 1, 2\n"));
        let h = headers(&[("x-a", "\t 1 \t")]);
        let base = request_base("GET", "https://a.example/", &h, "(\"x-a\")").unwrap();
        assert!(base.starts_with("\"x-a\": 1\n"));
    }

    #[test]
    fn bs_trims_and_encodes() {
        let h = headers(&[("x-b", "\t hello \t")]);
        let base = request_base("GET", "https://a.example/", &h, "(\"x-b\";bs)").unwrap();
        assert!(base.starts_with("\"x-b\";bs: :aGVsbG8=:\n"));
        let h = headers(&[("x-b", "a"), ("x-b", "b")]);
        let base = request_base("GET", "https://a.example/", &h, "(\"x-b\";bs)").unwrap();
        assert!(base.starts_with("\"x-b\";bs: :YQ==:, :Yg==:\n"));
    }

    #[test]
    fn dictionary_members_and_sf() {
        let h = headers(&[("content-digest", "sha-256=:AQ==:, sha-512=:Ag==:;p")]);
        let base = request_base(
            "GET",
            "https://a.example/",
            &h,
            "(\"content-digest\";key=\"sha-512\" \"content-digest\";key=\"sha-256\")",
        )
        .unwrap();
        assert!(base.starts_with(
            "\"content-digest\";key=\"sha-512\": :Ag==:;p\n\"content-digest\";key=\"sha-256\": :AQ==:\n"
        ));
        let h = headers(&[("content-digest", "sha-256=:AQ==:,   sha-512=:Ag==:")]);
        let base =
            request_base("GET", "https://a.example/", &h, "(\"content-digest\";sf)").unwrap();
        assert!(base.starts_with("\"content-digest\";sf: sha-256=:AQ==:, sha-512=:Ag==:\n"));
        let key = "(\"content-digest\";key=\"sha-1\")";
        assert!(matches!(
            request_base("GET", "https://a.example/", &h, key),
            Err(BaseError::NotFound(_))
        ));
        // `sf` and `key` need a field of the Dictionary type.
        let h = headers(&[("x-a", "1")]);
        assert!(matches!(
            request_base("GET", "https://a.example/", &h, "(\"x-a\";sf)"),
            Err(BaseError::Unsupported(_))
        ));
        assert!(matches!(
            request_base("GET", "https://a.example/", &h, "(\"x-a\";key=\"a\")"),
            Err(BaseError::Unsupported(_))
        ));
        let h = headers(&[("content-digest", "!!")]);
        assert_eq!(
            request_base("GET", "https://a.example/", &h, "(\"content-digest\";sf)"),
            Err(BaseError::Malformed("structured field"))
        );
    }

    #[test]
    fn missing_and_unreadable_fields() {
        let h = headers(&[]);
        assert!(matches!(
            request_base("GET", "https://a.example/", &h, "(\"x-a\")"),
            Err(BaseError::NotFound(id)) if id == "\"x-a\""
        ));
        let mut h = HeaderMap::new();
        h.insert("x-a", HeaderValue::from_bytes(&[0xff]).unwrap());
        assert_eq!(
            request_base("GET", "https://a.example/", &h, "(\"x-a\")"),
            Err(BaseError::Malformed("field value"))
        );
    }

    #[test]
    fn component_context_is_checked() {
        let h = headers(&[]);
        // `@status` and `req` are not for requests.
        assert!(matches!(
            request_base("GET", "https://a.example/", &h, "(\"@status\")"),
            Err(BaseError::Unsupported(_))
        ));
        assert!(matches!(
            request_base("GET", "https://a.example/", &h, "(\"@method\";req)"),
            Err(BaseError::Unsupported(_))
        ));
        // Derived components of a request are not for a response without `req`.
        let method = Method::POST;
        let request_headers = headers(&[("signature", "sig1=:AQ==:")]);
        let request = RequestView::new(&method, "https://a.example/p", &request_headers).unwrap();
        let response_headers = headers(&[("x-a", "1")]);
        fn response<'a>(
            headers: &'a HeaderMap,
            request: Option<RequestView<'a>>,
        ) -> MessageView<'a> {
            MessageView::Response {
                status: StatusCode::CREATED,
                headers,
                request,
            }
        }
        let (c, i) = parse_list("(\"@method\")");
        assert!(matches!(
            signature_base(&response(&response_headers, Some(request.clone())), &c, &i),
            Err(BaseError::Unsupported(_))
        ));
        let (c, i) = parse_list(
            "(\"@status\" \"@method\";req \"@path\";req \"signature\";req;key=\"sig1\" \"x-a\")",
        );
        let base =
            signature_base(&response(&response_headers, Some(request.clone())), &c, &i).unwrap();
        assert!(base.starts_with(
            "\"@status\": 201\n\"@method\";req: POST\n\"@path\";req: /p\n\"signature\";req;key=\"sig1\": :AQ==:\n\"x-a\": 1\n"
        ));
        // `req` without a request.
        assert!(matches!(
            signature_base(&response(&response_headers, None), &c, &i),
            Err(BaseError::NotFound(_))
        ));
        // `@status` with `req` is not defined.
        let (c, i) = parse_list("(\"@status\";req)");
        assert!(matches!(
            signature_base(&response(&response_headers, Some(request)), &c, &i),
            Err(BaseError::Unsupported(_))
        ));
    }

    #[test]
    fn base_error_maps_to_signature_error() {
        assert_eq!(
            SignatureError::from(BaseError::NotFound("x".into())),
            SignatureError::ComponentNotFound("x".into())
        );
        assert_eq!(
            SignatureError::from(BaseError::Malformed("field value")),
            SignatureError::Malformed("field value")
        );
    }
}
