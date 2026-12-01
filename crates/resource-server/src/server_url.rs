//! The URL rules for an authorization server's URLs, and the RFC 8414 metadata URL.

use url::{Host, Url};

/// What a URL given to a token verifier is used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum ServerUrlKind {
    /// An authorization server's issuer identifier: no query either.
    Issuer,
    /// An endpoint or document URL (`jwks_uri`, `introspection_endpoint`).
    Endpoint,
}

/// Parses `value` and checks the rules for a URL a resource server sends requests to:
/// `https`, or `http` to a loopback host (`localhost` in any case, `127.0.0.0/8`, `::1`); no
/// userinfo; no fragment; and for [`ServerUrlKind::Issuer`], no query. The error is a fixed
/// reason: "not a URL", "must be https (http only for loopback)", "must not have userinfo",
/// "must not have a fragment" or "must not have a query".
pub(crate) fn check_server_url(value: &str, kind: ServerUrlKind) -> Result<Url, &'static str> {
    let url = Url::parse(value).map_err(|_| "not a URL")?;
    let allowed = match url.scheme() {
        "https" => true,
        "http" => is_loopback(&url),
        _ => false,
    };
    if !allowed {
        return Err("must be https (http only for loopback)");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("must not have userinfo");
    }
    if url.fragment().is_some() {
        return Err("must not have a fragment");
    }
    if kind == ServerUrlKind::Issuer && url.query().is_some() {
        return Err("must not have a query");
    }
    Ok(url)
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(a)) => a.is_loopback(),
        Some(Host::Ipv6(a)) => a.is_loopback(),
        None => false,
    }
}

/// The RFC 8414 §3.1 metadata URL of `issuer`:
/// `{scheme}://{host[:port]}/.well-known/oauth-authorization-server{path}`, where `{path}`
/// is the issuer's path without trailing `/` (empty for `/`). `issuer` should have passed
/// [`check_server_url`] with [`ServerUrlKind::Issuer`].
pub(crate) fn authorization_server_metadata_url(issuer: &Url) -> String {
    let path = issuer.path().trim_end_matches('/');
    let host = issuer.host_str().unwrap_or_default();
    let port = issuer.port().map(|p| format!(":{p}")).unwrap_or_default();
    format!(
        "{}://{host}{port}/.well-known/oauth-authorization-server{path}",
        issuer.scheme()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(v: &str, kind: ServerUrlKind) -> Result<String, &'static str> {
        check_server_url(v, kind).map(|u| u.to_string())
    }

    #[test]
    fn accepts_https_and_loopback_http() {
        for v in [
            "https://a.example/x",
            "http://localhost:1/x",
            "http://LOCALHOST/x",
            "http://127.0.0.2/x",
            "http://[::1]:1/x",
        ] {
            assert!(check(v, ServerUrlKind::Endpoint).is_ok(), "{v}");
        }
    }

    #[test]
    fn rejects_with_fixed_reasons() {
        let e = ServerUrlKind::Endpoint;
        assert_eq!(check("nope", e), Err("not a URL"));
        for v in ["http://example.com/x", "ftp://localhost/x"] {
            assert_eq!(
                check(v, e),
                Err("must be https (http only for loopback)"),
                "{v}"
            );
        }
        assert_eq!(
            check("https://u:p@a.example/x", e),
            Err("must not have userinfo")
        );
        assert_eq!(
            check("https://u@a.example/x", e),
            Err("must not have userinfo")
        );
        assert_eq!(
            check("https://a.example/x#f", e),
            Err("must not have a fragment")
        );
    }

    #[test]
    fn query_is_rejected_only_for_an_issuer() {
        assert_eq!(
            check("https://a.example?x=1", ServerUrlKind::Issuer),
            Err("must not have a query")
        );
        assert!(check("https://a.example/jwks?x=1", ServerUrlKind::Endpoint).is_ok());
    }

    #[test]
    fn metadata_url_examples() {
        for (issuer, want) in [
            (
                "https://auth.example",
                "https://auth.example/.well-known/oauth-authorization-server",
            ),
            (
                "https://auth.example/",
                "https://auth.example/.well-known/oauth-authorization-server",
            ),
            (
                "https://auth.example/tenant/a/",
                "https://auth.example/.well-known/oauth-authorization-server/tenant/a",
            ),
            (
                "http://127.0.0.1:8080",
                "http://127.0.0.1:8080/.well-known/oauth-authorization-server",
            ),
        ] {
            let url = check_server_url(issuer, ServerUrlKind::Issuer).unwrap();
            assert_eq!(authorization_server_metadata_url(&url), want);
        }
    }
}
