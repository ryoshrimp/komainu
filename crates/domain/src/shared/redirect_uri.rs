use std::hash::{Hash, Hasher};

use crate::error::DomainError;

/// An absolute redirection URI without fragment (RFC 6749 §3.1.2).
///
/// Equality is exact comparison of the original string; nothing is normalized.
///
/// Hand-written instead of `#[derive(ValueObject)]` so the parsed form can be kept next to the
/// original string, which lets `scheme()` and `host()` return `&str`.
#[derive(Clone)]
pub struct RedirectUri {
    raw: String,
    parsed: url::Url,
    /// `Some(raw string without the port)` for a loopback URI; see `loopback_match_key`.
    loopback_key: Option<String>,
}

impl PartialEq for RedirectUri {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for RedirectUri {}

impl Hash for RedirectUri {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
}

impl std::fmt::Debug for RedirectUri {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("RedirectUri").field(&self.raw).finish()
    }
}

fn parse_redirect_uri(s: &str) -> Result<url::Url, DomainError> {
    if s.len() > 2000 {
        return Err(DomainError::invalid(
            "redirect_uri",
            "longer than 2000 bytes",
        ));
    }
    if s.contains('#') {
        return Err(DomainError::invalid(
            "redirect_uri",
            "must not contain a fragment",
        ));
    }
    // `url` silently strips tabs/newlines and surrounding spaces; refuse them so that
    // the stored string and the parsed URI never disagree.
    if s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(DomainError::invalid(
            "redirect_uri",
            "whitespace or control character",
        ));
    }
    url::Url::parse(s).map_err(|_| DomainError::invalid("redirect_uri", "not an absolute URI"))
}

/// Match key of a loopback URI (README §2.3, §4.1), or `None` if `raw` is not one.
///
/// The raw host is cut out of the original string, not out of the `url` parse, so that
/// spellings `url` rewrites (`127.1`, `local%68ost`, ...) are not taken for loopback.
fn loopback_match_key(raw: &str, parsed: &url::Url) -> Option<String> {
    const SCHEME: usize = "http://".len();
    if parsed.scheme() != "http"
        || !raw.get(..SCHEME)?.eq_ignore_ascii_case("http://")
        || raw.contains('\\')
    {
        return None;
    }
    let host = parsed.host_str()?;
    if !matches!(host, "localhost" | "127.0.0.1" | "[::1]") {
        return None;
    }
    let rest = &raw[SCHEME..];
    let authority_len = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_len];
    let host_start = authority.rfind('@').map_or(0, |i| i + 1);
    let host_part = &authority[host_start..];
    let raw_host_len = if host_part.starts_with('[') {
        host_part.find(']')? + 1
    } else {
        host_part.find(':').unwrap_or(host_part.len())
    };
    if !host_part[..raw_host_len].eq_ignore_ascii_case(host) {
        return None;
    }
    let port_start = host_start + raw_host_len;
    // Whatever follows the raw host in the authority is `:` plus optional digits: `try_new`
    // already rejects whitespace and control characters, and `url` rejects a non-numeric port.
    // So dropping it removes exactly the port.
    Some(format!(
        "{}{}",
        &raw[..SCHEME + port_start],
        &rest[authority_len..]
    ))
}

impl RedirectUri {
    /// Validates `raw` and keeps it unchanged.
    pub fn try_new(raw: String) -> Result<Self, DomainError> {
        let parsed = parse_redirect_uri(&raw)?;
        let loopback_key = loopback_match_key(&raw, &parsed);
        Ok(Self {
            raw,
            parsed,
            loopback_key,
        })
    }

    /// True for a loopback URI as defined in README §2.3 (RFC 8252 §7.3): `http://` written
    /// out, no backslash, `host()` is `localhost`, `127.0.0.1` or `[::1]` and the raw host
    /// spells it the same way (ASCII case aside). `https` URIs are never loopback URIs here.
    pub fn is_loopback(&self) -> bool {
        self.loopback_key.is_some()
    }

    /// True when the scheme is neither `https` nor `http`: a private-use URI scheme
    /// (RFC 8252 §7.1), such as `com.example.app:/cb`. MCP allows only `https` and
    /// `localhost` redirect URIs, so `ApplicationConfig::allow_private_use_redirect_schemes`
    /// decides whether these are accepted.
    pub fn is_private_use(&self) -> bool {
        !matches!(self.scheme(), "http" | "https")
    }

    /// Whether `self`, a registered redirect URI, accepts `presented` from a request.
    /// Loopback URIs (both sides): same `host()` and equal strings once the port is removed
    /// (RFC 8252 §8.4). Otherwise: exact string match, the same as `==`.
    pub fn accepts(&self, presented: &RedirectUri) -> bool {
        if self.is_loopback() && presented.is_loopback() {
            self.host() == presented.host() && self.match_key() == presented.match_key()
        } else {
            self == presented
        }
    }

    /// The string compared by `accepts`: for a loopback URI the original string without the
    /// port (`http://127.0.0.1:8080/cb` -> `http://127.0.0.1/cb`), otherwise the original
    /// string itself.
    pub(crate) fn match_key(&self) -> &str {
        self.loopback_key.as_deref().unwrap_or(&self.raw)
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Lowercase scheme, as parsed by `url` (the same parser browsers agree with).
    pub fn scheme(&self) -> &str {
        self.parsed.scheme()
    }

    /// Host for http/https URIs (IPv6 as `[::1]`); None otherwise.
    pub fn host(&self) -> Option<&str> {
        if !matches!(self.parsed.scheme(), "http" | "https") {
            return None;
        }
        self.parsed.host_str()
    }

    /// The explicit port when it is not the default of the scheme; None otherwise.
    pub fn port(&self) -> Option<u16> {
        self.parsed.port()
    }

    /// Appends params to the existing query component, keeping existing params (§3.1.2, §4.1.2).
    /// Values are application/x-www-form-urlencoded.
    pub fn with_query_params(&self, params: &[(&str, &str)]) -> String {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        serializer.extend_pairs(params);
        let encoded = serializer.finish();
        let sep = if self.raw.contains('?') {
            if self.raw.ends_with('?') || self.raw.ends_with('&') {
                ""
            } else {
                "&"
            }
        } else {
            "?"
        };
        format!("{}{sep}{encoded}", self.raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uri(s: &str) -> RedirectUri {
        RedirectUri::try_new(s.to_owned()).unwrap()
    }

    #[test]
    fn rejects_fragment_relative_and_too_long() {
        assert!(RedirectUri::try_new("https://a.example/cb#x".to_owned()).is_err());
        assert!(RedirectUri::try_new("/cb".to_owned()).is_err());
        let long = format!("https://a.example/{}", "a".repeat(2000));
        assert!(RedirectUri::try_new(long).is_err());
    }

    #[test]
    fn accepts_custom_scheme() {
        let u = uri("com.example.app:/cb");
        assert_eq!(u.scheme(), "com.example.app");
        assert_eq!(uri("HTTPS://A.example/cb").scheme(), "https");
        assert_eq!(u.host(), None);
    }

    #[test]
    fn host_of_http_uris() {
        assert_eq!(uri("https://a.example/cb").host(), Some("a.example"));
        assert_eq!(uri("http://127.0.0.1:8080/cb").host(), Some("127.0.0.1"));
        assert_eq!(uri("http://[::1]:8080/cb").host(), Some("[::1]"));
        assert_eq!(uri("http://localhost").host(), Some("localhost"));
    }

    #[test]
    fn host_follows_the_url_parser() {
        assert_eq!(
            uri("http://evil.com\\@localhost/cb").host(),
            Some("evil.com")
        );
        assert_eq!(uri("http://localhost@evil.com/cb").host(), Some("evil.com"));
        assert_eq!(uri("HTTP://LocalHost/cb").host(), Some("localhost"));
        for bad in [
            " http://evil.com/cb",
            "\thttp://evil.com/cb",
            "http://a.example/cb ",
            "http://a.example/\ncb",
        ] {
            assert!(RedirectUri::try_new(bad.to_owned()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn appends_to_existing_query() {
        let u = uri("https://a.example/cb?x=1");
        assert_eq!(
            u.with_query_params(&[("code", "abc"), ("state", "s t")]),
            "https://a.example/cb?x=1&code=abc&state=s+t"
        );
        assert_eq!(
            uri("https://a.example/cb").with_query_params(&[("code", "abc")]),
            "https://a.example/cb?code=abc"
        );
    }

    #[test]
    fn is_loopback_cases() {
        for ok in [
            "http://127.0.0.1/cb",
            "http://[::1]:1/cb",
            "HTTP://LocalHost/cb",
            "http://user@localhost:8/cb",
        ] {
            assert!(uri(ok).is_loopback(), "{ok}");
        }
        for ng in [
            "https://localhost/cb",
            "http://127.0.0.2/cb",
            "http://localhost.evil.com/cb",
            "http://evil.com\\@localhost/cb",
            "http://localhost\\@127.0.0.1:80/cb",
            "com.example.app:/cb",
            "http://127.1/cb",
            "http://[0:0:0:0:0:0:0:1]/cb",
            "http://local%68ost/cb",
            "http:/localhost/cb",
            "http:localhost:5/cb",
            "http://ｌｏｃａｌｈｏｓｔ/cb",
            "http://127.0.0.1/a\\b",
            "http://localhost/cb?x=\\",
        ] {
            assert!(!uri(ng).is_loopback(), "{ng}");
        }
    }

    #[test]
    fn match_key_drops_the_port() {
        for (from, key) in [
            ("http://127.0.0.1:8080/cb", "http://127.0.0.1/cb"),
            ("http://[::1]:8080", "http://[::1]"),
            (
                "http://user@localhost:80/cb?x=1",
                "http://user@localhost/cb?x=1",
            ),
            ("http://127.0.0.1:/cb", "http://127.0.0.1/cb"),
            ("HTTP://LocalHost:9/cb", "HTTP://LocalHost/cb"),
            ("https://a.example:443/cb", "https://a.example:443/cb"),
        ] {
            assert_eq!(uri(from).match_key(), key, "{from}");
        }
    }

    #[test]
    fn accepts_pairs() {
        for (reg, req) in [
            ("http://127.0.0.1/cb", "http://127.0.0.1:51234/cb"),
            (
                "http://localhost:3000/callback",
                "http://localhost:4000/callback",
            ),
            (
                "http://localhost:3000/callback",
                "http://localhost/callback",
            ),
            ("http://[::1]/cb", "http://[::1]:8080/cb"),
            ("HTTP://LocalHost/cb", "HTTP://LocalHost:5/cb"),
            ("https://a.example/cb", "https://a.example/cb"),
        ] {
            assert!(uri(reg).accepts(&uri(req)), "{reg} {req}");
        }
        for (reg, req) in [
            ("http://127.0.0.1/cb", "http://127.0.0.1:5000/cb/"),
            ("http://127.0.0.1/cb", "http://127.0.0.1:5000/CB"),
            ("http://127.0.0.1/cb", "http://127.0.0.1:5000/cb?x=1"),
            ("http://127.0.0.1/cb", "http://localhost:5000/cb"),
            ("http://127.0.0.1/cb", "http://[::1]:5000/cb"),
            ("http://127.0.0.1/cb", "https://127.0.0.1:5000/cb"),
            ("https://a.example/cb", "https://a.example:443/cb"),
            ("https://a.example/cb", "https://a.example:8443/cb"),
            ("https://localhost/cb", "https://localhost:8443/cb"),
            ("http://localhost/cb", "http://localhost:1@evil.com/cb"),
            ("http://localhost/cb", "http://evil.com\\@localhost/cb"),
            (
                "http://localhost\\@127.0.0.1/cb",
                "http://localhost\\@127.0.0.1:80/cb",
            ),
            ("http://127.0.0.1/cb", "http://127.1:5/cb"),
            ("http://LocalHost/cb", "http://localhost:5/cb"),
        ] {
            assert!(!uri(reg).accepts(&uri(req)), "{reg} {req}");
        }
    }

    #[test]
    fn is_private_use_cases() {
        for ok in [
            "com.example.app:/cb",
            "com.example.app://host/cb",
            "myapp:/cb",
        ] {
            assert!(uri(ok).is_private_use(), "{ok}");
        }
        for ng in [
            "https://app.example/cb",
            "http://127.0.0.1/cb",
            "HTTP://LocalHost/cb",
        ] {
            assert!(!uri(ng).is_private_use(), "{ng}");
        }
    }
}
