use std::fmt;

use crate::error::DomainError;

/// A web origin (`scheme://host[:port]`) as sent in the `Origin` request header.
///
/// Stored in a normalized form (lowercase), so equality is a plain string comparison.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Origin(String);

fn invalid(reason: &'static str) -> DomainError {
    DomainError::invalid("origin", reason)
}

impl Origin {
    /// Parses and normalizes. Errors: `DomainError::invalid("origin", ...)`.
    ///
    /// Only the exact spelling of an origin is accepted: the string, lowercased, must equal
    /// the form `url` reconstructs from it. Spellings `url` rewrites (`127.1`, percent-encoding,
    /// non-ASCII hosts, an explicit default port, a zero-padded or empty port) are rejected.
    pub fn try_new(value: impl Into<String>) -> Result<Origin, DomainError> {
        let raw: String = value.into();
        if raw.is_empty() || raw.len() > 253 {
            return Err(invalid("length must be 1 to 253 bytes"));
        }
        if raw
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
        {
            return Err(invalid("whitespace, control character or backslash"));
        }
        let parsed = url::Url::parse(&raw).map_err(|_| invalid("not an absolute URL"))?;
        let lower = raw.to_ascii_lowercase();
        if !(lower.starts_with("https://") || lower.starts_with("http://"))
            || !matches!(parsed.scheme(), "http" | "https")
        {
            return Err(invalid("scheme must be http or https"));
        }
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || parsed.path() != "/"
            || raw.ends_with('/')
        {
            return Err(invalid(
                "must not contain user info, path, query or fragment",
            ));
        }
        let host = parsed.host_str().ok_or_else(|| invalid("missing host"))?;
        if parsed.scheme() == "http" && !matches!(host, "localhost" | "127.0.0.1" | "[::1]") {
            return Err(invalid("http is only allowed for loopback hosts"));
        }
        if parsed.port() == Some(0) {
            return Err(invalid("port must not be 0"));
        }
        let expected = format!(
            "{}://{}{}",
            parsed.scheme(),
            host,
            parsed.port().map(|p| format!(":{p}")).unwrap_or_default()
        );
        if lower != expected {
            return Err(invalid("not in canonical form"));
        }
        Ok(Origin(expected))
    }

    /// The normalized form, e.g. `https://app.example:8443`.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_and_normalizes() {
        for (input, expected) in [
            ("https://app.example", "https://app.example"),
            ("https://app.example:8443", "https://app.example:8443"),
            ("http://localhost:5173", "http://localhost:5173"),
            ("http://127.0.0.1:3000", "http://127.0.0.1:3000"),
            ("http://[::1]", "http://[::1]"),
            ("HTTPS://App.Example:8443", "https://app.example:8443"),
            ("http://LOCALHOST:5173", "http://localhost:5173"),
            ("http://[::1]:5173", "http://[::1]:5173"),
            ("https://XN--r8jz45g.jp", "https://xn--r8jz45g.jp"),
        ] {
            let origin = Origin::try_new(input).unwrap_or_else(|e| panic!("{input}: {e:?}"));
            assert_eq!(origin.as_str(), expected, "{input}");
            assert_eq!(origin.to_string(), expected);
        }
    }

    #[test]
    fn rejects_invalid() {
        for bad in [
            "https://app.example:08443",
            "https://app.example:",
            "https://app.example:443",
            "http://127.0.0.1:0",
            "https://app.example/",
            "https://app.example/cb",
            "https://app.example?x",
            "https://app.example#x",
            "https://user@app.example",
            "http://app.example",
            "ftp://app.example",
            "null",
            "*",
            "",
            "https://127.1",
            "https://例え.jp",
            "https://app.example\\@evil.com",
            "https://app.example ",
            "https://app%2eexample",
        ] {
            assert!(Origin::try_new(bad).is_err(), "{bad:?}");
        }
        assert!(Origin::try_new(format!("https://{}.example", "a".repeat(260))).is_err());
    }
}
