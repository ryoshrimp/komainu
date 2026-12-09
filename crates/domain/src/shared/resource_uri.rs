use std::fmt;

use crate::error::DomainError;

/// A resource server identifier used as an access token audience (RFC 9068 §3, RFC 8707 §2).
///
/// Stored exactly as given: resource servers compare `aud` as a string, so the registered
/// string is the one that appears in the token.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ResourceUri(String);

fn invalid(reason: &'static str) -> DomainError {
    DomainError::invalid("resource_uri", reason)
}

impl ResourceUri {
    /// Validates without normalizing. Errors: `DomainError::invalid("resource_uri", ...)`.
    ///
    /// Accepts an absolute `https` URI, or `http` for loopback hosts, without user info,
    /// query or fragment. A trailing slash and letter case make a different value.
    pub fn try_new(value: impl Into<String>) -> Result<ResourceUri, DomainError> {
        let raw: String = value.into();
        if !raw.is_ascii() {
            return Err(invalid("must be ASCII"));
        }
        if raw.is_empty() || raw.len() > 255 {
            return Err(invalid("length must be 1 to 255 bytes"));
        }
        if raw
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '\\' | '#' | '?'))
        {
            return Err(invalid(
                "must not contain whitespace, control characters, '\\', '#' or '?'",
            ));
        }
        let parsed = url::Url::parse(&raw).map_err(|_| invalid("not an absolute URL"))?;
        let host = parsed.host_str().ok_or_else(|| invalid("missing host"))?;
        let scheme_ok = match parsed.scheme() {
            "https" => true,
            "http" => matches!(host, "localhost" | "127.0.0.1" | "[::1]"),
            _ => false,
        };
        if !scheme_ok {
            return Err(invalid(
                "scheme must be https (http is only allowed for loopback hosts)",
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(invalid("must not contain user info"));
        }
        if parsed.port() == Some(0) {
            return Err(invalid("port must not be 0"));
        }
        Ok(ResourceUri(raw))
    }

    /// The value as registered.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ResourceUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_and_keeps_input() {
        for input in [
            "https://api.example",
            "https://api.example/v1",
            "https://api.example/",
            "HTTPS://API.example",
            "http://localhost:8080",
            "http://127.0.0.1:3000/x",
            "http://[::1]:3000",
        ] {
            let uri = ResourceUri::try_new(input).unwrap_or_else(|e| panic!("{input}: {e:?}"));
            assert_eq!(uri.as_str(), input);
            assert_eq!(uri.to_string(), input);
        }
        assert_ne!(
            ResourceUri::try_new("https://api.example").unwrap(),
            ResourceUri::try_new("https://api.example/").unwrap()
        );
    }

    #[test]
    fn rejects_invalid() {
        for bad in [
            "http://api.example",
            "https://api.example#x",
            "https://api.example?x=1",
            "https://user@api.example",
            "https://user:pw@api.example",
            "https://api.example:0",
            "https://ドメイン.example",
            "api.example",
            "urn:example:api",
            "ftp://api.example",
            "https://api.example/a b",
            "https://api.example\\x",
            "https://api.example/\u{7f}",
            "",
        ] {
            assert!(ResourceUri::try_new(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn length_limit() {
        let prefix = "https://api.example/";
        let ok = format!("{prefix}{}", "a".repeat(255 - prefix.len()));
        assert_eq!(ok.len(), 255);
        assert!(ResourceUri::try_new(ok.clone()).is_ok());
        assert_eq!(
            ResourceUri::try_new(format!("{ok}a")),
            Err(invalid("length must be 1 to 255 bytes"))
        );
    }
}
