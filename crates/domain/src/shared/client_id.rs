use ddd_toolkit::ValueObject;

use crate::error::DomainError;

/// Identifier of a registered client.
///
/// Either 1-64 chars of `[A-Za-z0-9._~-]`, or a client ID metadata document URL
/// (draft-ietf-oauth-client-id-metadata-document-03 §3): an `https` URL of at most 255 bytes
/// with a path other than `/`, no `.` / `..` segment, no fragment and no userinfo.
/// Ids are compared as exact strings; the URL is never normalized.
#[derive(ValueObject, PartialOrd, Ord)]
#[value_object(validate = validate_client_id, error = DomainError)]
pub struct ClientId(String);

impl ClientId {
    /// `true` when the id is a client ID metadata document URL
    /// (draft-ietf-oauth-client-id-metadata-document-03 §3).
    pub fn is_metadata_document_url(&self) -> bool {
        self.0.starts_with("https://")
    }

    /// The host of a metadata document URL (lower-cased as `url` parses it), `None` otherwise.
    /// The port is not part of it, unlike the redirect host shown on the consent screen, so two
    /// URLs that differ only in the port show the same host. Parses the URL on every call.
    pub fn metadata_document_host(&self) -> Option<String> {
        if !self.is_metadata_document_url() {
            return None;
        }
        url::Url::parse(&self.0).ok()?.host_str().map(str::to_owned)
    }
}

fn validate_client_id(value: &ClientId) -> Result<(), DomainError> {
    let s = &value.0;
    if s.starts_with("https://") {
        return validate_metadata_document_url(s);
    }
    if s.is_empty() || s.chars().count() > 64 {
        return Err(DomainError::invalid("client_id", "length must be 1 to 64"));
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '~' | '-'))
    {
        return Err(DomainError::invalid("client_id", "invalid character"));
    }
    Ok(())
}

/// The URL rules of draft-ietf-oauth-client-id-metadata-document-03 §3 and §10.1.
fn validate_metadata_document_url(s: &str) -> Result<(), DomainError> {
    let invalid = |reason: &'static str| DomainError::invalid("client_id", reason);
    if s.len() > 255 {
        return Err(invalid("URL must be at most 255 bytes"));
    }
    // `url` strips tab, LF, CR and surrounding whitespace before parsing, which would hide
    // dot segments from the checks below.
    if s.chars().any(|c| c.is_ascii_control() || c == ' ') {
        return Err(invalid("URL must not contain control characters or spaces"));
    }
    let url = url::Url::parse(s).map_err(|_| invalid("invalid URL"))?;
    if url.scheme() != "https" || url.host_str().is_none() {
        return Err(invalid("URL must be https with a host"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid("URL must not have userinfo"));
    }
    if s.contains('#') {
        return Err(invalid("URL must not have a fragment"));
    }
    // Inspect the original string: `url` drops dot segments while parsing.
    let after_scheme = &s["https://".len()..];
    let path_start = after_scheme.find(['/', '?']).unwrap_or(after_scheme.len());
    // `url` would read `https:///c` as host `c` and `\` as `/`.
    if path_start == 0 || s.contains('\\') {
        return Err(invalid("URL must have an authority and no backslash"));
    }
    let rest = &after_scheme[path_start..];
    let path = rest.split('?').next().unwrap_or("");
    if path.is_empty() || path == "/" {
        return Err(invalid("URL path must not be empty or /"));
    }
    let dot_segment = path.split('/').skip(1).any(|seg| {
        let seg = seg.to_ascii_lowercase();
        matches!(
            seg.as_str(),
            "." | ".." | "%2e" | ".%2e" | "%2e." | "%2e%2e"
        )
    });
    if dot_segment {
        return Err(invalid("URL path must not contain dot segments"));
    }
    Ok(())
}

/// Human-readable client name (1-100 chars, no control characters).
#[derive(ValueObject)]
#[value_object(validate = validate_client_name, error = DomainError)]
pub struct ClientName(String);

fn validate_client_name(value: &ClientName) -> Result<(), DomainError> {
    let s = &value.0;
    if s.is_empty() || s.chars().count() > 100 {
        return Err(DomainError::invalid(
            "client_name",
            "length must be 1 to 100",
        ));
    }
    if s.chars().any(char::is_control) {
        return Err(DomainError::invalid("client_name", "control character"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_id_rules() {
        assert!(ClientId::try_new("abc-1._~".to_owned()).is_ok());
        assert!(ClientId::try_new(String::new()).is_err());
        assert!(ClientId::try_new("a".repeat(65)).is_err());
        assert!(ClientId::try_new("a b".to_owned()).is_err());
        assert!(ClientId::try_new("a".repeat(64)).is_ok());
    }

    fn id(s: &str) -> Result<ClientId, DomainError> {
        ClientId::try_new(s.to_owned())
    }

    #[test]
    fn metadata_document_url_rules() {
        for ok in [
            "https://example.com/c",
            "https://Example.com/c",
            "https://example.com:443/c",
            "https://app.example.com:8443/a/b.json",
            "https://example.com/c?x=1",
            "https://example.com/c..d/e",
        ] {
            let client_id = id(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
            assert!(client_id.is_metadata_document_url());
        }
        for bad in [
            "http://example.com/c",
            "https://example.com",
            "https://example.com/",
            "https://example.com/?x=1",
            "https://example.com/c#frag",
            "https://example.com/c#",
            "https://user@example.com/c",
            "https://user:pw@example.com/c",
            "https://example.com/./c",
            "https://example.com/a/../c",
            "https://example.com/c/.",
            "https://example.com/c/..",
            "https://example.com/%2e/c",
            "https://example.com/a/%2E%2e/c",
            "https://example.com/c/%2e",
            "https://",
            "https:///c",
            "https://example.com\\c",
            "https://example.com/a/.\t./c",
            "https://example.com/.\n/c",
            "https://exa\tmple.com/c",
            "https://example.com/c ",
            " https://example.com/c",
            "https://example.com/c\r\n",
            "https://exa mple.com/c",
        ] {
            assert!(id(bad).is_err(), "{bad} must be rejected");
        }
        let long_ok = format!("https://example.com/{}", "a".repeat(255 - 20));
        assert_eq!(long_ok.len(), 255);
        assert!(id(&long_ok).is_ok());
        assert!(id(&format!("{long_ok}a")).is_err());
    }

    #[test]
    fn metadata_document_ids_compare_exactly() {
        assert_ne!(
            id("https://Example.com/c").unwrap(),
            id("https://example.com/c").unwrap()
        );
    }

    #[test]
    fn metadata_document_host() {
        assert_eq!(
            id("https://app.example.com:8443/c")
                .unwrap()
                .metadata_document_host()
                .as_deref(),
            Some("app.example.com")
        );
        assert_eq!(
            id("https://APP.Example.com/c")
                .unwrap()
                .metadata_document_host()
                .as_deref(),
            Some("app.example.com")
        );
        let plain = id("abc-1").unwrap();
        assert!(!plain.is_metadata_document_url());
        assert_eq!(plain.metadata_document_host(), None);
    }

    #[test]
    fn client_name_rules() {
        assert!(ClientName::try_new("My App".to_owned()).is_ok());
        assert!(ClientName::try_new(String::new()).is_err());
        assert!(ClientName::try_new("a\nb".to_owned()).is_err());
        assert!(ClientName::try_new("あ".repeat(100)).is_ok());
        assert!(ClientName::try_new("あ".repeat(101)).is_err());
    }
}
