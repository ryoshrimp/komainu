use crate::SdJwtError;

/// A parsed RFC 6901 JSON Pointer that is not the root.
#[derive(Debug, Clone)]
pub(crate) struct Pointer {
    /// The pointer as given, for error messages.
    pub(crate) raw: String,
    pub(crate) tokens: Vec<String>,
}

impl Pointer {
    pub(crate) fn parse(raw: &str) -> Result<Self, SdJwtError> {
        let invalid = || SdJwtError::InvalidPointer {
            pointer: raw.to_owned(),
        };
        if raw.is_empty() {
            return Err(SdJwtError::RootPointer);
        }
        let rest = raw.strip_prefix('/').ok_or_else(invalid)?;
        let tokens = rest
            .split('/')
            .map(|t| unescape(t).ok_or_else(invalid))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            raw: raw.to_owned(),
            tokens,
        })
    }
}

fn unescape(token: &str) -> Option<String> {
    let mut out = String::with_capacity(token.len());
    let mut chars = token.chars();
    while let Some(c) = chars.next() {
        if c == '~' {
            match chars.next()? {
                '0' => out.push('~'),
                '1' => out.push('/'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// Writes tokens back as a pointer string.
pub(crate) fn to_pointer(tokens: &[String]) -> String {
    tokens
        .iter()
        .map(|t| format!("/{}", t.replace('~', "~0").replace('/', "~1")))
        .collect()
}

/// An array index in RFC 6901 form: digits only, no leading zero (except `0`).
pub(crate) fn array_index(token: &str) -> Option<usize> {
    if token.is_empty()
        || !token.bytes().all(|b| b.is_ascii_digit())
        || (token.len() > 1 && token.starts_with('0'))
    {
        return None;
    }
    token.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_unescapes() {
        let p = Pointer::parse("/a~1b/~0c/0").unwrap();
        assert_eq!(p.tokens, ["a/b", "~c", "0"]);
        assert_eq!(to_pointer(&p.tokens), "/a~1b/~0c/0");
    }

    #[test]
    fn rejects_bad_pointers() {
        assert!(matches!(Pointer::parse(""), Err(SdJwtError::RootPointer)));
        for bad in ["a", "/a~", "/a~2", "/~"] {
            assert!(matches!(
                Pointer::parse(bad),
                Err(SdJwtError::InvalidPointer { .. })
            ));
        }
    }

    #[test]
    fn array_indexes() {
        assert_eq!(array_index("0"), Some(0));
        assert_eq!(array_index("12"), Some(12));
        for bad in ["01", "-", "", "a", "1.0", "+1"] {
            assert_eq!(array_index(bad), None);
        }
    }
}
