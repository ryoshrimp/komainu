//! The parsing of a `scope` value.

use std::collections::BTreeSet;

use crate::challenge::is_scope_token;

/// Parses a `scope` value (RFC 6749 §3.3): tokens separated by single spaces (U+0020).
/// `None` (absent) gives an empty set. Returns `None` when the value is empty, has an empty
/// token (leading, trailing or repeated spaces) or a character outside
/// `%x21 / %x23-5B / %x5D-7E`.
pub(crate) fn parse_scope(scope: Option<&str>) -> Option<BTreeSet<String>> {
    let Some(scope) = scope else {
        return Some(BTreeSet::new());
    };
    scope
        .split(' ')
        .map(|s| is_scope_token(s).then(|| s.to_owned()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_is_empty() {
        assert_eq!(parse_scope(None), Some(BTreeSet::new()));
    }

    #[test]
    fn splits_on_single_spaces() {
        let want: BTreeSet<String> = ["a", "b"].map(String::from).into();
        assert_eq!(parse_scope(Some("a b")), Some(want));
    }

    #[test]
    fn malformed_is_none() {
        for v in ["a  b", " a", "a ", "", "a\"b"] {
            assert_eq!(parse_scope(Some(v)), None, "{v:?}");
        }
    }
}
