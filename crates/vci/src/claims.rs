//! Claims descriptions (OID4VCI Appendix B.2) and claims path pointers (Appendix C).

use serde::Serialize;

use crate::display::{ClaimDisplay, check_claim_displays};
use crate::error::ConfigurationError;

/// One element of a claims path pointer (OID4VCI Appendix C).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
#[non_exhaustive]
pub enum ClaimPathElement {
    /// An object member, serialized as a string.
    Name(String),
    /// An array index, serialized as a non-negative integer.
    Index(u64),
    /// All elements of an array, serialized as `null`.
    All,
}

impl ClaimPathElement {
    /// An object member.
    pub fn name(name: impl Into<String>) -> Self {
        Self::Name(name.into())
    }

    fn same_kind(&self, other: &Self) -> bool {
        std::mem::discriminant(self) == std::mem::discriminant(other)
    }
}

/// A description of one claim of a credential (`credential_metadata.claims`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[must_use]
pub struct ClaimDescription {
    path: Vec<ClaimPathElement>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mandatory: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    display: Vec<ClaimDisplay>,
}

impl ClaimDescription {
    /// A description of the claim at `path`.
    pub fn new(path: impl IntoIterator<Item = ClaimPathElement>) -> Self {
        Self {
            path: path.into_iter().collect(),
            mandatory: None,
            display: Vec::new(),
        }
    }

    /// Sets `mandatory`, replacing an earlier value.
    pub fn mandatory(mut self, mandatory: bool) -> Self {
        self.mandatory = Some(mandatory);
        self
    }

    /// Appends a display object.
    pub fn display(mut self, display: ClaimDisplay) -> Self {
        self.display.push(display);
        self
    }
}

/// Checks the claims of one configuration in order. For each claim: the shape of the path, a path
/// equal to an earlier one, a path contradicting an earlier one, then its display objects.
/// `mdoc` is true for `mso_mdoc`, whose paths start with a namespace and a name.
pub(crate) fn check_claims(
    mdoc: bool,
    claims: &[ClaimDescription],
) -> Result<(), ConfigurationError> {
    for (i, claim) in claims.iter().enumerate() {
        let path = &claim.path;
        let shape_ok = !path.is_empty()
            && (!mdoc
                || (path.len() >= 2
                    && path[..2]
                        .iter()
                        .all(|e| matches!(e, ClaimPathElement::Name(_)))));
        if !shape_ok {
            return Err(ConfigurationError::InvalidClaimPath);
        }
        let earlier = &claims[..i];
        if earlier.iter().any(|c| c.path == *path) {
            return Err(ConfigurationError::DuplicateClaimPath);
        }
        if earlier.iter().any(|c| contradicts(&c.path, path)) {
            return Err(ConfigurationError::ContradictoryClaimPath);
        }
        check_claim_displays(&claim.display).map_err(ConfigurationError::InvalidDisplay)?;
    }
    Ok(())
}

/// OID4VCI Appendix B.3: the paths share every element before some position, and the elements at
/// that position are of different kinds. Only the first position where they differ can qualify.
fn contradicts(p: &[ClaimPathElement], q: &[ClaimPathElement]) -> bool {
    p.iter()
        .zip(q)
        .find(|(a, b)| a != b)
        .is_some_and(|(a, b)| !a.same_kind(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ClaimPathElement::{All, Index};

    fn n(s: &str) -> ClaimPathElement {
        ClaimPathElement::name(s)
    }

    fn claim(path: impl IntoIterator<Item = ClaimPathElement>) -> ClaimDescription {
        ClaimDescription::new(path)
    }

    #[test]
    fn json() {
        let c = claim([n("address"), n("street")])
            .mandatory(true)
            .display(ClaimDisplay::new("Street").locale("en"));
        assert_eq!(
            serde_json::to_string(&c).unwrap(),
            r#"{"path":["address","street"],"mandatory":true,"display":[{"name":"Street","locale":"en"}]}"#
        );
        assert_eq!(
            serde_json::to_string(&claim([n("a"), Index(0), All])).unwrap(),
            r#"{"path":["a",0,null]}"#
        );
        assert_eq!(
            serde_json::to_string(&claim([n("a")]).mandatory(false)).unwrap(),
            r#"{"path":["a"],"mandatory":false}"#
        );
    }

    #[test]
    fn path_shape() {
        assert_eq!(
            check_claims(false, &[claim([])]),
            Err(ConfigurationError::InvalidClaimPath)
        );
        assert_eq!(
            check_claims(true, &[claim([])]),
            Err(ConfigurationError::InvalidClaimPath)
        );
        assert_eq!(check_claims(false, &[claim([n("a")])]), Ok(()));
        assert_eq!(check_claims(false, &[claim([Index(0)])]), Ok(()));
        // mdoc: at least two elements, the first two are names.
        assert_eq!(
            check_claims(true, &[claim([n("ns")])]),
            Err(ConfigurationError::InvalidClaimPath)
        );
        assert_eq!(
            check_claims(true, &[claim([n("ns"), Index(0)])]),
            Err(ConfigurationError::InvalidClaimPath)
        );
        assert_eq!(
            check_claims(true, &[claim([n("ns"), All])]),
            Err(ConfigurationError::InvalidClaimPath)
        );
        assert_eq!(
            check_claims(true, &[claim([All, n("a")])]),
            Err(ConfigurationError::InvalidClaimPath)
        );
        assert_eq!(check_claims(true, &[claim([n("ns"), n("a")])]), Ok(()));
        assert_eq!(
            check_claims(true, &[claim([n("ns"), n("a"), Index(1)])]),
            Ok(())
        );
    }

    #[test]
    fn duplicate_path() {
        assert_eq!(
            check_claims(
                false,
                &[
                    claim([n("a"), Index(1)]),
                    claim([n("b")]),
                    claim([n("a"), Index(1)])
                ]
            ),
            Err(ConfigurationError::DuplicateClaimPath)
        );
        assert_eq!(
            check_claims(false, &[claim([n("a")]), claim([n("a"), n("b")])]),
            Ok(())
        );
    }

    #[test]
    fn contradictory_path() {
        for (p, q) in [
            (vec![n("a"), All], vec![n("a"), Index(0)]),
            (vec![n("a"), n("b")], vec![n("a"), Index(0)]),
            (vec![n("a"), n("b")], vec![n("a"), All]),
            (vec![n("a"), Index(0), n("x")], vec![n("a"), Index(0), All]),
            (vec![Index(0)], vec![n("a")]),
        ] {
            assert_eq!(
                check_claims(false, &[claim(p.clone()), claim(q.clone())]),
                Err(ConfigurationError::ContradictoryClaimPath),
                "{p:?} {q:?}"
            );
            // Symmetric, so the order of adding does not matter.
            assert_eq!(
                check_claims(false, &[claim(q), claim(p)]),
                Err(ConfigurationError::ContradictoryClaimPath)
            );
        }
        for (p, q) in [
            (vec![n("a"), Index(0)], vec![n("a"), Index(1)]),
            (vec![n("a"), n("b")], vec![n("a"), n("c")]),
            (vec![n("a")], vec![n("a"), n("b")]),
            (vec![n("a"), All], vec![n("a"), All, n("b")]),
            // Differ earlier, so the later kinds do not matter.
            (vec![n("a"), n("b")], vec![n("c"), Index(0)]),
        ] {
            assert_eq!(
                check_claims(false, &[claim(p.clone()), claim(q.clone())]),
                Ok(()),
                "{p:?} {q:?}"
            );
        }
    }

    #[test]
    fn claims_are_checked_in_order_each_fully() {
        // The display error of the first claim comes before the path error of the second.
        let first = claim([n("a")]).display(ClaimDisplay::new(""));
        assert_eq!(
            check_claims(false, &[first, claim([])]),
            Err(ConfigurationError::InvalidDisplay(
                crate::DisplayError::InvalidText
            ))
        );
        // Within a claim: path shape, duplicate, contradiction, then display.
        let dup_with_bad_display = claim([n("a")]).display(ClaimDisplay::new(""));
        assert_eq!(
            check_claims(false, &[claim([n("a")]), dup_with_bad_display]),
            Err(ConfigurationError::DuplicateClaimPath)
        );
        let contra_with_bad_display = claim([n("a"), Index(0)]).display(ClaimDisplay::new(""));
        assert_eq!(
            check_claims(false, &[claim([n("a"), All]), contra_with_bad_display]),
            Err(ConfigurationError::ContradictoryClaimPath)
        );
        assert_eq!(
            check_claims(
                false,
                &[claim([n("a")])
                    .display(ClaimDisplay::new("x").locale("en"))
                    .display(ClaimDisplay::new("y").locale("EN"))]
            ),
            Err(ConfigurationError::InvalidDisplay(
                crate::DisplayError::DuplicateLocale
            ))
        );
    }
}
