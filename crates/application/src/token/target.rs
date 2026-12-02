//! The audience of an access token (RFC 8707): which resource servers it is for.

use komainu_domain::ResourceUri;

use super::error::{InvalidTargetReason, TokenError};

/// Decides the audience of one access token.
///
/// - `requested`: the `resource` values of the token request, raw, in request order.
/// - `implied`: the `locations` of the elements to issue. Used as `requested` when that is empty.
/// - `candidates`: what the grant may be used for.
/// - `allowed`: the client's current allow list. Every value of the audience must be in it.
/// - `requires_audience`: true for a client that gets JWT access tokens.
///
/// Returns the audience without duplicates: the requested values in the order they first
/// appear, or the only candidate when `requested` is empty.
pub(crate) fn resolve_audiences(
    requested: &[String],
    implied: &[ResourceUri],
    candidates: &[ResourceUri],
    allowed: &[ResourceUri],
    requires_audience: bool,
) -> Result<Vec<ResourceUri>, TokenError> {
    let implied_raw: Vec<String>;
    let requested = if requested.is_empty() && !implied.is_empty() {
        implied_raw = implied.iter().map(|u| u.as_str().to_owned()).collect();
        &implied_raw[..]
    } else {
        requested
    };
    let audiences = if requested.is_empty() {
        match candidates {
            [] => Vec::new(),
            [one] => vec![one.clone()],
            _ => return Err(TokenError::InvalidTarget(InvalidTargetReason::Required)),
        }
    } else {
        // Every value is checked before any is compared.
        let mut audiences: Vec<ResourceUri> = Vec::new();
        for raw in requested {
            let uri = ResourceUri::try_new(raw.as_str())
                .map_err(|_| TokenError::InvalidTarget(InvalidTargetReason::InvalidUri))?;
            if !audiences.contains(&uri) {
                audiences.push(uri);
            }
        }
        if audiences.iter().any(|uri| !candidates.contains(uri)) {
            return Err(TokenError::InvalidTarget(
                InvalidTargetReason::NotAllowedForGrant,
            ));
        }
        audiences
    };
    if audiences.iter().any(|uri| !allowed.contains(uri)) {
        return Err(TokenError::InvalidTarget(
            InvalidTargetReason::NoLongerAllowed,
        ));
    }
    if requires_audience && audiences.is_empty() {
        return Err(TokenError::InvalidTarget(
            InvalidTargetReason::JwtRequiresResource,
        ));
    }
    Ok(audiences)
}

/// The audience as one audit value: space separated, empty when there is none.
pub(crate) fn audit_value(audiences: &[ResourceUri]) -> String {
    audiences
        .iter()
        .map(ResourceUri::as_str)
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uri(s: &str) -> ResourceUri {
        ResourceUri::try_new(s).unwrap()
    }

    fn uris(list: &[&str]) -> Vec<ResourceUri> {
        list.iter().map(|s| uri(s)).collect()
    }

    fn raw(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    const A: &str = "https://a.example";
    const B: &str = "https://b.example";
    const C: &str = "https://c.example";

    fn reason(result: Result<Vec<ResourceUri>, TokenError>) -> InvalidTargetReason {
        match result {
            Err(TokenError::InvalidTarget(reason)) => reason,
            other => panic!("expected invalid_target, got {other:?}"),
        }
    }

    #[test]
    fn omitted_with_no_candidate_is_empty() {
        assert_eq!(
            resolve_audiences(&[], &[], &[], &[], false).unwrap(),
            vec![]
        );
    }

    #[test]
    fn omitted_with_one_candidate_is_that_one() {
        let got = resolve_audiences(&[], &[], &uris(&[A]), &uris(&[A]), true).unwrap();
        assert_eq!(got, uris(&[A]));
    }

    #[test]
    fn omitted_with_several_candidates_is_required() {
        let r = resolve_audiences(&[], &[], &uris(&[A, B]), &uris(&[A, B]), false);
        assert_eq!(reason(r), InvalidTargetReason::Required);
    }

    #[test]
    fn requested_values_keep_their_first_order_without_duplicates() {
        let got = resolve_audiences(&raw(&[B, A, B]), &[], &uris(&[A, B]), &uris(&[A, B]), false)
            .unwrap();
        assert_eq!(got, uris(&[B, A]));
    }

    #[test]
    fn an_invalid_value_wins_over_a_value_outside_the_candidates() {
        let r = resolve_audiences(&raw(&[C, ""]), &[], &uris(&[A]), &uris(&[A]), false);
        assert_eq!(reason(r), InvalidTargetReason::InvalidUri);
        let r = resolve_audiences(
            &raw(&["https://a.example/?q=1"]),
            &[],
            &uris(&[A]),
            &uris(&[A]),
            false,
        );
        assert_eq!(reason(r), InvalidTargetReason::InvalidUri);
    }

    #[test]
    fn an_empty_value_is_not_the_same_as_omitting() {
        let r = resolve_audiences(&raw(&[""]), &[], &uris(&[A]), &uris(&[A]), false);
        assert_eq!(reason(r), InvalidTargetReason::InvalidUri);
    }

    #[test]
    fn a_value_outside_the_candidates_is_not_allowed_for_the_grant() {
        let r = resolve_audiences(&raw(&[A, C]), &[], &uris(&[A, B]), &uris(&[A, B, C]), false);
        assert_eq!(reason(r), InvalidTargetReason::NotAllowedForGrant);
        // No candidates at all (an opaque client with an empty allow list).
        let r = resolve_audiences(&raw(&[A]), &[], &[], &[], false);
        assert_eq!(reason(r), InvalidTargetReason::NotAllowedForGrant);
    }

    #[test]
    fn a_trailing_slash_is_a_different_value() {
        let r = resolve_audiences(
            &raw(&["https://a.example/"]),
            &[],
            &uris(&[A]),
            &uris(&[A]),
            false,
        );
        assert_eq!(reason(r), InvalidTargetReason::NotAllowedForGrant);
    }

    #[test]
    fn a_value_removed_from_the_allow_list_is_no_longer_allowed() {
        let candidates = uris(&[A, B]);
        let allowed = uris(&[A]);
        assert_eq!(
            resolve_audiences(&raw(&[A]), &[], &candidates, &allowed, false).unwrap(),
            uris(&[A])
        );
        let r = resolve_audiences(&raw(&[B]), &[], &candidates, &allowed, false);
        assert_eq!(reason(r), InvalidTargetReason::NoLongerAllowed);
        // Omitted: two candidates is checked first.
        let r = resolve_audiences(&[], &[], &candidates, &allowed, false);
        assert_eq!(reason(r), InvalidTargetReason::Required);
        // Omitted with one candidate that was removed.
        let r = resolve_audiences(&[], &[], &uris(&[B]), &allowed, false);
        assert_eq!(reason(r), InvalidTargetReason::NoLongerAllowed);
    }

    #[test]
    fn a_jwt_needs_an_audience() {
        let r = resolve_audiences(&[], &[], &[], &[], true);
        assert_eq!(reason(r), InvalidTargetReason::JwtRequiresResource);
    }

    #[test]
    fn audit_value_is_space_separated() {
        assert_eq!(audit_value(&[]), "");
        assert_eq!(audit_value(&uris(&[A, B])), format!("{A} {B}"));
    }

    #[test]
    fn implied_locations_stand_in_for_an_omitted_resource() {
        let got =
            resolve_audiences(&[], &uris(&[A, B]), &uris(&[A, B]), &uris(&[A, B]), false).unwrap();
        assert_eq!(got, uris(&[A, B]));
        // An explicit resource wins; the locations are not added.
        let got = resolve_audiences(
            &raw(&[A]),
            &uris(&[B]),
            &uris(&[A, B]),
            &uris(&[A, B]),
            false,
        )
        .unwrap();
        assert_eq!(got, uris(&[A]));
    }
}
