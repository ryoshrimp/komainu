use std::fmt;

use crate::support::{collect_params, collect_repeated};

/// Query parameters of `GET /authorize`. Empty values are treated as absent, except for
/// `resource`.
#[derive(Clone, Default)]
pub struct AuthorizeParams {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    /// `authorization_details` (RFC 9396): the raw JSON. Hidden from `Debug`.
    pub authorization_details: Option<String>,
    /// `dpop_jkt` (RFC 9449 §10): the thumbprint of the key the code is bound to.
    pub dpop_jkt: Option<String>,
    /// Every `resource` (RFC 8707), in order. Unlike the others, empty values are kept and
    /// repetition is allowed.
    pub resources: Vec<String>,
    /// Names of the above parameters that appeared more than once.
    pub duplicated: Vec<&'static str>,
}

impl AuthorizeParams {
    /// Unknown parameters are ignored.
    pub fn from_pairs(pairs: impl IntoIterator<Item = (String, String)>) -> Self {
        let pairs: Vec<(String, String)> = pairs.into_iter().collect();
        let resources = collect_repeated(&pairs, "resource");
        let (
            [
                response_type,
                client_id,
                redirect_uri,
                scope,
                state,
                code_challenge,
                code_challenge_method,
                authorization_details,
                dpop_jkt,
            ],
            duplicated,
        ) = collect_params(
            pairs,
            [
                "response_type",
                "client_id",
                "redirect_uri",
                "scope",
                "state",
                "code_challenge",
                "code_challenge_method",
                "authorization_details",
                "dpop_jkt",
            ],
        );
        Self {
            response_type,
            client_id,
            redirect_uri,
            scope,
            state,
            code_challenge,
            code_challenge_method,
            authorization_details,
            dpop_jkt,
            resources,
            duplicated,
        }
    }
}

/// Prints `Some([REDACTED])` or `None`.
struct Redacted<'a>(&'a Option<String>);

impl fmt::Debug for Redacted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(_) => f.write_str("Some([REDACTED])"),
            None => f.write_str("None"),
        }
    }
}

impl fmt::Debug for AuthorizeParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizeParams")
            .field("response_type", &self.response_type)
            .field("client_id", &self.client_id)
            .field("redirect_uri", &self.redirect_uri)
            .field("scope", &self.scope)
            .field("state", &self.state)
            .field("code_challenge", &self.code_challenge)
            .field("code_challenge_method", &self.code_challenge_method)
            .field(
                "authorization_details",
                &Redacted(&self.authorization_details),
            )
            .field("dpop_jkt", &self.dpop_jkt)
            .field("resources", &self.resources)
            .field("duplicated", &self.duplicated)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_hides_authorization_details() {
        let params = AuthorizeParams::from_pairs([(
            "authorization_details".to_owned(),
            r#"[{"type":"payment","secret-marker":"x"}]"#.to_owned(),
        )]);
        assert!(params.authorization_details.is_some());
        let shown = format!("{params:?}");
        assert!(!shown.contains("secret-marker"), "{shown}");
        assert!(shown.contains("REDACTED"));
    }

    #[test]
    fn repeated_authorization_details_is_duplicated() {
        let pair = || ("authorization_details".to_owned(), "[]".to_owned());
        let params = AuthorizeParams::from_pairs([pair(), pair()]);
        assert_eq!(params.duplicated, vec!["authorization_details"]);
    }

    #[test]
    fn dpop_jkt_is_read_and_repetition_is_duplicated() {
        let pair = |v: &str| ("dpop_jkt".to_owned(), v.to_owned());
        let params = AuthorizeParams::from_pairs([pair("a")]);
        assert_eq!(params.dpop_jkt.as_deref(), Some("a"));
        let params = AuthorizeParams::from_pairs([pair("a"), pair("b")]);
        assert_eq!(params.duplicated, vec!["dpop_jkt"]);
    }
}
