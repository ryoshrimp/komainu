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
    /// `request_uri` (RFC 9126 §4).
    pub request_uri: Option<String>,
    /// `request` (RFC 9101). `/par` verifies it as a request object; `/authorize` refuses it.
    pub request: Option<String>,
    /// `response_mode` (OAuth 2.0 Multiple Response Types §2.1, JARM §2.3).
    pub response_mode: Option<String>,
    /// `issuer_state` (OID4VCI 1.0 §5.1.3). Read only when `CredentialDatasets` is set; never
    /// part of [`to_pairs`](Self::to_pairs), because `/par` stores the accepted value apart.
    pub issuer_state: Option<String>,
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
                request_uri,
                request,
                response_mode,
                issuer_state,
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
                "request_uri",
                "request",
                "response_mode",
                "issuer_state",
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
            request_uri,
            request,
            response_mode,
            issuer_state,
            resources,
            duplicated,
        }
    }

    /// The parameters to store for a pushed request: `response_type`, `redirect_uri`,
    /// `scope`, `state`, `code_challenge`, `code_challenge_method`, `authorization_details`,
    /// `dpop_jkt`, `response_mode` (each when present, in this order), then every `resource` in
    /// order. Never `client_id`, `request_uri` or `request`.
    pub fn to_pairs(&self) -> Vec<(String, String)> {
        let singles = [
            ("response_type", &self.response_type),
            ("redirect_uri", &self.redirect_uri),
            ("scope", &self.scope),
            ("state", &self.state),
            ("code_challenge", &self.code_challenge),
            ("code_challenge_method", &self.code_challenge_method),
            ("authorization_details", &self.authorization_details),
            ("dpop_jkt", &self.dpop_jkt),
            ("response_mode", &self.response_mode),
        ];
        singles
            .into_iter()
            .filter_map(|(name, value)| Some((name.to_owned(), value.clone()?)))
            .chain(
                self.resources
                    .iter()
                    .map(|value| ("resource".to_owned(), value.clone())),
            )
            .collect()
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
            .field("request_uri", &Redacted(&self.request_uri))
            .field("request", &Redacted(&self.request))
            .field("response_mode", &self.response_mode)
            .field("issuer_state", &Redacted(&self.issuer_state))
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
    fn debug_hides_request_and_request_uri() {
        let params = AuthorizeParams::from_pairs([
            ("request".to_owned(), "jwt-marker".to_owned()),
            ("request_uri".to_owned(), "uri-marker".to_owned()),
        ]);
        let shown = format!("{params:?}");
        assert!(!shown.contains("marker"), "{shown}");
    }

    #[test]
    fn to_pairs_round_trips_in_order() {
        let pairs: Vec<(String, String)> = [
            ("response_type", "code"),
            ("redirect_uri", "https://app.example/cb"),
            ("scope", "read write"),
            ("state", "xyz"),
            ("code_challenge", "abc"),
            ("code_challenge_method", "S256"),
            ("authorization_details", "[]"),
            ("response_mode", "jwt"),
            ("resource", "https://b.example"),
            ("resource", "https://a.example"),
        ]
        .map(|(n, v)| (n.to_owned(), v.to_owned()))
        .to_vec();
        let mut input = pairs.clone();
        input.push(("client_id".to_owned(), "c".to_owned()));
        input.push(("request_uri".to_owned(), "u".to_owned()));
        input.push(("request".to_owned(), "r".to_owned()));
        let params = AuthorizeParams::from_pairs(input);
        assert_eq!(params.to_pairs(), pairs);
        let again = AuthorizeParams::from_pairs(params.to_pairs());
        assert_eq!(again.to_pairs(), pairs);
        assert_eq!(again.resources, ["https://b.example", "https://a.example"]);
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
