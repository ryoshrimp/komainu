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
    /// `nonce` (OpenID Connect Core 1.0 §3.1.2.1). Hidden from `Debug`.
    pub nonce: Option<String>,
    /// `max_age` (OpenID Connect Core 1.0 §3.1.2.1).
    pub max_age: Option<String>,
    /// `acr_values` (OpenID Connect Core 1.0 §3.1.2.1).
    pub acr_values: Option<String>,
    /// `prompt` (OpenID Connect Core 1.0 §3.1.2.1).
    pub prompt: Option<String>,
    /// `login_hint` (OpenID Connect Core 1.0 §3.1.2.1). Hidden from `Debug`.
    pub login_hint: Option<String>,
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
                nonce,
                max_age,
                acr_values,
                prompt,
                login_hint,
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
                "nonce",
                "max_age",
                "acr_values",
                "prompt",
                "login_hint",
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
            nonce,
            max_age,
            acr_values,
            prompt,
            login_hint,
            issuer_state,
            resources,
            duplicated,
        }
    }

    /// The parameters to store for a pushed request: `response_type`, `redirect_uri`,
    /// `scope`, `state`, `code_challenge`, `code_challenge_method`, `authorization_details`,
    /// `dpop_jkt`, `response_mode`, `nonce`, `max_age`, `acr_values`, `prompt`, `login_hint`
    /// (each when present, in this order), then every `resource` in order. Never `client_id`,
    /// `request_uri` or `request`.
    ///
    /// PostgreSQL `jsonb` cannot hold NUL, so a `nonce` or `login_hint` with one is left out,
    /// and so is each such value inside `prompt`. Validation refuses NUL everywhere else.
    pub fn to_pairs(&self) -> Vec<(String, String)> {
        let without_nul = |value: &Option<String>| value.clone().filter(|v| !v.contains('\0'));
        let nonce = without_nul(&self.nonce);
        let login_hint = without_nul(&self.login_hint);
        // `validate_request` ignores unknown `prompt` values, so only those are removed: the
        // others (`login`) must survive.
        let prompt = self
            .prompt
            .as_deref()
            .map(|raw| {
                raw.split(' ')
                    .filter(|value| !value.contains('\0'))
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .filter(|kept| !kept.is_empty());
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
            ("nonce", &nonce),
            ("max_age", &self.max_age),
            ("acr_values", &self.acr_values),
            ("prompt", &prompt),
            ("login_hint", &login_hint),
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
            .field("nonce", &Redacted(&self.nonce))
            .field("max_age", &self.max_age)
            .field("acr_values", &self.acr_values)
            .field("prompt", &self.prompt)
            .field("login_hint", &Redacted(&self.login_hint))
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
    fn debug_hides_nonce_and_login_hint() {
        let params = AuthorizeParams::from_pairs([
            ("nonce".to_owned(), "nonce-marker".to_owned()),
            ("login_hint".to_owned(), "hint-marker".to_owned()),
        ]);
        let shown = format!("{params:?}");
        assert!(!shown.contains("marker"), "{shown}");
    }

    #[test]
    fn to_pairs_leaves_out_values_with_nul() {
        let pairs = |prompt: &str| {
            AuthorizeParams::from_pairs(
                [("nonce", "a\0"), ("prompt", prompt), ("login_hint", "a\0")]
                    .map(|(n, v)| (n.to_owned(), v.to_owned())),
            )
            .to_pairs()
        };
        assert!(pairs("x\0").is_empty());
        assert_eq!(
            pairs("login x\0"),
            [("prompt".to_owned(), "login".to_owned())]
        );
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
            ("nonce", "n"),
            ("max_age", "60"),
            ("acr_values", "a b"),
            ("prompt", "login"),
            ("login_hint", "alice"),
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
