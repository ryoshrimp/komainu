use crate::support::{collect_params, collect_repeated};

/// Query parameters of `GET /authorize`. Empty values are treated as absent, except for
/// `resource`.
#[derive(Debug, Clone, Default)]
pub struct AuthorizeParams {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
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
            resources,
            duplicated,
        }
    }
}
