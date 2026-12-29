//! Decides whether the login session satisfies an authorization request (the table in
//! authentication.md). Pure functions only.

use komainu_domain::{Acr, AuthenticationContext, AuthorizationRequest};
use time::{Duration, OffsetDateTime};

use super::AuthorizeErrorCode;

/// How much older than the request a login may be and still count as made for it: the clocks
/// of an identity provider and komainu may differ.
const FRESH_LOGIN_LEEWAY: Duration = Duration::seconds(60);

/// What to do with a request, given the session.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SessionCheck {
    Proceed,
    /// Ask the user to sign in.
    Login,
    /// End the request with this error: `LoginRequired` or
    /// `UnmetAuthenticationRequirements`.
    Reject(AuthorizeErrorCode),
}

/// `session` is the authentication of the valid login session, if there is one.
pub(crate) fn check_session(
    request: &AuthorizationRequest,
    session: Option<&AuthenticationContext>,
    acr_values_supported: &[Acr],
    now: OffsetDateTime,
) -> SessionCheck {
    let requirements = request.authentication_requirements();
    let logged_in_for_request = request.login_completed_at().is_some();
    let fresh = session.filter(|authentication| {
        let auth_time = authentication.auth_time();
        let just_logged_in = logged_in_for_request
            && auth_time >= request.created_at().saturating_sub(FRESH_LOGIN_LEEWAY);
        just_logged_in
            || (!requirements.requires_login()
                && requirements.max_age.is_none_or(|max_age| {
                    now - auth_time <= Duration::seconds(max_age.as_seconds().into())
                }))
    });
    let Some(authentication) = fresh else {
        // A stale session right after a login would ask for a login forever.
        return if requirements.is_silent() || (session.is_some() && logged_in_for_request) {
            SessionCheck::Reject(AuthorizeErrorCode::LoginRequired)
        } else {
            SessionCheck::Login
        };
    };

    let wanted = &requirements.acr_values;
    if wanted.is_empty() || authentication.acr().is_some_and(|acr| wanted.contains(acr)) {
        SessionCheck::Proceed
    } else if !logged_in_for_request
        && !requirements.is_silent()
        && wanted.iter().any(|acr| acr_values_supported.contains(acr))
    {
        SessionCheck::Login
    } else if request.scope().iter().any(|s| s.as_str() == "openid") {
        // OpenID Connect Core 3.1.2.1: `acr_values` is voluntary; the actual `acr` is recorded.
        SessionCheck::Proceed
    } else {
        // RFC 9470 section 5.
        SessionCheck::Reject(AuthorizeErrorCode::UnmetAuthenticationRequirements)
    }
}

#[cfg(test)]
mod tests {
    use komainu_domain::{
        AuthenticationRequirements, AuthorizationDetails, AuthorizationRequestId, ClientId,
        CodeChallenge, CodeChallengeMethod, MaxAge, NewAuthorizationRequest, OpaqueToken,
        PkceChallenge, Prompt, RedirectUri, ScopeSet, Secret,
    };

    use super::*;

    const NOW: OffsetDateTime = OffsetDateTime::UNIX_EPOCH.saturating_add(Duration::days(100));

    fn acr(value: &str) -> Acr {
        Acr::try_new(value.to_owned()).unwrap()
    }

    fn request(
        scope: &str,
        requirements: AuthenticationRequirements,
        logged_in: bool,
    ) -> AuthorizationRequest {
        let token = OpaqueToken::try_new(Secret::new("a".repeat(43))).unwrap();
        let mut request = AuthorizationRequest::create(
            NewAuthorizationRequest {
                id: AuthorizationRequestId::new(uuid::Uuid::from_u128(1)),
                client_id: ClientId::try_new("client".to_owned()).unwrap(),
                redirect_uri: RedirectUri::try_new("https://app.example/cb".to_owned()).unwrap(),
                redirect_uri_provided: true,
                scope: ScopeSet::parse(scope).unwrap(),
                resources: Vec::new(),
                authorization_details: AuthorizationDetails::default(),
                dpop_jkt: None,
                issuer_state: None,
                request_uri_hash: None,
                signed_response: false,
                state: None,
                csrf_token_hash: token.hash(),
                pkce: PkceChallenge::new(
                    CodeChallenge::try_new("A".repeat(43)).unwrap(),
                    CodeChallengeMethod::S256,
                ),
                authentication_requirements: requirements,
            },
            NOW,
            Duration::seconds(600),
        );
        if logged_in {
            request.complete_login(NOW).unwrap();
        }
        request
    }

    fn authenticated(seconds_ago: i64, value: Option<&str>) -> AuthenticationContext {
        AuthenticationContext::try_new(
            NOW - Duration::seconds(seconds_ago),
            value.map(acr),
            Vec::new(),
        )
        .unwrap()
    }

    fn max_age(seconds: u32) -> AuthenticationRequirements {
        AuthenticationRequirements {
            max_age: Some(MaxAge::try_new(seconds).unwrap()),
            ..Default::default()
        }
    }

    fn prompt(value: Prompt) -> AuthenticationRequirements {
        AuthenticationRequirements {
            prompt: vec![value],
            ..Default::default()
        }
    }

    fn acr_values(silent: bool) -> AuthenticationRequirements {
        AuthenticationRequirements {
            acr_values: vec![acr("1"), acr("2")],
            prompt: if silent {
                vec![Prompt::None]
            } else {
                Vec::new()
            },
            ..Default::default()
        }
    }

    const LOGIN_REQUIRED: SessionCheck = SessionCheck::Reject(AuthorizeErrorCode::LoginRequired);
    const UNMET: SessionCheck =
        SessionCheck::Reject(AuthorizeErrorCode::UnmetAuthenticationRequirements);

    fn check(
        request: &AuthorizationRequest,
        session: Option<AuthenticationContext>,
    ) -> SessionCheck {
        check_session(request, session.as_ref(), &[acr("2")], NOW)
    }

    #[test]
    fn silent_requests_without_a_fresh_session_are_rejected() {
        let silent = request("read", prompt(Prompt::None), false);
        assert_eq!(check(&silent, None), LOGIN_REQUIRED);
        let mut requirements = max_age(60);
        requirements.prompt = vec![Prompt::None];
        let silent = request("read", requirements, false);
        assert_eq!(
            check(&silent, Some(authenticated(61, None))),
            LOGIN_REQUIRED
        );
    }

    #[test]
    fn a_stale_session_after_a_login_is_not_asked_again() {
        let done = request("read", max_age(0), true);
        assert_eq!(check(&done, Some(authenticated(61, None))), LOGIN_REQUIRED);
        let done = request("read", prompt(Prompt::Login), true);
        assert_eq!(check(&done, Some(authenticated(61, None))), LOGIN_REQUIRED);
    }

    #[test]
    fn otherwise_the_user_signs_in() {
        let new = request("read", AuthenticationRequirements::default(), false);
        assert_eq!(check(&new, None), SessionCheck::Login);
        // No session, even after a login.
        let done = request("read", AuthenticationRequirements::default(), true);
        assert_eq!(check(&done, None), SessionCheck::Login);
        let forced = request("read", prompt(Prompt::Login), false);
        assert_eq!(
            check(&forced, Some(authenticated(0, None))),
            SessionCheck::Login
        );
    }

    #[test]
    fn max_age_allows_exactly_that_many_seconds() {
        let new = request("read", max_age(60), false);
        assert_eq!(
            check(&new, Some(authenticated(60, None))),
            SessionCheck::Proceed
        );
        assert_eq!(
            check(&new, Some(authenticated(61, None))),
            SessionCheck::Login
        );
        let just_over = authenticated(60, None);
        assert_eq!(
            check_session(&new, Some(&just_over), &[], NOW + Duration::milliseconds(1)),
            SessionCheck::Login
        );
    }

    #[test]
    fn a_login_for_the_request_may_be_60_seconds_older_than_it() {
        for requirements in [max_age(0), prompt(Prompt::Login)] {
            let done = request("read", requirements, true);
            assert_eq!(
                check_session(
                    &done,
                    Some(&authenticated(60, None)),
                    &[],
                    NOW + Duration::seconds(30)
                ),
                SessionCheck::Proceed
            );
            assert_eq!(check(&done, Some(authenticated(61, None))), LOGIN_REQUIRED);
        }
    }

    #[test]
    fn a_met_or_absent_acr_proceeds() {
        let none = request("read", AuthenticationRequirements::default(), false);
        assert_eq!(
            check(&none, Some(authenticated(0, None))),
            SessionCheck::Proceed
        );
        let wanted = request("read", acr_values(false), false);
        assert_eq!(
            check(&wanted, Some(authenticated(0, Some("1")))),
            SessionCheck::Proceed
        );
    }

    #[test]
    fn an_unmet_but_supported_acr_asks_for_a_login_once() {
        let wanted = request("openid", acr_values(false), false);
        assert_eq!(
            check(&wanted, Some(authenticated(0, Some("0")))),
            SessionCheck::Login
        );
        // Already logged in for it, silent, or nothing supported: the scope decides.
        for (logged_in, silent, supported) in [
            (true, false, vec![acr("2")]),
            (false, true, vec![acr("2")]),
            (false, false, Vec::new()),
        ] {
            let session = authenticated(0, None);
            let openid = request("openid", acr_values(silent), logged_in);
            assert_eq!(
                check_session(&openid, Some(&session), &supported, NOW),
                SessionCheck::Proceed
            );
            let plain = request("read", acr_values(silent), logged_in);
            assert_eq!(
                check_session(&plain, Some(&session), &supported, NOW),
                UNMET
            );
        }
    }
}
