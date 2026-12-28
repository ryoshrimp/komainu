use super::*;

#[test]
fn verify_secret_is_exact() {
    let client = confidential();
    assert!(client.verify_secret(&secret("s3cret")));
    assert!(!client.verify_secret(&secret("s3cres")));
}

#[test]
fn resolve_redirect_uri_rules() {
    let client = confidential();
    assert_eq!(
        client.resolve_redirect_uri(Some(&uri("https://a.example/cb/"))),
        Err(RedirectUriError::NotRegistered)
    );
    assert_eq!(
        client
            .resolve_redirect_uri(Some(&uri("https://a.example/cb")))
            .unwrap()
            .as_str(),
        "https://a.example/cb"
    );
    assert_eq!(
        client.resolve_redirect_uri(None).unwrap().as_str(),
        "https://a.example/cb"
    );

    let mut new = new_client(ClientType::Confidential);
    new.redirect_uris.push(uri("https://b.example/cb"));
    let two = Client::register(new, Some(secret("x").hash()), now()).unwrap();
    assert_eq!(
        two.resolve_redirect_uri(None),
        Err(RedirectUriError::Missing)
    );
}

#[test]
fn stored_confidential_loopback_client_still_loads_and_resolves() {
    let client = legacy_loopback_confidential();
    assert_eq!(
        client
            .resolve_redirect_uri(Some(&uri("http://127.0.0.1:51234/cb")))
            .unwrap()
            .as_str(),
        "http://127.0.0.1:51234/cb"
    );
}

#[test]
fn resolve_redirect_uri_ignores_loopback_port() {
    let client = loopback_client();
    assert_eq!(
        client
            .resolve_redirect_uri(Some(&uri("http://127.0.0.1:51234/cb")))
            .unwrap()
            .as_str(),
        "http://127.0.0.1:51234/cb"
    );
    assert_eq!(
        client.resolve_redirect_uri(Some(&uri("http://localhost:51234/cb"))),
        Err(RedirectUriError::NotRegistered)
    );
    assert_eq!(
        client.resolve_redirect_uri(None).unwrap().as_str(),
        "http://127.0.0.1/cb"
    );
}

#[test]
fn resolve_scope_rules() {
    let mut new = new_client(ClientType::Confidential);
    new.default_scopes = ScopeSet::empty();
    let client = Client::register(new, Some(secret("x").hash()), now()).unwrap();
    assert_eq!(client.resolve_scope(None), Err(ScopeError::NoDefault));
    assert_eq!(
        client.resolve_scope(Some(&scopes("admin"))),
        Err(ScopeError::NotAllowed)
    );
    assert_eq!(
        client.resolve_scope(Some(&scopes("read"))),
        Ok(scopes("read"))
    );
    assert_eq!(confidential().resolve_scope(None), Ok(scopes("read")));
}

#[test]
fn allows_origin_requires_active_public_registered() {
    let mut client = public_with_origins(&["https://a.example"]).unwrap();
    assert!(client.allows_origin(&origin("https://a.example")));
    assert!(!client.allows_origin(&origin("https://b.example")));
    client.disable(now()).unwrap();
    assert!(!client.allows_origin(&origin("https://a.example")));
}

#[test]
fn response_modes_predicates() {
    use ResponseMode::{Jwt, Query, QueryJwt};
    let any = with_modes(None).unwrap();
    assert!(any.response_modes().is_none());
    assert!(
        [Query, QueryJwt, Jwt]
            .iter()
            .all(|m| any.allows_response_mode(*m))
    );
    assert!(!any.requires_signed_response());
    assert!(!any.declares_signed_response());

    let jwt = with_modes(Some(vec![Jwt])).unwrap();
    assert!(jwt.allows_response_mode(QueryJwt) && jwt.allows_response_mode(Jwt));
    assert!(!jwt.allows_response_mode(Query));
    assert!(jwt.requires_signed_response());
    assert!(jwt.declares_signed_response());

    let query = with_modes(Some(vec![Query])).unwrap();
    assert!(query.allows_response_mode(Query));
    assert!(!query.allows_response_mode(Jwt) && !query.allows_response_mode(QueryJwt));
    assert!(!query.requires_signed_response());
    assert!(!query.declares_signed_response());

    let both = with_modes(Some(vec![Query, Jwt])).unwrap();
    assert!(!both.requires_signed_response());
    assert!(both.declares_signed_response());
    assert_eq!(both.response_modes(), Some(&[Query, Jwt][..]));
    assert_eq!(
        Client::from_record(both.to_record()).response_modes(),
        Some(&[Query, Jwt][..])
    );
}
