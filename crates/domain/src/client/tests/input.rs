use super::*;

#[test]
fn record_round_trip() {
    let client = confidential();
    let restored = Client::from_record(client.to_record());
    assert_eq!(restored.to_record(), client.to_record());
}

#[test]
fn dpop_bound_access_tokens_defaults_off_and_round_trips() {
    let client = confidential();
    assert!(!client.dpop_bound_access_tokens());
    let mut record = client.to_record();
    record.dpop_bound_access_tokens = true;
    let restored = Client::from_record(record);
    assert!(restored.dpop_bound_access_tokens());
    assert!(restored.to_record().dpop_bound_access_tokens);
}

#[test]
fn access_token_defaults_and_record_round_trip() {
    let client = Client::register(new_client(ClientType::Public), None, now()).unwrap();
    assert_eq!(client.access_token_format(), AccessTokenFormat::Opaque);
    assert!(client.access_token_audiences().is_empty());
    assert_eq!(client.access_token_signing_alg(), SigningAlgorithm::Rs256);

    let mut new = jwt_input(audiences(2));
    new.access_token_signing_alg = SigningAlgorithm::Es256;
    let client = Client::register(new, None, now()).unwrap();
    let restored = Client::from_record(client.to_record());
    assert_eq!(restored.access_token_format(), AccessTokenFormat::Jwt);
    assert_eq!(restored.access_token_audiences(), audiences(2));
    assert_eq!(restored.access_token_signing_alg(), SigningAlgorithm::Es256);
}
