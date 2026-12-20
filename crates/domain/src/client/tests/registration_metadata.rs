use super::*;

#[test]
fn language_tag_is_case_insensitive() {
    let lower = LanguageTag::try_new("ja".to_owned()).unwrap();
    assert_eq!(lower, LanguageTag::try_new("JA".to_owned()).unwrap());
    assert_eq!(lower.as_str(), "ja");
    for bad in ["", "-ja", "ja-", "j a", "あ", &"a".repeat(36)] {
        assert!(LanguageTag::try_new(bad.to_owned()).is_err(), "{bad}");
    }
}

#[test]
fn https_url_rules() {
    assert!(HttpsUrl::try_new("https://a.example/x".to_owned()).is_ok());
    for bad in [
        "http://a.example/",
        "https://a.example/#f",
        "a",
        "https://a b/",
    ] {
        assert!(HttpsUrl::try_new(bad.to_owned()).is_err(), "{bad}");
    }
}

#[test]
fn registration_metadata_round_trips_through_json() {
    let metadata = dynamic_registration("アプリ").metadata;
    let json = serde_json::to_string(&metadata).unwrap();
    assert_eq!(
        serde_json::from_str::<RegistrationMetadata>(&json).unwrap(),
        metadata
    );
    // Invalid values do not deserialize.
    assert!(serde_json::from_str::<LanguageTag>("\"-x\"").is_err());
}
