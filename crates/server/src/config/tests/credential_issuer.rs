use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use komainu::jose::jwe::CompressionAlgorithm;

use super::*;
use crate::config::credential_issuer::{decryption_keys, zip_values};

fn issuer_config(extra: &str) -> Result<Config, ConfigError> {
    let base = format!(
        "{}\n[signing]\nencryption_key = \"{KEY}\"\n",
        EXAMPLE
            .replace("[signing]\n", "")
            .replace("[credential_keys]\n", "")
    );
    load_text(&format!("{base}\n{extra}\n"))
}

const SD_JWT_ISSUER: &str = r#"
[credential_keys]
sd_jwt_vc_trust_anchors = "/dev/null"
[credential_issuer]
[[credential_issuer.configurations]]
id = "pid"
format = "dc+sd-jwt"
vct = "https://issuer.example/pid"
"#;

#[test]
fn credential_issuer_is_off_without_the_section() {
    let config = issuer_config("").expect("valid");
    assert!(credential_issuer_settings(&config).expect("ok").is_none());
}

#[test]
fn credential_issuer_requires_the_encryption_key() {
    let file = format!(
        "{}\n{SD_JWT_ISSUER}\n",
        EXAMPLE
            .replace("[signing]\n", "")
            .replace("[credential_keys]\n", "")
    );
    let error = load_text(&file).expect_err("rejected").to_string();
    assert!(error.contains("signing.encryption_key"), "{error}");
}

#[test]
fn credential_issuer_minimal_is_accepted() {
    let config = issuer_config(SD_JWT_ISSUER).expect("valid");
    let settings = credential_issuer_settings(&config)
        .expect("ok")
        .expect("some");
    assert_eq!(settings.configurations.len(), 1);
    assert_eq!(settings.batch_size, None);
}

#[test]
fn credential_issuer_shares_a_scope_between_configurations_of_one_type() {
    let text = format!(
        "{SD_JWT_ISSUER}scope = \"read\"\n[[credential_issuer.configurations]]\nid = \"b\"\nformat = \"dc+sd-jwt\"\nvct = \"https://issuer.example/pid\"\nscope = \"read\"\n"
    );
    let config = issuer_config(&text).expect("valid");
    let settings = credential_issuer_settings(&config)
        .expect("ok")
        .expect("some");
    assert_eq!(settings.configurations.len(), 2);
}

#[test]
fn credential_issuer_issuance_time() {
    use komainu::vci::IssuanceTime;
    use time::Duration;
    let settings = |extra: &str| {
        let text = SD_JWT_ISSUER.replace(
            "[credential_issuer]\n",
            &format!("[credential_issuer]\n{extra}\n"),
        );
        let config = issuer_config(&text).expect("valid");
        credential_issuer_settings(&config)
            .expect("ok")
            .expect("some")
            .issuance_time
    };
    assert_eq!(
        settings(""),
        IssuanceTime::Randomized {
            window: Duration::seconds(86400)
        }
    );
    assert_eq!(
        settings("issuance_time = \"rounded\"\nissuance_time_secs = 3600"),
        IssuanceTime::Rounded {
            unit: Duration::hours(1)
        }
    );
    assert_eq!(settings("issuance_time = \"exact\""), IssuanceTime::Exact);
}

#[test]
fn credential_issuer_rejections() {
    let cases: [(&str, &str); 33] = [
        ("[credential_issuer]\n", "at least one configuration"),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\nbatch_size = 1\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
            "batch_size",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\nbatch_size = 101\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
            "batch_size",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\nissuance_time = \"random\"\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
            "issuance_time must be",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\nissuance_time = \"Exact\"\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
            "issuance_time must be",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\nissuance_time_secs = 0\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
            "issuance_time_secs",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\nissuance_time = \"exact\"\nissuance_time_secs = 0\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
            "issuance_time_secs",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\nissuance_time_secs = 604801\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
            "issuance_time_secs",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\nnonce_secret = \"AAAA\"\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
            "nonce_secret",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"w\"\n",
            "duplicate id",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\n",
            "vct is required",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\ndoctype=\"d\"\n",
            "doctype must be empty",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"mso_mdoc\"\ndoctype=\"d\"\n",
            "mdoc_trust_anchors",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\nscope=\"nope\"\n",
            "not defined in [[scopes]]",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\nkey_attestations=\"required\"\nproof_signing_algs=[\"ES256\"]\n",
            "key_attestation_trust_anchors",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\nkey_storage=[\"x\"]\n",
            "key_attestations",
        ),
        (
            "[[authorization_details_types]]\ntype=\"openid_credential\"\ndescription=\"d\"\n[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
            "openid_credential",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\nissuer_state_secret = \"!!\"\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
            "issuer_state_secret",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\nissuer_state_secret = \"AAAA\"\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
            "issuer_state_secret",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\nissuer_state_ttl_secs = 0\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
            "issuer_state_ttl_secs",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\nissuer_state_ttl_secs = 2592001\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
            "issuer_state_ttl_secs",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\noffer_ttl_secs = 0\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
            "offer_ttl_secs",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\noffer_ttl_secs = 86401\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
            "offer_ttl_secs",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\nstatus_list_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[credential_issuer.status_list]\nbits = 3\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
            "status_list.bits",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\nstatus_list_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[credential_issuer.status_list]\nbits = 0\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
            "status_list.bits",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\nstatus_list_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[credential_issuer.status_list]\nlist_size = 4\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
            "status_list.list_size",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\nstatus_list_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[credential_issuer.status_list]\nlist_size = 16777217\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
            "status_list.list_size",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\nstatus_list_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[credential_issuer.status_list]\nbits = 2\nlist_size = 9\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
            "status_list.list_size",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\nstatus_list_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[credential_issuer.status_list]\nttl_secs = 0\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
            "status_list.ttl_secs",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\nstatus_list_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[credential_issuer.status_list]\nttl_secs = 300\nvalidity_secs = 300\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
            "status_list.validity_secs",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[credential_issuer.status_list]\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
            "status_list_trust_anchors",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\nstatus_list_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[credential_issuer.status_list]\nunknown = 1\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
            "unknown",
        ),
        (
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\nscope=\"read\"\n[[credential_issuer.configurations]]\nid=\"b\"\nformat=\"dc+sd-jwt\"\nvct=\"w\"\nscope=\"read\"\n",
            "scope read is already used by \"a\"",
        ),
    ];
    for (extra, expected) in cases {
        let error = issuer_config(extra).expect_err(extra).to_string();
        assert!(error.contains(expected), "{expected}: {error}");
    }
}

fn keys_file(name: &str, jwk: &serde_json::Value) -> String {
    let path =
        std::env::temp_dir().join(format!("komainu-jwks-{}-{name}.json", std::process::id()));
    std::fs::write(&path, serde_json::json!({ "keys": [jwk] }).to_string()).expect("write");
    path.to_string_lossy().into_owned()
}

fn jwk(extra: serde_json::Value) -> serde_json::Value {
    let mut jwk = serde_json::json!({
        "kty": "EC", "crv": "P-256", "kid": "k1",
        "d": URL_SAFE_NO_PAD.encode([7u8; 32]),
    });
    jwk.as_object_mut()
        .expect("object")
        .extend(extra.as_object().expect("object").clone());
    jwk
}

fn error(name: &str, jwk: &serde_json::Value) -> String {
    decryption_keys(&keys_file(name, jwk))
        .expect_err("rejected")
        .to_string()
}

#[test]
fn zip_values_read_def_only() {
    assert!(zip_values("request_encryption", &[]).unwrap().is_empty());
    assert_eq!(
        zip_values("request_encryption", &["DEF".to_owned()]).unwrap(),
        [CompressionAlgorithm::Deflate]
    );
    for bad in ["def", "GZ"] {
        let message = zip_values("request_encryption", &[bad.to_owned()])
            .expect_err("rejected")
            .to_string();
        assert!(
            message.contains(&format!(
                "credential_issuer.request_encryption.zip_values: unknown value: {bad}"
            )),
            "{message}"
        );
    }
}

#[test]
fn alg_defaults_to_ecdh_es() {
    let keys = decryption_keys(&keys_file("default", &jwk(serde_json::json!({})))).expect("ok");
    assert_eq!(keys.len(), 1);
}

#[test]
fn rsa_oaep_and_other_curves_are_rejected() {
    let rsa = jwk(serde_json::json!({ "alg": "RSA-OAEP-256" }));
    assert!(error("rsa", &rsa).contains("alg must be"));
    let curve = jwk(serde_json::json!({ "crv": "P-384" }));
    assert!(error("curve", &curve).contains("P-256"));
    let kty = jwk(serde_json::json!({ "kty": "RSA" }));
    assert!(error("kty", &kty).contains("P-256"));
}
