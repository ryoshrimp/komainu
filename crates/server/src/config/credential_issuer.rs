//! `[credential_issuer]`: the OpenID4VCI Credential Issuer that `serve` adds to the router.

use std::collections::BTreeSet;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use komainu::domain::Secret;
use komainu::jose::Kid;
use komainu::jose::jwe::{
    CompressionAlgorithm, ContentEncryptionAlgorithm, DecryptionKey, KeyManagementAlgorithm,
};
use komainu::jose::x509::TrustAnchors;
use komainu::status_list::{Bits, MAX_LEN};
use komainu::vci::IssuanceTime;
use serde::Deserialize;

use super::{Config, ConfigError, invalid};
use crate::credential_data::ConfigurationFormat;

const DEFAULT_ENC: [&str; 2] = ["A128GCM", "A256GCM"];

/// `[credential_issuer]`. Absent: the server is an authorization server only.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CredentialIssuerSection {
    /// Standard base64, 32 bytes or more. Empty: a key is made at every start.
    pub nonce_secret: Secret<String>,
    pub nonce_ttl_secs: u64,
    /// Standard base64, 32 bytes or more. Empty: a key is made at every start (the CLI refuses
    /// to make offers then).
    pub issuer_state_secret: Secret<String>,
    /// How long an `issuer_state` stays valid (1 to 2592000).
    pub issuer_state_ttl_secs: u64,
    /// How long a by reference offer stays served (1 to 86400).
    pub offer_ttl_secs: u64,
    /// 0: no `batch_credential_issuance`. 2 to 100: the batch size.
    pub batch_size: u32,
    /// `"randomized"`, `"rounded"` or `"exact"`: how the times of a Credential are moved back.
    pub issuance_time: String,
    /// 1 to 604800: the window of `"randomized"` or the unit of `"rounded"`.
    pub issuance_time_secs: u64,
    pub deferred: bool,
    pub notification: bool,
    /// PEM file with the trust anchors of Key Attestations. Empty: not accepted.
    pub key_attestation_trust_anchors: String,
    /// Check the `status` of Key Attestations (fetches the Status List over HTTPS).
    pub key_attestation_status_check: bool,
    pub display_name: String,
    pub display_locale: String,
    pub response_encryption: Option<EncryptionSection>,
    pub request_encryption: Option<EncryptionSection>,
    /// `[credential_issuer.status_list]`. Absent: Credentials carry no `status`.
    pub status_list: Option<StatusListSection>,
    pub configurations: Vec<ConfigurationSection>,
}

impl Default for CredentialIssuerSection {
    fn default() -> Self {
        Self {
            nonce_secret: Secret::new(String::new()),
            nonce_ttl_secs: 300,
            issuer_state_secret: Secret::new(String::new()),
            issuer_state_ttl_secs: 86400,
            offer_ttl_secs: 600,
            batch_size: 0,
            issuance_time: "randomized".to_owned(),
            issuance_time_secs: 86400,
            deferred: false,
            notification: false,
            key_attestation_trust_anchors: String::new(),
            key_attestation_status_check: false,
            display_name: String::new(),
            display_locale: String::new(),
            response_encryption: None,
            request_encryption: None,
            status_list: None,
            configurations: Vec::new(),
        }
    }
}

/// `[credential_issuer.status_list]` (Token Status List).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct StatusListSection {
    /// Bits per status: 1, 2, 4 or 8.
    pub bits: u8,
    /// The number of statuses of a new list: 8 to 16777216, and `list_size * bits` a multiple of 8.
    pub list_size: u32,
    /// The `ttl` of Status List Tokens, and how long they are cached (at least 1).
    pub ttl_secs: u64,
    /// The `exp - iat` of Status List Tokens (more than `ttl_secs`).
    pub validity_secs: u64,
}

impl Default for StatusListSection {
    fn default() -> Self {
        Self {
            bits: 1,
            list_size: 1024,
            ttl_secs: 300,
            validity_secs: 86400,
        }
    }
}

/// A checked `[credential_issuer.status_list]`.
#[derive(Debug, Clone)]
pub struct StatusListSettings {
    pub bits: Bits,
    pub list_size: u32,
    pub ttl: Duration,
    pub validity: Duration,
}

/// `[credential_issuer.request_encryption]` and `[credential_issuer.response_encryption]`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptionSection {
    /// A JWK Set file with the private keys (P-256, `ECDH-ES`). Only the request encryption
    /// reads it: the keys of a response are the Wallet's.
    #[serde(default)]
    pub keys: String,
    #[serde(default)]
    pub enc_values: Vec<String>,
    /// `["DEF"]`: accept compressed requests (request encryption) or compress the response when
    /// the Wallet asks (response encryption). Empty: no `zip`.
    #[serde(default)]
    pub zip_values: Vec<String>,
    #[serde(default)]
    pub required: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigurationSection {
    pub id: String,
    /// `dc+sd-jwt` or `mso_mdoc`.
    pub format: String,
    #[serde(default)]
    pub vct: String,
    #[serde(default)]
    pub doctype: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub proof_signing_algs: Vec<String>,
    /// `""`, `optional` or `required`.
    #[serde(default)]
    pub key_attestations: String,
    #[serde(default)]
    pub key_storage: Vec<String>,
    #[serde(default)]
    pub user_authentication: Vec<String>,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub display_locale: String,
    #[serde(default)]
    pub claims: Vec<ClaimSection>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimSection {
    pub path: Vec<String>,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub mandatory: bool,
}

/// A checked `[credential_issuer]`.
pub struct CredentialIssuerSettings {
    /// `server.public_base_url`: the `credential_issuer` of the metadata.
    pub issuer: String,
    pub dpop_iat_leeway: Duration,
    /// `None`: make a key at start.
    pub nonce_key: Option<Secret<Vec<u8>>>,
    pub nonce_ttl: Duration,
    /// `None`: make a key at start.
    pub issuer_state_key: Option<Secret<Vec<u8>>>,
    pub issuer_state_ttl: Duration,
    pub offer_ttl: Duration,
    pub batch_size: Option<u32>,
    pub issuance_time: IssuanceTime,
    pub deferred: bool,
    pub notification: bool,
    pub key_attestation_trust: Option<TrustAnchors>,
    pub key_attestation_status_check: bool,
    pub display: Option<(String, Option<String>)>,
    pub request_encryption: Option<RequestEncryptionSettings>,
    pub response_encryption: Option<ResponseEncryptionSettings>,
    pub status_list: Option<StatusListSettings>,
    pub configurations: Vec<ConfigurationSettings>,
}

pub struct RequestEncryptionSettings {
    pub keys: Vec<DecryptionKey>,
    pub enc_values: Vec<ContentEncryptionAlgorithm>,
    pub zip_values: Vec<CompressionAlgorithm>,
    pub required: bool,
}

pub struct ResponseEncryptionSettings {
    pub enc_values: Vec<ContentEncryptionAlgorithm>,
    pub zip_values: Vec<CompressionAlgorithm>,
    pub required: bool,
}

pub struct ConfigurationSettings {
    pub id: String,
    pub format: ConfigurationFormat,
    /// The `vct` or the `doctype`.
    pub type_value: String,
    pub scope: Option<String>,
    pub proof_signing_algs: Vec<String>,
    pub key_attestations: KeyAttestations,
    pub display: Option<(String, Option<String>)>,
    pub claims: Vec<ClaimSettings>,
}

pub enum KeyAttestations {
    None,
    Optional,
    Required {
        key_storage: Vec<String>,
        user_authentication: Vec<String>,
    },
}

pub struct ClaimSettings {
    pub path: Vec<String>,
    pub display_name: Option<String>,
    pub mandatory: bool,
}

fn non_empty(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

fn range(name: &str, value: u64, min: u64, max: u64) -> Result<Duration, ConfigError> {
    if (min..=max).contains(&value) {
        Ok(Duration::from_secs(value))
    } else {
        Err(invalid(format!(
            "credential_issuer.{name} must be between {min} and {max}"
        )))
    }
}

fn secret_bytes(
    name: &str,
    secret: &Secret<String>,
) -> Result<Option<Secret<Vec<u8>>>, ConfigError> {
    let text = secret.expose_secret_ref().trim();
    if text.is_empty() {
        return Ok(None);
    }
    let bytes = STANDARD.decode(text).map_err(|_| {
        invalid(format!(
            "credential_issuer.{name} must be in standard base64 (see `komainu key generate-encryption-key`)"
        ))
    })?;
    if bytes.len() < 32 {
        return Err(invalid(format!(
            "credential_issuer.{name} must be at least 32 bytes"
        )));
    }
    Ok(Some(Secret::new(bytes)))
}

/// Checks `[credential_issuer]` against the rest of the configuration and reads its files.
/// `None` when the section is absent. Never puts a secret or a private key into a message.
///
/// # Errors
///
/// A [`ConfigError`] naming the item.
pub fn credential_issuer_settings(
    config: &Config,
) -> Result<Option<CredentialIssuerSettings>, ConfigError> {
    let Some(section) = &config.credential_issuer else {
        return Ok(None);
    };
    if !config.signing.enabled() {
        return Err(invalid(
            "[credential_issuer] requires signing.encryption_key (the issuer keys are sealed with it)",
        ));
    }
    if config
        .authorization_details_types
        .iter()
        .any(|definition| definition.detail_type == "openid_credential")
    {
        return Err(invalid(
            "authorization_details_types: openid_credential is defined by [credential_issuer]; remove it",
        ));
    }
    if section.configurations.is_empty() {
        return Err(invalid(
            "credential_issuer.configurations: at least one configuration is required",
        ));
    }
    let nonce_ttl = range("nonce_ttl_secs", section.nonce_ttl_secs, 1, 3600)?;
    let nonce_key = secret_bytes("nonce_secret", &section.nonce_secret)?;
    let issuer_state_key = secret_bytes("issuer_state_secret", &section.issuer_state_secret)?;
    let issuer_state_ttl = range(
        "issuer_state_ttl_secs",
        section.issuer_state_ttl_secs,
        1,
        2_592_000,
    )?;
    let offer_ttl = range("offer_ttl_secs", section.offer_ttl_secs, 1, 86_400)?;
    let batch_size = match section.batch_size {
        0 => None,
        2..=100 => Some(section.batch_size),
        _ => {
            return Err(invalid(
                "credential_issuer.batch_size must be 0 (off) or between 2 and 100",
            ));
        }
    };
    let issuance_secs = range("issuance_time_secs", section.issuance_time_secs, 1, 604_800)?;
    let issuance_secs = time::Duration::try_from(issuance_secs)
        .map_err(|e| invalid(format!("credential_issuer.issuance_time_secs: {e}")))?;
    let issuance_time = match section.issuance_time.as_str() {
        "randomized" => IssuanceTime::Randomized {
            window: issuance_secs,
        },
        "rounded" => IssuanceTime::Rounded {
            unit: issuance_secs,
        },
        "exact" => IssuanceTime::Exact,
        _ => {
            return Err(invalid(
                "credential_issuer.issuance_time must be \"randomized\", \"rounded\" or \"exact\"",
            ));
        }
    };
    let key_attestation_trust = match non_empty(&section.key_attestation_trust_anchors) {
        None => None,
        Some(path) => {
            let pem = std::fs::read_to_string(&path).map_err(|e| {
                invalid(format!(
                    "credential_issuer.key_attestation_trust_anchors: {e}"
                ))
            })?;
            Some(TrustAnchors::from_pem(&pem).map_err(|e| {
                invalid(format!(
                    "credential_issuer.key_attestation_trust_anchors: {e}"
                ))
            })?)
        }
    };

    if section.key_attestation_status_check && key_attestation_trust.is_none() {
        return Err(invalid(
            "credential_issuer.key_attestation_status_check needs credential_issuer.key_attestation_trust_anchors",
        ));
    }

    let request_encryption = match &section.request_encryption {
        None => None,
        Some(encryption) => Some(RequestEncryptionSettings {
            keys: decryption_keys(&encryption.keys)?,
            enc_values: enc_values("request_encryption", &encryption.enc_values)?,
            zip_values: zip_values("request_encryption", &encryption.zip_values)?,
            required: encryption.required,
        }),
    };
    let response_encryption = match &section.response_encryption {
        None => None,
        Some(encryption) => {
            if !encryption.keys.trim().is_empty() {
                return Err(invalid(
                    "credential_issuer.response_encryption.keys is not used: the keys of a response are the Wallet's",
                ));
            }
            Some(ResponseEncryptionSettings {
                enc_values: enc_values("response_encryption", &encryption.enc_values)?,
                zip_values: zip_values("response_encryption", &encryption.zip_values)?,
                required: encryption.required,
            })
        }
    };

    let mut ids = BTreeSet::new();
    let mut configurations: Vec<ConfigurationSettings> = Vec::new();
    for configuration in &section.configurations {
        let settings =
            configuration_settings(configuration, config, key_attestation_trust.is_some())?;
        if !ids.insert(settings.id.clone()) {
            return Err(invalid(format!(
                "credential_issuer.configurations: duplicate id: {}",
                settings.id
            )));
        }
        if let Some(scope) = &settings.scope
            && let Some(other) = configurations.iter().find(|c| {
                c.scope.as_ref() == Some(scope)
                    && (c.format, &c.type_value) != (settings.format, &settings.type_value)
            })
        {
            return Err(invalid(format!(
                "credential_issuer.configurations \"{}\": scope {scope} is already used by \"{}\", which has a different credential type",
                settings.id, other.id
            )));
        }
        configurations.push(settings);
    }
    let anchors = &config.credential_keys;
    for (format, trust_anchors, name) in [
        (
            ConfigurationFormat::SdJwtVc,
            &anchors.sd_jwt_vc_trust_anchors,
            "sd_jwt_vc_trust_anchors",
        ),
        (
            ConfigurationFormat::MsoMdoc,
            &anchors.mdoc_trust_anchors,
            "mdoc_trust_anchors",
        ),
    ] {
        if configurations.iter().any(|c| c.format == format) && trust_anchors.trim().is_empty() {
            return Err(invalid(format!(
                "credential_keys.{name} is required by a configuration of format {}",
                format.as_str()
            )));
        }
    }

    let status_list = section
        .status_list
        .as_ref()
        .map(status_list_settings)
        .transpose()?;
    if status_list.is_some() && anchors.status_list_trust_anchors.trim().is_empty() {
        return Err(invalid(
            "credential_keys.status_list_trust_anchors is required by credential_issuer.status_list",
        ));
    }

    Ok(Some(CredentialIssuerSettings {
        issuer: config.server.public_base_url.clone(),
        dpop_iat_leeway: Duration::from_secs(config.dpop.iat_leeway_secs),
        nonce_key,
        nonce_ttl,
        issuer_state_key,
        issuer_state_ttl,
        offer_ttl,
        batch_size,
        issuance_time,
        deferred: section.deferred,
        notification: section.notification,
        key_attestation_trust,
        key_attestation_status_check: section.key_attestation_status_check,
        display: non_empty(&section.display_name)
            .map(|name| (name, non_empty(&section.display_locale))),
        request_encryption,
        response_encryption,
        status_list,
        configurations,
    }))
}

fn status_list_settings(section: &StatusListSection) -> Result<StatusListSettings, ConfigError> {
    let name = |item: &str| format!("credential_issuer.status_list.{item}");
    let bits = Bits::new(section.bits)
        .ok_or_else(|| invalid(format!("{} must be 1, 2, 4 or 8", name("bits"))))?;
    if !(8..=MAX_LEN).contains(&section.list_size)
        || u64::from(section.list_size) * u64::from(bits.get()) % 8 != 0
    {
        return Err(invalid(format!(
            "{} must be between 8 and {MAX_LEN}, and list_size * bits a multiple of 8",
            name("list_size")
        )));
    }
    if section.ttl_secs < 1 {
        return Err(invalid(format!("{} must be at least 1", name("ttl_secs"))));
    }
    if section.validity_secs <= section.ttl_secs {
        return Err(invalid(format!(
            "{} must be greater than ttl_secs",
            name("validity_secs")
        )));
    }
    Ok(StatusListSettings {
        bits,
        list_size: section.list_size,
        ttl: Duration::from_secs(section.ttl_secs),
        validity: Duration::from_secs(section.validity_secs),
    })
}

fn configuration_settings(
    section: &ConfigurationSection,
    config: &Config,
    has_attestation_anchors: bool,
) -> Result<ConfigurationSettings, ConfigError> {
    let id = section.id.trim();
    if id.is_empty() {
        return Err(invalid("credential_issuer.configurations: id is empty"));
    }
    let name = |item: &str| format!("credential_issuer.configurations \"{id}\": {item}");
    let (format, type_value) = match section.format.as_str() {
        "dc+sd-jwt" => {
            if section.vct.trim().is_empty() {
                return Err(invalid(name("vct is required for dc+sd-jwt")));
            }
            if !section.doctype.trim().is_empty() {
                return Err(invalid(name("doctype must be empty for dc+sd-jwt")));
            }
            (ConfigurationFormat::SdJwtVc, section.vct.trim().to_owned())
        }
        "mso_mdoc" => {
            if section.doctype.trim().is_empty() {
                return Err(invalid(name("doctype is required for mso_mdoc")));
            }
            if !section.vct.trim().is_empty() {
                return Err(invalid(name("vct must be empty for mso_mdoc")));
            }
            (
                ConfigurationFormat::MsoMdoc,
                section.doctype.trim().to_owned(),
            )
        }
        other => {
            return Err(invalid(name(&format!(
                "unknown format: {other} (use dc+sd-jwt or mso_mdoc)"
            ))));
        }
    };
    let scope = non_empty(&section.scope);
    if let Some(scope) = &scope {
        if scope == "openid" {
            return Err(invalid(name("scope must not be openid")));
        }
        if !config.scopes.iter().any(|s| &s.name == scope) {
            return Err(invalid(name(&format!(
                "scope {scope} is not defined in [[scopes]]"
            ))));
        }
    }
    let key_attestations = match section.key_attestations.as_str() {
        "" => {
            if !section.key_storage.is_empty() || !section.user_authentication.is_empty() {
                return Err(invalid(name(
                    "key_storage and user_authentication need key_attestations = \"required\"",
                )));
            }
            KeyAttestations::None
        }
        "optional" | "required" => {
            if section.proof_signing_algs.is_empty() {
                return Err(invalid(name("key_attestations needs proof_signing_algs")));
            }
            if !has_attestation_anchors {
                return Err(invalid(name(
                    "key_attestations needs credential_issuer.key_attestation_trust_anchors",
                )));
            }
            if section.key_attestations == "optional" {
                if !section.key_storage.is_empty() || !section.user_authentication.is_empty() {
                    return Err(invalid(name(
                        "key_storage and user_authentication need key_attestations = \"required\"",
                    )));
                }
                KeyAttestations::Optional
            } else {
                KeyAttestations::Required {
                    key_storage: section.key_storage.clone(),
                    user_authentication: section.user_authentication.clone(),
                }
            }
        }
        other => {
            return Err(invalid(name(&format!(
                "unknown key_attestations: {other} (use \"\", optional or required)"
            ))));
        }
    };
    let mut claims = Vec::new();
    for claim in &section.claims {
        let expected = match format {
            ConfigurationFormat::SdJwtVc => 1..=usize::MAX,
            ConfigurationFormat::MsoMdoc => 2..=2,
        };
        if !expected.contains(&claim.path.len()) || claim.path.iter().any(|p| p.is_empty()) {
            return Err(invalid(name(match format {
                ConfigurationFormat::SdJwtVc => "claims.path needs one or more names",
                ConfigurationFormat::MsoMdoc => "claims.path must be [namespace, element]",
            })));
        }
        claims.push(ClaimSettings {
            path: claim.path.clone(),
            display_name: non_empty(&claim.display_name),
            mandatory: claim.mandatory,
        });
    }
    Ok(ConfigurationSettings {
        id: id.to_owned(),
        format,
        type_value,
        scope,
        proof_signing_algs: section.proof_signing_algs.clone(),
        key_attestations,
        display: non_empty(&section.display_name)
            .map(|display| (display, non_empty(&section.display_locale))),
        claims,
    })
}

fn enc_values(
    section: &str,
    values: &[String],
) -> Result<Vec<ContentEncryptionAlgorithm>, ConfigError> {
    let defaults: Vec<String> = DEFAULT_ENC.iter().map(|v| (*v).to_owned()).collect();
    let values = if values.is_empty() { &defaults } else { values };
    values
        .iter()
        .map(|value| {
            value.parse().map_err(|_| {
                invalid(format!(
                    "credential_issuer.{section}.enc_values: unknown value: {value}"
                ))
            })
        })
        .collect()
}

fn zip_values(section: &str, values: &[String]) -> Result<Vec<CompressionAlgorithm>, ConfigError> {
    values
        .iter()
        .map(|value| {
            value.parse().map_err(|_| {
                invalid(format!(
                    "credential_issuer.{section}.zip_values: unknown value: {value}"
                ))
            })
        })
        .collect()
}

/// P-256 PKCS#8 header up to the 32-byte private scalar (no public key, no parameters).
const P256_PKCS8_PREFIX: [u8; 35] = [
    0x30, 0x41, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x27, 0x30, 0x25, 0x02, 0x01,
    0x01, 0x04, 0x20,
];

/// Reads the private keys of a JWK Set file. Never puts key material into a message.
fn decryption_keys(path: &str) -> Result<Vec<DecryptionKey>, ConfigError> {
    let name = "credential_issuer.request_encryption.keys";
    let path = path.trim();
    if path.is_empty() {
        return Err(invalid(format!("{name} is required")));
    }
    let text = std::fs::read_to_string(path).map_err(|e| invalid(format!("{name}: {e}")))?;
    let set: serde_json::Value =
        serde_json::from_str(&text).map_err(|_| invalid(format!("{name}: not a JWK Set")))?;
    let jwks = set
        .get("keys")
        .and_then(serde_json::Value::as_array)
        .filter(|keys| !keys.is_empty())
        .ok_or_else(|| {
            invalid(format!(
                "{name}: a JWK Set with at least one key is required"
            ))
        })?;
    let mut kids = BTreeSet::new();
    let mut keys = Vec::new();
    for jwk in jwks {
        let text = |member: &str| jwk.get(member).and_then(serde_json::Value::as_str);
        let kid = text("kid")
            .filter(|kid| !kid.is_empty())
            .ok_or_else(|| invalid(format!("{name}: every key needs a kid")))?;
        if !kids.insert(kid.to_owned()) {
            return Err(invalid(format!("{name}: duplicate kid: {kid}")));
        }
        let fail = |what: &str| invalid(format!("{name}: key \"{kid}\": {what}"));
        if text("kty") != Some("EC") || text("crv") != Some("P-256") {
            return Err(fail("only EC P-256 keys are supported"));
        }
        let alg: KeyManagementAlgorithm = text("alg")
            .unwrap_or("ECDH-ES")
            .parse()
            .ok()
            .filter(|alg| *alg != KeyManagementAlgorithm::RsaOaep256)
            .ok_or_else(|| fail("alg must be ECDH-ES, ECDH-ES+A128KW or ECDH-ES+A256KW"))?;
        let d = text("d")
            .and_then(|d| URL_SAFE_NO_PAD.decode(d).ok())
            .filter(|d| d.len() == 32)
            .ok_or_else(|| fail("d (the private key, 32 bytes) is required"))?;
        let mut der = P256_PKCS8_PREFIX.to_vec();
        der.extend_from_slice(&d);
        let key = DecryptionKey::from_pkcs8_der(&Secret::new(der), alg)
            .map_err(|_| fail("not a valid P-256 private key"))?
            .with_kid(Kid::try_new(kid.to_owned()).map_err(|_| fail("invalid kid"))?);
        let public = key.public_jwk();
        for member in ["x", "y"] {
            if text(member)
                .is_some_and(|given| public.get(member).and_then(|v| v.as_str()) != Some(given))
            {
                return Err(fail("x and y do not match d"));
            }
        }
        keys.push(key);
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
