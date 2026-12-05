//! Credential configurations (OID4VCI §12.2.4 `credential_configurations_supported`, Appendix A).

use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};

use crate::claims::{ClaimDescription, check_claims};
use crate::display::{CredentialDisplay, check_credential_displays, is_plain};
use crate::error::ConfigurationError;

/// One value of `credential_signing_alg_values_supported`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
#[non_exhaustive]
pub enum CredentialSigningAlg {
    /// A JOSE algorithm name (`dc+sd-jwt`), serialized as a string.
    Jose(String),
    /// A COSE algorithm identifier (`mso_mdoc`), serialized as an integer.
    Cose(i64),
}

impl CredentialSigningAlg {
    /// A JOSE algorithm name such as `ES256`.
    pub fn jose(name: impl Into<String>) -> Self {
        Self::Jose(name.into())
    }

    /// A COSE algorithm identifier such as `-7` (ES256).
    pub fn cose(id: i64) -> Self {
        Self::Cose(id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Format {
    SdJwtVc { vct: String },
    MsoMdoc { doctype: String },
}

/// A credential configuration of the Credential Issuer metadata, in the format `dc+sd-jwt`
/// (SD-JWT VC) or `mso_mdoc` (mdoc).
///
/// Values are checked when the metadata is built, not by these methods.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct CredentialConfiguration {
    format: Format,
    scope: Option<String>,
    signing_algs: Option<Vec<CredentialSigningAlg>>,
    proof_signing_algs: Option<Vec<String>>,
    display: Vec<CredentialDisplay>,
    claims: Vec<ClaimDescription>,
}

impl CredentialConfiguration {
    fn new(format: Format) -> Self {
        Self {
            format,
            scope: None,
            signing_algs: None,
            proof_signing_algs: None,
            display: Vec::new(),
            claims: Vec::new(),
        }
    }

    /// `format: "dc+sd-jwt"` with `vct`.
    pub fn sd_jwt_vc(vct: impl Into<String>) -> Self {
        Self::new(Format::SdJwtVc { vct: vct.into() })
    }

    /// `format: "mso_mdoc"` with `doctype`.
    pub fn mso_mdoc(doctype: impl Into<String>) -> Self {
        Self::new(Format::MsoMdoc {
            doctype: doctype.into(),
        })
    }

    /// Sets `scope`, replacing an earlier value.
    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    /// Sets `credential_signing_alg_values_supported`, replacing an earlier value.
    ///
    /// `dc+sd-jwt` takes [`CredentialSigningAlg::Jose`] values and `mso_mdoc` takes
    /// [`CredentialSigningAlg::Cose`] values.
    pub fn credential_signing_algs(
        mut self,
        algs: impl IntoIterator<Item = CredentialSigningAlg>,
    ) -> Self {
        self.signing_algs = Some(algs.into_iter().collect());
        self
    }

    /// Sets `cryptographic_binding_methods_supported` (`jwk` or `cose_key`) and
    /// `proof_types_supported.jwt.proof_signing_alg_values_supported`, replacing an earlier value.
    ///
    /// The two are set together because OID4VCI §12.2.4 requires one when the other is present.
    ///
    /// Only `ES256` and `RS256` are accepted, because they are the algorithms komainu can verify;
    /// `build()` rejects any other name with `ConfigurationError::InvalidProofSigningAlgorithm`.
    pub fn key_binding<I, S>(mut self, proof_signing_algs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.proof_signing_algs = Some(proof_signing_algs.into_iter().map(Into::into).collect());
        self
    }

    /// Appends a display object to `credential_metadata.display`.
    pub fn display(mut self, display: CredentialDisplay) -> Self {
        self.display.push(display);
        self
    }

    /// Appends a claims description to `credential_metadata.claims`.
    pub fn claim(mut self, claim: ClaimDescription) -> Self {
        self.claims.push(claim);
        self
    }

    /// The `vct`, or `None` for `mso_mdoc`.
    #[cfg(feature = "credential-endpoint")]
    pub(crate) fn vct(&self) -> Option<&str> {
        match &self.format {
            Format::SdJwtVc { vct } => Some(vct),
            Format::MsoMdoc { .. } => None,
        }
    }

    /// The `doctype`, or `None` for `dc+sd-jwt`.
    #[cfg(feature = "mso-mdoc")]
    pub(crate) fn doctype(&self) -> Option<&str> {
        match &self.format {
            Format::SdJwtVc { .. } => None,
            Format::MsoMdoc { doctype } => Some(doctype),
        }
    }

    /// The `scope`, if set.
    #[cfg(feature = "credential-endpoint")]
    pub(crate) fn scope_value(&self) -> Option<&str> {
        self.scope.as_deref()
    }

    /// The values of `credential_signing_alg_values_supported`, if set.
    #[cfg(feature = "credential-endpoint")]
    pub(crate) fn signing_algs(&self) -> Option<&[CredentialSigningAlg]> {
        self.signing_algs.as_deref()
    }

    /// The algorithms given to `key_binding`, or `None` without key binding.
    pub(crate) fn proof_signing_algs(&self) -> Option<&[String]> {
        self.proof_signing_algs.as_deref()
    }

    /// Checks the configuration, returning the first error in the order of the design:
    /// `vct` or `doctype`, `scope`, signing algorithms, key binding, display, claims.
    pub(crate) fn check(&self) -> Result<(), ConfigurationError> {
        let mdoc = match &self.format {
            Format::SdJwtVc { vct } => {
                if !is_plain(vct) {
                    return Err(ConfigurationError::InvalidVct);
                }
                false
            }
            Format::MsoMdoc { doctype } => {
                if !is_plain(doctype) {
                    return Err(ConfigurationError::InvalidDoctype);
                }
                true
            }
        };
        if let Some(scope) = &self.scope
            && !is_scope_token(scope)
        {
            return Err(ConfigurationError::InvalidScope);
        }
        if let Some(algs) = &self.signing_algs {
            check_signing_algs(mdoc, algs)?;
        }
        if let Some(algs) = &self.proof_signing_algs {
            check_proof_signing_algs(algs)?;
        }
        check_credential_displays(&self.display).map_err(ConfigurationError::InvalidDisplay)?;
        check_claims(mdoc, &self.claims)
    }
}

/// RFC 6749 §3.3 scope-token: one or more of `%x21 / %x23-5B / %x5D-7E`.
fn is_scope_token(scope: &str) -> bool {
    !scope.is_empty()
        && scope
            .bytes()
            .all(|b| matches!(b, 0x21 | 0x23..=0x5B | 0x5D..=0x7E))
}

/// A JOSE algorithm name usable for a signature: printable ASCII without space, and not `none`
/// or a MAC (`HS256`, `HS384`, `HS512`).
fn is_jose_signature_alg(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| matches!(b, 0x21..=0x7E))
        && !matches!(name, "none" | "HS256" | "HS384" | "HS512")
}

fn check_signing_algs(mdoc: bool, algs: &[CredentialSigningAlg]) -> Result<(), ConfigurationError> {
    if algs.is_empty() {
        return Err(ConfigurationError::InvalidSigningAlgorithm);
    }
    for (i, alg) in algs.iter().enumerate() {
        let valid = match alg {
            CredentialSigningAlg::Jose(name) => !mdoc && is_jose_signature_alg(name),
            CredentialSigningAlg::Cose(_) => mdoc,
        };
        if !valid {
            return Err(ConfigurationError::InvalidSigningAlgorithm);
        }
        if algs[..i].contains(alg) {
            return Err(ConfigurationError::DuplicateSigningAlgorithm);
        }
    }
    Ok(())
}

fn check_proof_signing_algs(algs: &[String]) -> Result<(), ConfigurationError> {
    if algs.is_empty() {
        return Err(ConfigurationError::InvalidProofSigningAlgorithm);
    }
    for (i, alg) in algs.iter().enumerate() {
        if alg.parse::<komainu_jose::Algorithm>().is_err() {
            return Err(ConfigurationError::InvalidProofSigningAlgorithm);
        }
        if algs[..i].contains(alg) {
            return Err(ConfigurationError::DuplicateProofSigningAlgorithm);
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct ProofTypes<'a> {
    jwt: JwtProof<'a>,
}

#[derive(Serialize)]
struct JwtProof<'a> {
    proof_signing_alg_values_supported: &'a [String],
}

#[derive(Serialize)]
struct CredentialMetadata<'a> {
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    display: &'a [CredentialDisplay],
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    claims: &'a [ClaimDescription],
}

impl Serialize for CredentialConfiguration {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        let binding_method = match &self.format {
            Format::SdJwtVc { vct } => {
                map.serialize_entry("format", "dc+sd-jwt")?;
                map.serialize_entry("vct", vct)?;
                "jwk"
            }
            Format::MsoMdoc { doctype } => {
                map.serialize_entry("format", "mso_mdoc")?;
                map.serialize_entry("doctype", doctype)?;
                "cose_key"
            }
        };
        if let Some(scope) = &self.scope {
            map.serialize_entry("scope", scope)?;
        }
        if let Some(algs) = &self.signing_algs {
            map.serialize_entry("credential_signing_alg_values_supported", algs)?;
        }
        if let Some(algs) = &self.proof_signing_algs {
            map.serialize_entry("cryptographic_binding_methods_supported", &[binding_method])?;
            map.serialize_entry(
                "proof_types_supported",
                &ProofTypes {
                    jwt: JwtProof {
                        proof_signing_alg_values_supported: algs,
                    },
                },
            )?;
        }
        if !self.display.is_empty() || !self.claims.is_empty() {
            map.serialize_entry(
                "credential_metadata",
                &CredentialMetadata {
                    display: &self.display,
                    claims: &self.claims,
                },
            )?;
        }
        map.end()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ClaimDisplay, ClaimPathElement, DisplayError};

    fn json(c: &CredentialConfiguration) -> String {
        serde_json::to_string(c).unwrap()
    }

    fn jose(names: &[&str]) -> Vec<CredentialSigningAlg> {
        names
            .iter()
            .map(|n| CredentialSigningAlg::jose(*n))
            .collect()
    }

    #[test]
    fn minimal_json() {
        assert_eq!(
            json(&CredentialConfiguration::sd_jwt_vc(
                "https://credentials.example/identity"
            )),
            r#"{"format":"dc+sd-jwt","vct":"https://credentials.example/identity"}"#
        );
        assert_eq!(
            json(&CredentialConfiguration::mso_mdoc("org.iso.18013.5.1.mDL")),
            r#"{"format":"mso_mdoc","doctype":"org.iso.18013.5.1.mDL"}"#
        );
    }

    #[test]
    fn design_example_json() {
        let identity = CredentialConfiguration::sd_jwt_vc("https://credentials.example/identity")
            .scope("identity")
            .credential_signing_algs([CredentialSigningAlg::jose("ES256")])
            .key_binding(["ES256"])
            .display(
                CredentialDisplay::new("Identity")
                    .locale("en-US")
                    .background_color("#12107c")
                    .text_color("#ffffff"),
            )
            .claim(
                ClaimDescription::new([ClaimPathElement::name("given_name")])
                    .mandatory(true)
                    .display(ClaimDisplay::new("Given name").locale("en-US")),
            );
        assert_eq!(
            json(&identity),
            r##"{"format":"dc+sd-jwt","vct":"https://credentials.example/identity","scope":"identity","credential_signing_alg_values_supported":["ES256"],"cryptographic_binding_methods_supported":["jwk"],"proof_types_supported":{"jwt":{"proof_signing_alg_values_supported":["ES256"]}},"credential_metadata":{"display":[{"name":"Identity","locale":"en-US","background_color":"#12107c","text_color":"#ffffff"}],"claims":[{"path":["given_name"],"mandatory":true,"display":[{"name":"Given name","locale":"en-US"}]}]}}"##
        );
        assert_eq!(identity.check(), Ok(()));

        let mdl = CredentialConfiguration::mso_mdoc("org.iso.18013.5.1.mDL")
            .credential_signing_algs([
                CredentialSigningAlg::cose(-7),
                CredentialSigningAlg::cose(-9),
            ])
            .key_binding(["ES256"])
            .claim(ClaimDescription::new([
                ClaimPathElement::name("org.iso.18013.5.1"),
                ClaimPathElement::name("family_name"),
            ]));
        assert_eq!(
            json(&mdl),
            r#"{"format":"mso_mdoc","doctype":"org.iso.18013.5.1.mDL","credential_signing_alg_values_supported":[-7,-9],"cryptographic_binding_methods_supported":["cose_key"],"proof_types_supported":{"jwt":{"proof_signing_alg_values_supported":["ES256"]}},"credential_metadata":{"claims":[{"path":["org.iso.18013.5.1","family_name"]}]}}"#
        );
        assert_eq!(mdl.check(), Ok(()));
    }

    #[test]
    fn credential_metadata_is_omitted_without_display_and_claims() {
        let c = CredentialConfiguration::sd_jwt_vc("v")
            .scope("a")
            .scope("b");
        assert_eq!(json(&c), r#"{"format":"dc+sd-jwt","vct":"v","scope":"b"}"#);
        let c = c.display(CredentialDisplay::new("n"));
        assert_eq!(
            json(&c),
            r#"{"format":"dc+sd-jwt","vct":"v","scope":"b","credential_metadata":{"display":[{"name":"n"}]}}"#
        );
    }

    #[test]
    fn vct_and_doctype() {
        for bad in ["", "a\nb", "\u{0}"] {
            assert_eq!(
                CredentialConfiguration::sd_jwt_vc(bad).check(),
                Err(ConfigurationError::InvalidVct),
                "{bad:?}"
            );
            assert_eq!(
                CredentialConfiguration::mso_mdoc(bad).check(),
                Err(ConfigurationError::InvalidDoctype),
                "{bad:?}"
            );
        }
        assert_eq!(
            CredentialConfiguration::sd_jwt_vc("urn:example:id").check(),
            Ok(())
        );
    }

    #[test]
    fn scope_token() {
        let check = |s: &str| CredentialConfiguration::sd_jwt_vc("v").scope(s).check();
        for good in ["identity", "a:b/c", "urn:x#y", "[]", "~"] {
            assert_eq!(check(good), Ok(()), "{good}");
        }
        for bad in ["", "a b", "a\"b", "a\\b", "a\tb", "\u{7f}", "日本"] {
            assert_eq!(check(bad), Err(ConfigurationError::InvalidScope), "{bad:?}");
        }
    }

    #[test]
    fn signing_algs_sd_jwt() {
        let check = |a: Vec<CredentialSigningAlg>| {
            CredentialConfiguration::sd_jwt_vc("v")
                .credential_signing_algs(a)
                .check()
        };
        let c = CredentialConfiguration::sd_jwt_vc("v")
            .credential_signing_algs(jose(&["ES256", "EdDSA"]));
        assert_eq!(
            json(&c),
            r#"{"format":"dc+sd-jwt","vct":"v","credential_signing_alg_values_supported":["ES256","EdDSA"]}"#
        );
        assert_eq!(c.check(), Ok(()));
        let invalid = Err(ConfigurationError::InvalidSigningAlgorithm);
        assert_eq!(check(vec![]), invalid);
        assert_eq!(check(vec![CredentialSigningAlg::cose(-7)]), invalid);
        for bad in [
            "",
            "none",
            "HS256",
            "HS384",
            "HS512",
            "ES 256",
            "ES\t256",
            "ES256\n",
            "ＥＳ256",
        ] {
            assert_eq!(check(jose(&[bad])), invalid, "{bad:?}");
        }
        // Case-sensitive: these are not the listed names.
        assert_eq!(check(jose(&["None", "hs256"])), Ok(()));
        assert_eq!(
            check(jose(&["ES256", "ES256"])),
            Err(ConfigurationError::DuplicateSigningAlgorithm)
        );
        // Per element: invalid before duplicate, from the first element.
        assert_eq!(
            check(jose(&["ES256", "ES256", "none"])),
            Err(ConfigurationError::DuplicateSigningAlgorithm)
        );
        assert_eq!(check(jose(&["ES256", "none", "ES256"])), invalid);
    }

    #[test]
    fn signing_algs_mdoc() {
        let check = |a: Vec<CredentialSigningAlg>| {
            CredentialConfiguration::mso_mdoc("d")
                .credential_signing_algs(a)
                .check()
        };
        assert_eq!(
            check(vec![
                CredentialSigningAlg::cose(-7),
                CredentialSigningAlg::cose(-9)
            ]),
            Ok(())
        );
        let invalid = Err(ConfigurationError::InvalidSigningAlgorithm);
        assert_eq!(check(vec![]), invalid);
        assert_eq!(check(jose(&["ES256"])), invalid);
        assert_eq!(
            check(vec![
                CredentialSigningAlg::cose(-7),
                CredentialSigningAlg::jose("ES256")
            ]),
            invalid
        );
        assert_eq!(
            check(vec![
                CredentialSigningAlg::cose(-7),
                CredentialSigningAlg::cose(-7)
            ]),
            Err(ConfigurationError::DuplicateSigningAlgorithm)
        );
    }

    #[test]
    fn key_binding() {
        let check = |a: &[&str]| {
            CredentialConfiguration::mso_mdoc("d")
                .key_binding(a.iter().copied())
                .check()
        };
        assert_eq!(check(&["ES256", "RS256"]), Ok(()));
        let invalid = Err(ConfigurationError::InvalidProofSigningAlgorithm);
        assert_eq!(check(&[]), invalid);
        for bad in [
            "", "none", "HS256", "HS384", "HS512", "a b", "é", "EdDSA", "ES384", "es256",
        ] {
            assert_eq!(check(&[bad]), invalid, "{bad:?}");
        }
        assert_eq!(
            check(&["ES256", "ES256"]),
            Err(ConfigurationError::DuplicateProofSigningAlgorithm)
        );
        assert_eq!(
            check(&["ES256", "ES256", ""]),
            Err(ConfigurationError::DuplicateProofSigningAlgorithm)
        );
        assert_eq!(check(&["ES256", "", "ES256"]), invalid);
        assert_eq!(
            json(
                &CredentialConfiguration::mso_mdoc("d")
                    .key_binding(["ES256"])
                    .key_binding(["RS256"])
            ),
            r#"{"format":"mso_mdoc","doctype":"d","cryptographic_binding_methods_supported":["cose_key"],"proof_types_supported":{"jwt":{"proof_signing_alg_values_supported":["RS256"]}}}"#
        );
    }

    #[test]
    fn key_binding_rejects_control_characters() {
        assert_eq!(
            CredentialConfiguration::sd_jwt_vc("v")
                .key_binding(["ES\u{7}256"])
                .check(),
            Err(ConfigurationError::InvalidProofSigningAlgorithm)
        );
    }

    #[test]
    fn full_credential_display_json_in_configuration() {
        let c = CredentialConfiguration::sd_jwt_vc("v").display(
            CredentialDisplay::new("Identity")
                .locale("en-US")
                .logo(
                    crate::Logo::new(crate::Url::parse("https://a.example/l.png").unwrap())
                        .alt_text("logo"),
                )
                .description("An ID")
                .background_color("#12107c")
                .background_image(crate::Url::parse("https://a.example/bg.png").unwrap())
                .text_color("#ffffff"),
        );
        assert_eq!(c.check(), Ok(()));
        assert_eq!(
            json(&c),
            r##"{"format":"dc+sd-jwt","vct":"v","credential_metadata":{"display":[{"name":"Identity","locale":"en-US","logo":{"uri":"https://a.example/l.png","alt_text":"logo"},"description":"An ID","background_color":"#12107c","background_image":{"uri":"https://a.example/bg.png"},"text_color":"#ffffff"}]}}"##
        );
    }

    #[test]
    fn claims_get_the_format_of_the_configuration() {
        let c = CredentialConfiguration::mso_mdoc("d")
            .claim(ClaimDescription::new([ClaimPathElement::name("a")]));
        assert_eq!(c.check(), Err(ConfigurationError::InvalidClaimPath));
        let c = CredentialConfiguration::sd_jwt_vc("v")
            .claim(ClaimDescription::new([ClaimPathElement::name("a")]));
        assert_eq!(c.check(), Ok(()));
    }

    #[test]
    fn display_errors_are_wrapped() {
        let c = CredentialConfiguration::sd_jwt_vc("v").display(CredentialDisplay::new(""));
        assert_eq!(
            c.check(),
            Err(ConfigurationError::InvalidDisplay(
                DisplayError::InvalidText
            ))
        );
        let c = CredentialConfiguration::sd_jwt_vc("v").claim(
            ClaimDescription::new([ClaimPathElement::name("a")])
                .display(ClaimDisplay::new("n").locale("bad_locale")),
        );
        assert_eq!(
            c.check(),
            Err(ConfigurationError::InvalidDisplay(
                DisplayError::InvalidLocale
            ))
        );
    }

    #[test]
    fn checks_run_in_the_order_of_the_design() {
        // Everything is wrong; fix one thing at a time from the front.
        let c = CredentialConfiguration::sd_jwt_vc("")
            .scope("")
            .credential_signing_algs([])
            .key_binding(Vec::<String>::new())
            .display(CredentialDisplay::new(""))
            .claim(ClaimDescription::new([]));
        assert_eq!(c.check(), Err(ConfigurationError::InvalidVct));
        let mut c = CredentialConfiguration {
            format: Format::SdJwtVc { vct: "v".into() },
            ..c
        };
        assert_eq!(c.check(), Err(ConfigurationError::InvalidScope));
        c.scope = None;
        assert_eq!(c.check(), Err(ConfigurationError::InvalidSigningAlgorithm));
        c.signing_algs = None;
        assert_eq!(
            c.check(),
            Err(ConfigurationError::InvalidProofSigningAlgorithm)
        );
        c.proof_signing_algs = None;
        assert_eq!(
            c.check(),
            Err(ConfigurationError::InvalidDisplay(
                DisplayError::InvalidText
            ))
        );
        c.display.clear();
        assert_eq!(c.check(), Err(ConfigurationError::InvalidClaimPath));
    }
}
