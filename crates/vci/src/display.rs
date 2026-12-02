//! Display objects of the issuer, the credential configurations and their claims.

use serde::{Serialize, Serializer};
use url::Url;

use crate::error::DisplayError;

fn serialize_url<S: Serializer>(url: &Url, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(url.as_str())
}

/// A logo (OID4VCI Appendix B.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[must_use]
pub struct Logo {
    #[serde(serialize_with = "serialize_url")]
    uri: Url,
    #[serde(skip_serializing_if = "Option::is_none")]
    alt_text: Option<String>,
}

impl Logo {
    /// A logo at `uri`, which must be an `https` or `data` URL.
    pub fn new(uri: Url) -> Self {
        Self {
            uri,
            alt_text: None,
        }
    }

    /// Sets the alternative text, replacing an earlier value.
    pub fn alt_text(mut self, alt_text: impl Into<String>) -> Self {
        self.alt_text = Some(alt_text.into());
        self
    }

    fn check(&self) -> Result<(), DisplayError> {
        check_image_uri(&self.uri)?;
        self.alt_text.as_deref().map_or(Ok(()), check_text)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct BackgroundImage {
    #[serde(serialize_with = "serialize_url")]
    uri: Url,
}

/// A display object of the issuer (`display` of the Credential Issuer metadata).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[must_use]
pub struct IssuerDisplay {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    locale: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    logo: Option<Logo>,
}

impl IssuerDisplay {
    /// A display object with the name of the issuer.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            locale: None,
            logo: None,
        }
    }

    /// Sets the locale (a BCP 47 language tag), replacing an earlier value.
    pub fn locale(mut self, locale: impl Into<String>) -> Self {
        self.locale = Some(locale.into());
        self
    }

    /// Sets the logo, replacing an earlier value.
    pub fn logo(mut self, logo: Logo) -> Self {
        self.logo = Some(logo);
        self
    }

    fn check(&self) -> Result<(), DisplayError> {
        check_text(&self.name)?;
        check_locale(self.locale.as_deref())?;
        self.logo.as_ref().map_or(Ok(()), Logo::check)
    }
}

/// A display object of a credential configuration (`credential_metadata.display`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[must_use]
pub struct CredentialDisplay {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    locale: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    logo: Option<Logo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    background_color: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    background_image: Option<BackgroundImage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    text_color: Option<String>,
}

impl CredentialDisplay {
    /// A display object with the name of the credential.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            locale: None,
            logo: None,
            description: None,
            background_color: None,
            background_image: None,
            text_color: None,
        }
    }

    /// Sets the locale (a BCP 47 language tag), replacing an earlier value.
    pub fn locale(mut self, locale: impl Into<String>) -> Self {
        self.locale = Some(locale.into());
        self
    }

    /// Sets the logo, replacing an earlier value.
    pub fn logo(mut self, logo: Logo) -> Self {
        self.logo = Some(logo);
        self
    }

    /// Sets the description, replacing an earlier value.
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Sets the background color, replacing an earlier value. The value is not checked as a CSS color.
    pub fn background_color(mut self, color: impl Into<String>) -> Self {
        self.background_color = Some(color.into());
        self
    }

    /// Sets `background_image.uri`, which must be an `https` or `data` URL, replacing an earlier value.
    pub fn background_image(mut self, uri: Url) -> Self {
        self.background_image = Some(BackgroundImage { uri });
        self
    }

    /// Sets the text color, replacing an earlier value. The value is not checked as a CSS color.
    pub fn text_color(mut self, color: impl Into<String>) -> Self {
        self.text_color = Some(color.into());
        self
    }

    fn check(&self) -> Result<(), DisplayError> {
        check_text(&self.name)?;
        check_locale(self.locale.as_deref())?;
        self.logo.as_ref().map_or(Ok(()), Logo::check)?;
        self.description.as_deref().map_or(Ok(()), check_text)?;
        self.background_color
            .as_deref()
            .map_or(Ok(()), check_color)?;
        if let Some(image) = &self.background_image {
            check_image_uri(&image.uri)?;
        }
        self.text_color.as_deref().map_or(Ok(()), check_color)
    }
}

/// A display object of a claim (`display` of a claims description).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[must_use]
pub struct ClaimDisplay {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    locale: Option<String>,
}

impl ClaimDisplay {
    /// A display object with the name of the claim.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            locale: None,
        }
    }

    /// Sets the locale (a BCP 47 language tag), replacing an earlier value.
    pub fn locale(mut self, locale: impl Into<String>) -> Self {
        self.locale = Some(locale.into());
        self
    }

    fn check(&self) -> Result<(), DisplayError> {
        check_text(&self.name)?;
        check_locale(self.locale.as_deref())
    }
}

/// Checks the display objects of the issuer in order (OID4VCI §12.2.4 `display`).
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "called by build() of the metadata")
)]
pub(crate) fn check_issuer_displays(displays: &[IssuerDisplay]) -> Result<(), DisplayError> {
    check_list(displays, IssuerDisplay::check, |d| d.locale.as_deref())
}

/// Checks the display objects of a credential configuration in order.
pub(crate) fn check_credential_displays(
    displays: &[CredentialDisplay],
) -> Result<(), DisplayError> {
    check_list(displays, CredentialDisplay::check, |d| d.locale.as_deref())
}

/// Checks the display objects of a claim in order.
pub(crate) fn check_claim_displays(displays: &[ClaimDisplay]) -> Result<(), DisplayError> {
    check_list(displays, ClaimDisplay::check, |d| d.locale.as_deref())
}

/// Checks each element's fields, then that its locale is new, before going on to the next element.
fn check_list<T>(
    list: &[T],
    check: impl Fn(&T) -> Result<(), DisplayError>,
    locale: impl Fn(&T) -> Option<&str>,
) -> Result<(), DisplayError> {
    let mut seen: Vec<Option<String>> = Vec::new();
    for item in list {
        check(item)?;
        let key = locale(item).map(str::to_ascii_lowercase);
        if seen.contains(&key) {
            return Err(DisplayError::DuplicateLocale);
        }
        seen.push(key);
    }
    Ok(())
}

/// A name, description or alternative text: non-empty and without control characters.
fn check_text(text: &str) -> Result<(), DisplayError> {
    if is_plain(text) {
        Ok(())
    } else {
        Err(DisplayError::InvalidText)
    }
}

fn check_color(color: &str) -> Result<(), DisplayError> {
    if is_plain(color) {
        Ok(())
    } else {
        Err(DisplayError::InvalidColor)
    }
}

/// Non-empty and without control characters.
pub(crate) fn is_plain(text: &str) -> bool {
    !text.is_empty() && !text.chars().any(char::is_control)
}

fn check_locale(locale: Option<&str>) -> Result<(), DisplayError> {
    let Some(locale) = locale else {
        return Ok(());
    };
    let valid = locale.split('-').all(|part| {
        (1..=8).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_alphanumeric())
    });
    if valid {
        Ok(())
    } else {
        Err(DisplayError::InvalidLocale)
    }
}

fn check_image_uri(uri: &Url) -> Result<(), DisplayError> {
    if matches!(uri.scheme(), "https" | "data") {
        Ok(())
    } else {
        Err(DisplayError::InvalidImageUri)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn issuer_display_json() {
        let display = IssuerDisplay::new("Example Issuer")
            .locale("en-US")
            .logo(Logo::new(url("https://issuer.example/logo.png")).alt_text("Example logo"));
        assert_eq!(
            serde_json::to_string(&display).unwrap(),
            r#"{"name":"Example Issuer","locale":"en-US","logo":{"uri":"https://issuer.example/logo.png","alt_text":"Example logo"}}"#
        );
        assert_eq!(
            serde_json::to_string(&IssuerDisplay::new("x")).unwrap(),
            r#"{"name":"x"}"#
        );
    }

    #[test]
    fn credential_display_json_in_output_order() {
        let display = CredentialDisplay::new("Identity")
            .text_color("#ffffff")
            .background_image(url("https://issuer.example/bg.png"))
            .background_color("#12107c")
            .description("An ID")
            .logo(Logo::new(url("https://issuer.example/l.png")))
            .locale("en-US");
        assert_eq!(
            serde_json::to_string(&display).unwrap(),
            r##"{"name":"Identity","locale":"en-US","logo":{"uri":"https://issuer.example/l.png"},"description":"An ID","background_color":"#12107c","background_image":{"uri":"https://issuer.example/bg.png"},"text_color":"#ffffff"}"##
        );
    }

    #[test]
    fn claim_display_json() {
        assert_eq!(
            serde_json::to_string(&ClaimDisplay::new("Street").locale("en")).unwrap(),
            r#"{"name":"Street","locale":"en"}"#
        );
    }

    #[test]
    fn setters_replace_earlier_values() {
        let display = ClaimDisplay::new("a").locale("en").locale("ja");
        assert_eq!(
            serde_json::to_string(&display).unwrap(),
            r#"{"name":"a","locale":"ja"}"#
        );
    }

    #[test]
    fn text_rejects_empty_and_control() {
        for bad in ["", "a\nb", "\u{7f}", "\u{0}x"] {
            assert_eq!(
                check_issuer_displays(&[IssuerDisplay::new(bad)]),
                Err(DisplayError::InvalidText),
                "{bad:?}"
            );
        }
        assert_eq!(
            check_credential_displays(&[CredentialDisplay::new("n").description("")]),
            Err(DisplayError::InvalidText)
        );
        assert_eq!(
            check_issuer_displays(&[IssuerDisplay::new("n")
                .logo(Logo::new(url("https://a.example/l")).alt_text("x\ty"))]),
            Err(DisplayError::InvalidText)
        );
        assert_eq!(
            check_claim_displays(&[ClaimDisplay::new("")]),
            Err(DisplayError::InvalidText)
        );
        assert_eq!(
            check_claim_displays(&[ClaimDisplay::new("日本語 name")]),
            Ok(())
        );
    }

    #[test]
    fn locale_shape() {
        for good in ["en", "en-US", "zh-Hant-TW", "x-private1", "a-b-c"] {
            assert_eq!(
                check_claim_displays(&[ClaimDisplay::new("n").locale(good)]),
                Ok(()),
                "{good}"
            );
        }
        for bad in [
            "",
            "-",
            "en-",
            "-US",
            "en_US",
            "en US",
            "toolongsub",
            "日本",
        ] {
            assert_eq!(
                check_claim_displays(&[ClaimDisplay::new("n").locale(bad)]),
                Err(DisplayError::InvalidLocale),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn duplicate_locale_ignores_ascii_case_and_counts_none() {
        let dup = |a: Option<&str>, b: Option<&str>| {
            let make = |l: Option<&str>| match l {
                Some(l) => ClaimDisplay::new("n").locale(l),
                None => ClaimDisplay::new("n"),
            };
            check_claim_displays(&[make(a), make(b)])
        };
        assert_eq!(
            dup(Some("en-US"), Some("en-us")),
            Err(DisplayError::DuplicateLocale)
        );
        assert_eq!(dup(None, None), Err(DisplayError::DuplicateLocale));
        assert_eq!(dup(Some("en"), Some("ja")), Ok(()));
        assert_eq!(dup(None, Some("en")), Ok(()));
        // The same rule for the other two lists.
        assert_eq!(
            check_issuer_displays(&[IssuerDisplay::new("a"), IssuerDisplay::new("b")]),
            Err(DisplayError::DuplicateLocale)
        );
        assert_eq!(
            check_credential_displays(&[
                CredentialDisplay::new("a").locale("en"),
                CredentialDisplay::new("b").locale("EN"),
            ]),
            Err(DisplayError::DuplicateLocale)
        );
    }

    #[test]
    fn image_uri_scheme() {
        for good in ["https://a.example/l.png", "data:image/png;base64,AAAA"] {
            assert_eq!(
                check_issuer_displays(&[IssuerDisplay::new("n").logo(Logo::new(url(good)))]),
                Ok(()),
                "{good}"
            );
            assert_eq!(
                check_credential_displays(&[
                    CredentialDisplay::new("n").background_image(url(good))
                ]),
                Ok(())
            );
        }
        for bad in [
            "http://a.example/l.png",
            "ftp://a.example/l",
            "file:///l.png",
        ] {
            assert_eq!(
                check_issuer_displays(&[IssuerDisplay::new("n").logo(Logo::new(url(bad)))]),
                Err(DisplayError::InvalidImageUri),
                "{bad}"
            );
            assert_eq!(
                check_credential_displays(
                    &[CredentialDisplay::new("n").background_image(url(bad))]
                ),
                Err(DisplayError::InvalidImageUri)
            );
        }
    }

    #[test]
    fn color_rejects_empty_and_control_only() {
        assert_eq!(
            check_credential_displays(&[CredentialDisplay::new("n").background_color("")]),
            Err(DisplayError::InvalidColor)
        );
        assert_eq!(
            check_credential_displays(&[CredentialDisplay::new("n").text_color("red\n")]),
            Err(DisplayError::InvalidColor)
        );
        // Not checked as a CSS color.
        assert_eq!(
            check_credential_displays(&[CredentialDisplay::new("n")
                .background_color("not a color")
                .text_color("#12107c")]),
            Ok(())
        );
    }

    #[test]
    fn fields_are_checked_in_output_order() {
        // Every field is bad; peel them off from the last one to see the order.
        let bad = || {
            CredentialDisplay::new("")
                .locale("")
                .logo(Logo::new(url("http://a.example/l")).alt_text(""))
                .description("")
                .background_color("")
                .background_image(url("http://a.example/b"))
                .text_color("")
        };
        let check = |d: CredentialDisplay| check_credential_displays(&[d]);
        assert_eq!(check(bad()), Err(DisplayError::InvalidText)); // name
        let d = CredentialDisplay {
            name: "n".into(),
            ..bad()
        };
        assert_eq!(check(d), Err(DisplayError::InvalidLocale));
        let d = CredentialDisplay {
            name: "n".into(),
            locale: None,
            ..bad()
        };
        assert_eq!(check(d), Err(DisplayError::InvalidImageUri)); // logo uri
        let mut d = CredentialDisplay {
            name: "n".into(),
            locale: None,
            ..bad()
        };
        d.logo = Some(Logo::new(url("https://a.example/l")).alt_text(""));
        assert_eq!(check(d.clone()), Err(DisplayError::InvalidText)); // alt_text
        d.logo = None;
        assert_eq!(check(d.clone()), Err(DisplayError::InvalidText)); // description
        d.description = None;
        assert_eq!(check(d.clone()), Err(DisplayError::InvalidColor)); // background_color
        d.background_color = None;
        assert_eq!(check(d.clone()), Err(DisplayError::InvalidImageUri)); // background_image
        d.background_image = None;
        assert_eq!(check(d), Err(DisplayError::InvalidColor)); // text_color
    }

    #[test]
    fn list_checks_one_element_fully_before_the_next_and_locale_last() {
        // The duplicate locale of element 1 is found only after its own field errors.
        let list = [
            CredentialDisplay::new("a").locale("en"),
            CredentialDisplay::new("b").locale("en").text_color(""),
        ];
        assert_eq!(
            check_credential_displays(&list),
            Err(DisplayError::InvalidColor)
        );
        // A field error of a later element comes after a duplicate in an earlier one.
        let list = [
            CredentialDisplay::new("a").locale("en"),
            CredentialDisplay::new("b").locale("en"),
            CredentialDisplay::new("").locale("ja"),
        ];
        assert_eq!(
            check_credential_displays(&list),
            Err(DisplayError::DuplicateLocale)
        );
    }
}
