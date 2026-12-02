//! SD-JWT VC issuance (draft-ietf-oauth-sd-jwt-vc-28).
//!
//! [`SdJwtVcBuilder`] takes `vct` and the SD-JWT VC claims through typed setters, refuses the
//! claims that must not be selectively disclosable, and signs with `typ: dc+sd-jwt`. The
//! checks follow draft-ietf-oauth-sd-jwt-vc-28; a later RFC may differ.
//!
//! ```
//! use komainu_jose::{Kid, SigningKey, jws::{self, VerifyOptions}};
//! use komainu_sd_jwt::vc::{SdJwtVcBuilder, TYP};
//! use serde_json::json;
//! use time::OffsetDateTime;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let key = SigningKey::generate_es256()?.with_kid(Kid::try_new("key-1".to_owned())?);
//! let sd_jwt = SdJwtVcBuilder::new(
//!     "https://credentials.example/identity",
//!     json!({"given_name": "Alice", "family_name": "Möbius"}),
//! )
//! .issuer("https://issuer.example")
//! .expires_at(OffsetDateTime::from_unix_timestamp(4_102_444_800)?)
//! .disclosable("/family_name")
//! .build()?
//! .sign(&key)?;
//!
//! let verified = jws::verify(
//!     sd_jwt.issuer_signed_jwt(),
//!     &[key.verifying_key()],
//!     &VerifyOptions::new().require_typ(TYP),
//! )?;
//! assert!(!String::from_utf8(verified.payload)?.contains("family_name\""));
//! # Ok(())
//! # }
//! ```

use komainu_jose::jws::{self, SignOptions};
use komainu_jose::{CertificateChain, SigningKey, VerifyingKey};
use serde_json::{Map, Value};
use time::OffsetDateTime;

use crate::{Decoys, Disclosure, SdJwt, SdJwtBuilder, SdJwtError, UnsignedSdJwt};

/// The `typ` of an SD-JWT VC (draft-ietf-oauth-sd-jwt-vc-28 §2.2.1).
pub const TYP: &str = "dc+sd-jwt";

/// Top-level names that the setters write; they must not be in the claims.
const SETTER_CLAIMS: [&str; 10] = [
    "vct",
    "vct#integrity",
    "aka_vcts",
    "iss",
    "sub",
    "iat",
    "nbf",
    "exp",
    "cnf",
    "status",
];

/// Claims that must not be selectively disclosable (§2.2.2.3), besides those of RFC 9901 §9.7.
const VC_CRITICAL: &[&str] = &["vct", "vct#integrity", "aka_vcts", "status"];

/// Builds an SD-JWT VC (draft-ietf-oauth-sd-jwt-vc-28).
#[derive(Clone)]
pub struct SdJwtVcBuilder {
    vct: String,
    claims: Value,
    iss: Option<String>,
    sub: Option<String>,
    iat: Option<OffsetDateTime>,
    nbf: Option<OffsetDateTime>,
    exp: Option<OffsetDateTime>,
    vct_integrity: Option<String>,
    aka_vcts: Option<Vec<String>>,
    status: Option<Map<String, Value>>,
    inner: SdJwtBuilder,
}

impl std::fmt::Debug for SdJwtVcBuilder {
    // Claim values stay out of logs; only `vct`, the names and the inner builder's shape show.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let set: Vec<&str> = [
            ("iss", self.iss.is_some()),
            ("sub", self.sub.is_some()),
            ("iat", self.iat.is_some()),
            ("nbf", self.nbf.is_some()),
            ("exp", self.exp.is_some()),
            ("vct#integrity", self.vct_integrity.is_some()),
            ("aka_vcts", self.aka_vcts.is_some()),
            ("status", self.status.is_some()),
        ]
        .into_iter()
        .filter_map(|(name, is_set)| is_set.then_some(name))
        .collect();
        f.debug_struct("SdJwtVcBuilder")
            .field("vct", &self.vct)
            .field("set_claims", &set)
            .field("inner", &self.inner)
            .finish()
    }
}

impl SdJwtVcBuilder {
    /// `vct` is required. `claims` must be a JSON object without the names the setters write.
    pub fn new(vct: impl Into<String>, claims: Value) -> Self {
        Self {
            vct: vct.into(),
            claims,
            iss: None,
            sub: None,
            iat: None,
            nbf: None,
            exp: None,
            vct_integrity: None,
            aka_vcts: None,
            status: None,
            inner: SdJwtBuilder::new(Value::Null).extra_critical(VC_CRITICAL),
        }
    }

    /// `iss`.
    pub fn issuer(mut self, iss: impl Into<String>) -> Self {
        self.iss = Some(iss.into());
        self
    }

    /// `sub`. It may be made disclosable with `disclosable("/sub")`.
    pub fn subject(mut self, sub: impl Into<String>) -> Self {
        self.sub = Some(sub.into());
        self
    }

    /// `iat`, in whole seconds. It may be made disclosable with `disclosable("/iat")`.
    pub fn issued_at(mut self, at: OffsetDateTime) -> Self {
        self.iat = Some(at);
        self
    }

    /// `nbf`, in whole seconds.
    pub fn not_before(mut self, at: OffsetDateTime) -> Self {
        self.nbf = Some(at);
        self
    }

    /// `exp`, in whole seconds.
    pub fn expires_at(mut self, at: OffsetDateTime) -> Self {
        self.exp = Some(at);
        self
    }

    /// `vct#integrity`: the integrity metadata of the Type Metadata document (§6).
    pub fn vct_integrity(mut self, integrity: impl Into<String>) -> Self {
        self.vct_integrity = Some(integrity.into());
        self
    }

    /// `aka_vcts`.
    pub fn aka_vcts<I, S>(mut self, types: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.aka_vcts = Some(types.into_iter().map(Into::into).collect());
        self
    }

    /// `status`, as given (for example a Token Status List reference).
    pub fn status(mut self, status: Map<String, Value>) -> Self {
        self.status = Some(status);
        self
    }

    /// `cnf` with the Holder's key as `jwk`.
    pub fn holder_key(mut self, key: &VerifyingKey) -> Self {
        self.inner = self.inner.holder_key(key);
        self
    }

    /// Same as `SdJwtBuilder::disclosable`.
    pub fn disclosable(mut self, pointer: impl Into<String>) -> Self {
        self.inner = self.inner.disclosable(pointer);
        self
    }

    /// Same as `SdJwtBuilder::disclosables`.
    pub fn disclosables<I, S>(mut self, pointers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.inner = self.inner.disclosables(pointers);
        self
    }

    /// Same as `SdJwtBuilder::decoys`.
    pub fn decoys(mut self, decoys: Decoys) -> Self {
        self.inner = self.inner.decoys(decoys);
        self
    }

    /// Checks the input and returns the unsigned SD-JWT VC.
    pub fn build(self) -> Result<UnsignedSdJwtVc, SdJwtError> {
        let Self {
            vct,
            claims,
            iss,
            sub,
            iat,
            nbf,
            exp,
            vct_integrity,
            aka_vcts,
            status,
            inner,
        } = self;

        let Value::Object(mut root) = claims else {
            return Err(SdJwtError::ClaimsNotObject);
        };
        // `serde_json::Map` iterates in key order, so the first conflict is the smallest name.
        if let Some(name) = root.keys().find(|k| SETTER_CLAIMS.contains(&k.as_str())) {
            return Err(SdJwtError::VcClaimConflict { name: name.clone() });
        }

        if !valid_text(&vct) {
            return Err(SdJwtError::InvalidVcClaim { name: "vct" });
        }
        if iss.as_deref().is_some_and(|s| !valid_text(s)) {
            return Err(SdJwtError::InvalidVcClaim { name: "iss" });
        }
        if sub.as_deref().is_some_and(|s| !valid_text(s)) {
            return Err(SdJwtError::InvalidVcClaim { name: "sub" });
        }
        if vct_integrity
            .as_deref()
            .is_some_and(|s| !valid_integrity(s))
        {
            return Err(SdJwtError::InvalidVcClaim {
                name: "vct#integrity",
            });
        }
        if let Some(types) = &aka_vcts
            && (types.is_empty()
                || types
                    .iter()
                    .enumerate()
                    .any(|(i, t)| !valid_text(t) || *t == vct || types[..i].contains(t)))
        {
            return Err(SdJwtError::InvalidVcClaim { name: "aka_vcts" });
        }
        if status.as_ref().is_some_and(Map::is_empty) {
            return Err(SdJwtError::InvalidVcClaim { name: "status" });
        }

        root.insert("vct".to_owned(), vct.into());
        let strings = [("iss", iss), ("sub", sub), ("vct#integrity", vct_integrity)];
        for (name, value) in strings {
            if let Some(value) = value {
                root.insert(name.to_owned(), value.into());
            }
        }
        for (name, at) in [("iat", iat), ("nbf", nbf), ("exp", exp)] {
            if let Some(at) = at {
                root.insert(name.to_owned(), at.unix_timestamp().into());
            }
        }
        if let Some(types) = aka_vcts {
            root.insert("aka_vcts".to_owned(), types.into());
        }
        if let Some(status) = status {
            root.insert("status".to_owned(), Value::Object(status));
        }

        let unsigned = inner.with_claims(Value::Object(root)).build()?;
        Ok(UnsignedSdJwtVc { inner: unsigned })
    }
}

/// An SD-JWT VC whose Issuer-signed JWT is not signed yet.
#[derive(Clone)]
pub struct UnsignedSdJwtVc {
    inner: UnsignedSdJwt,
}

impl std::fmt::Debug for UnsignedSdJwtVc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnsignedSdJwtVc")
            .field("disclosures", &self.inner.disclosures().len())
            .finish()
    }
}

impl UnsignedSdJwtVc {
    /// The JWT payload to sign.
    pub fn payload(&self) -> &[u8] {
        self.inner.payload()
    }

    /// The Disclosures.
    pub fn disclosures(&self) -> &[Disclosure] {
        self.inner.disclosures()
    }

    /// Signs with `typ: dc+sd-jwt`.
    pub fn sign(self, key: &SigningKey) -> Result<SdJwt, SdJwtError> {
        self.inner.sign(key, &SignOptions::new().typ(TYP))
    }

    /// Signs with `typ: dc+sd-jwt` and `x5c`.
    pub fn sign_with_x5c(
        self,
        key: &SigningKey,
        chain: &CertificateChain,
    ) -> Result<SdJwt, SdJwtError> {
        self.inner
            .sign(key, &SignOptions::new().typ(TYP).x5c(chain.clone()))
    }

    /// Attaches a JWS made elsewhere from `payload()`; its header `typ` must be `dc+sd-jwt`.
    pub fn attach(self, jws: impl Into<String>) -> Result<SdJwt, SdJwtError> {
        let jws = jws.into();
        let header = jws::peek_header(&jws, jws.len()).map_err(|_| SdJwtError::JwsMismatch)?;
        if !header.typ().is_some_and(|typ| typ_matches(typ, TYP)) {
            return Err(SdJwtError::TypMismatch);
        }
        self.inner.attach(jws)
    }
}

/// Non-empty and without control characters (U+0000..U+001F, U+007F..U+009F).
fn valid_text(s: &str) -> bool {
    !s.is_empty() && !s.chars().any(char::is_control)
}

/// Same comparison as `jws::verify`'s `require_typ`: ignores case and an `application/` prefix.
fn typ_matches(a: &str, b: &str) -> bool {
    fn strip(s: &str) -> &str {
        const PREFIX: &str = "application/";
        match s.get(..PREFIX.len()) {
            Some(head) if head.eq_ignore_ascii_case(PREFIX) => &s[PREFIX.len()..],
            _ => s,
        }
    }
    strip(a).eq_ignore_ascii_case(strip(b))
}

/// W3C SRI §3.5 `integrity metadata`, limited to `sha256`, `sha384` and `sha512`.
fn valid_integrity(s: &str) -> bool {
    let mut tokens = s.split([' ', '\t']).filter(|t| !t.is_empty()).peekable();
    tokens.peek().is_some() && tokens.all(valid_integrity_token)
}

fn valid_integrity_token(token: &str) -> bool {
    let (main, options) = match token.split_once('?') {
        Some((main, options)) => (main, Some(options)),
        None => (token, None),
    };
    let Some((algo, value)) = main.split_once('-') else {
        return false;
    };
    let body = value.trim_end_matches('=');
    value.len() - body.len() <= 2
        && matches!(algo, "sha256" | "sha384" | "sha512")
        && !body.is_empty()
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_'))
        && options.is_none_or(|o| {
            o.split('?')
                .all(|e| e.bytes().all(|b| (0x21..=0x7E).contains(&b)))
        })
}
