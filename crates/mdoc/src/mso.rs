//! The Mobile Security Object (ISO/IEC 18013-5 §9.1.2.4).

use std::collections::BTreeMap;

use komainu_cose::CoseKey;
use komainu_cose::cbor::Value;
use time::OffsetDateTime;

use crate::{MdocError, tdate};

/// The validity of an MSO. Values are truncated to whole seconds in UTC when the MSO is built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidityInfo {
    /// When the MSO was signed.
    pub signed: OffsetDateTime,
    /// The start of the validity. Not before `signed`.
    pub valid_from: OffsetDateTime,
    /// The end of the validity. After `valid_from`.
    pub valid_until: OffsetDateTime,
}

impl ValidityInfo {
    pub(crate) fn truncated(&self) -> Self {
        Self {
            signed: tdate::truncate(self.signed),
            valid_from: tdate::truncate(self.valid_from),
            valid_until: tdate::truncate(self.valid_until),
        }
    }

    pub(crate) fn check(&self) -> Result<(), MdocError> {
        if self.signed <= self.valid_from && self.valid_from < self.valid_until {
            Ok(())
        } else {
            Err(MdocError::InvalidValidity)
        }
    }
}

/// The Mobile Security Object: the digests of the data elements, the device key and the validity.
///
/// The version is always `"1.0"` and the digest algorithm always `"SHA-256"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileSecurityObject {
    /// The document type.
    pub doc_type: String,
    /// `valueDigests`: the SHA-256 digest of each `IssuerSignedItemBytes`, by name space and
    /// `digestID`.
    pub value_digests: BTreeMap<String, BTreeMap<u32, [u8; 32]>>,
    /// `deviceKeyInfo.deviceKey`.
    pub device_key: CoseKey,
    /// `validityInfo`.
    pub validity_info: ValidityInfo,
    /// `status`, as given to the builder.
    pub status: Option<Value>,
}

fn text(s: &str) -> Value {
    Value::from(s)
}

fn field<'a>(map: &'a Value, key: &str) -> Result<&'a Value, MdocError> {
    map.get(&text(key))
        .ok_or(MdocError::Malformed("missing key in MSO"))
}

impl MobileSecurityObject {
    /// The MSO as a CBOR value (not wrapped in tag 24).
    ///
    /// A date outside the years 0 to 9999 becomes `null`; the builder rejects such dates.
    pub fn to_value(&self) -> Value {
        let digests = self
            .value_digests
            .iter()
            .map(|(ns, ids)| {
                let ids = ids
                    .iter()
                    .map(|(id, digest)| (Value::from(*id), Value::from(digest.as_slice())))
                    .collect();
                (text(ns), Value::Map(ids))
            })
            .collect();
        let date = |t| tdate::to_value(t).unwrap_or(Value::Null);
        let mut entries = vec![
            (text("version"), text("1.0")),
            (text("digestAlgorithm"), text("SHA-256")),
            (text("valueDigests"), Value::Map(digests)),
            (
                text("deviceKeyInfo"),
                Value::Map(vec![(text("deviceKey"), self.device_key.to_value())]),
            ),
            (text("docType"), text(&self.doc_type)),
            (
                text("validityInfo"),
                Value::Map(vec![
                    (text("signed"), date(self.validity_info.signed)),
                    (text("validFrom"), date(self.validity_info.valid_from)),
                    (text("validUntil"), date(self.validity_info.valid_until)),
                ]),
            ),
        ];
        if let Some(status) = &self.status {
            entries.push((text("status"), status.clone()));
        }
        Value::Map(entries)
    }

    /// Reads an MSO. The version must be `"1.0"` and the digest algorithm `"SHA-256"`.
    pub fn from_value(value: &Value) -> Result<Self, MdocError> {
        if value.as_map().is_none() {
            return Err(MdocError::Malformed("MSO is not a map"));
        }
        if field(value, "version")?.as_text() != Some("1.0") {
            return Err(MdocError::Malformed("MSO version"));
        }
        if field(value, "digestAlgorithm")?.as_text() != Some("SHA-256") {
            return Err(MdocError::Malformed("MSO digest algorithm"));
        }
        let mut value_digests = BTreeMap::new();
        let namespaces = field(value, "valueDigests")?
            .as_map()
            .ok_or(MdocError::Malformed("valueDigests"))?;
        for (ns, ids) in namespaces {
            let ns = ns.as_text().ok_or(MdocError::Malformed("valueDigests"))?;
            let ids = ids.as_map().ok_or(MdocError::Malformed("valueDigests"))?;
            let mut digests = BTreeMap::new();
            for (id, digest) in ids {
                let id = id
                    .as_integer()
                    .and_then(|n| u32::try_from(n.get()).ok())
                    .ok_or(MdocError::Malformed("digestID"))?;
                let digest: [u8; 32] = digest
                    .as_bytes()
                    .and_then(|b| b.try_into().ok())
                    .ok_or(MdocError::Malformed("digest"))?;
                digests.insert(id, digest);
            }
            value_digests.insert(ns.to_owned(), digests);
        }
        let device_key = field(field(value, "deviceKeyInfo")?, "deviceKey")?;
        let doc_type = field(value, "docType")?
            .as_text()
            .ok_or(MdocError::Malformed("docType"))?
            .to_owned();
        let validity = field(value, "validityInfo")?;
        let date = |key| tdate::from_value(field(validity, key)?);
        Ok(Self {
            doc_type,
            value_digests,
            device_key: CoseKey::from_value(device_key)?,
            validity_info: ValidityInfo {
                signed: date("signed")?,
                valid_from: date("validFrom")?,
                valid_until: date("validUntil")?,
            },
            status: value.get(&text("status")).cloned(),
        })
    }
}
