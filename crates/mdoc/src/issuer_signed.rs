//! `IssuerSigned` (ISO/IEC 18013-5 §8.3.2.1.2.2): the data elements and `issuerAuth`.

use komainu_cose::cbor::Value;
use komainu_cose::{CoseError, CoseSign1};
use sha2::{Digest, Sha256};

use crate::{MdocError, MobileSecurityObject};

/// An `IssuerSignedItem`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuerSignedItem {
    /// `digestID`.
    pub digest_id: u32,
    /// `random`.
    pub random: Vec<u8>,
    /// `elementIdentifier`.
    pub element_identifier: String,
    /// `elementValue`.
    pub element_value: Value,
}

pub(crate) fn item_value(
    digest_id: u32,
    random: Vec<u8>,
    identifier: String,
    value: Value,
) -> Value {
    Value::Map(vec![
        (Value::from("digestID"), Value::from(digest_id)),
        (Value::from("random"), Value::from(random)),
        (Value::from("elementIdentifier"), Value::from(identifier)),
        (Value::from("elementValue"), value),
    ])
}

impl IssuerSignedItem {
    fn from_embedded(value: &Value) -> Result<Self, MdocError> {
        let item = value.unembed()?;
        let field = |key: &str| {
            item.get(&Value::from(key))
                .ok_or(MdocError::Malformed("missing key in IssuerSignedItem"))
        };
        Ok(Self {
            digest_id: field("digestID")?
                .as_integer()
                .and_then(|n| u32::try_from(n.get()).ok())
                .ok_or(MdocError::Malformed("digestID"))?,
            random: field("random")?
                .as_bytes()
                .ok_or(MdocError::Malformed("random"))?
                .to_vec(),
            element_identifier: field("elementIdentifier")?
                .as_text()
                .ok_or(MdocError::Malformed("elementIdentifier"))?
                .to_owned(),
            element_value: field("elementValue")?.clone(),
        })
    }
}

/// The `IssuerSigned` structure: data elements by name space and `issuerAuth`.
#[derive(Debug, Clone)]
pub struct IssuerSigned {
    /// Each element is `24(h'<IssuerSignedItem>')`.
    name_spaces: Vec<(String, Vec<Value>)>,
    issuer_auth: CoseSign1,
}

impl IssuerSigned {
    pub(crate) fn new(name_spaces: Vec<(String, Vec<Value>)>, issuer_auth: CoseSign1) -> Self {
        Self {
            name_spaces,
            issuer_auth,
        }
    }

    /// The structure as a CBOR value.
    pub fn to_value(&self) -> Value {
        let name_spaces = self
            .name_spaces
            .iter()
            .map(|(ns, items)| (Value::from(ns.as_str()), Value::Array(items.clone())))
            .collect();
        Value::Map(vec![
            (Value::from("nameSpaces"), Value::Map(name_spaces)),
            (Value::from("issuerAuth"), self.issuer_auth.to_value()),
        ])
    }

    /// The structure as deterministically encoded CBOR.
    pub fn to_vec(&self) -> Vec<u8> {
        // Everything in it was encoded (or decoded) before, so encoding cannot fail.
        self.to_value().to_vec().unwrap_or_default()
    }

    /// Reads an `IssuerSigned`. It must be a map of `nameSpaces` and `issuerAuth` only, and
    /// every element must be `24(bstr)`. Nothing is verified; see [`verify`](Self::verify).
    pub fn from_slice(bytes: &[u8]) -> Result<Self, MdocError> {
        let value = Value::from_slice(bytes)?;
        let map = value
            .as_map()
            .ok_or(MdocError::Malformed("IssuerSigned is not a map"))?;
        if map.len() != 2 {
            return Err(MdocError::Malformed("IssuerSigned keys"));
        }
        let spaces = value
            .get(&Value::from("nameSpaces"))
            .and_then(Value::as_map)
            .ok_or(MdocError::Malformed("nameSpaces"))?;
        let mut name_spaces = Vec::with_capacity(spaces.len());
        for (ns, items) in spaces {
            let ns = ns.as_text().ok_or(MdocError::Malformed("name space"))?;
            let items = items.as_array().ok_or(MdocError::Malformed("name space"))?;
            for item in items {
                let is_embedded =
                    matches!(item, Value::Tag(24, inner) if inner.as_bytes().is_some());
                if !is_embedded {
                    return Err(MdocError::Malformed("IssuerSignedItemBytes"));
                }
            }
            name_spaces.push((ns.to_owned(), items.to_vec()));
        }
        let issuer_auth = value
            .get(&Value::from("issuerAuth"))
            .ok_or(MdocError::Malformed("issuerAuth"))?;
        Ok(Self {
            name_spaces,
            issuer_auth: CoseSign1::from_value(issuer_auth)?,
        })
    }

    /// `issuerAuth`.
    pub fn issuer_auth(&self) -> &CoseSign1 {
        &self.issuer_auth
    }

    /// The data elements by name space: name spaces in key order, elements in array order.
    pub fn items(&self) -> Result<Vec<(String, IssuerSignedItem)>, MdocError> {
        let mut spaces: Vec<_> = self.name_spaces.iter().collect();
        spaces.sort_by(|a, b| a.0.cmp(&b.0));
        let mut out = Vec::new();
        for (ns, items) in spaces {
            for item in items {
                out.push((ns.clone(), IssuerSignedItem::from_embedded(item)?));
            }
        }
        Ok(out)
    }

    /// Checks the signature (with the key of the first certificate of `x5chain` in the
    /// unprotected header), the shape of the MSO, its `docType` and the digest of every element,
    /// and returns the MSO.
    ///
    /// Digests in the MSO without an element here are allowed (selective disclosure). Whether
    /// the certificate is trusted or valid is not checked.
    ///
    /// Each digest is computed over the `IssuerSignedItemBytes` as read, encoded again
    /// deterministically, so an mdoc from another issuer that encoded a head in a longer than
    /// shortest form can fail with [`MdocError::DigestMismatch`].
    pub fn verify(&self, doc_type: &str) -> Result<MobileSecurityObject, MdocError> {
        let chain = self
            .issuer_auth
            .unprotected()
            .x5chain()?
            .ok_or(CoseError::InvalidHeader("x5chain is missing"))?;
        self.issuer_auth.verify(chain.leaf_key(), &[])?;
        let payload = self
            .issuer_auth
            .payload()
            .ok_or(MdocError::Malformed("detached payload"))?;
        let mso = MobileSecurityObject::from_value(&Value::from_slice(payload)?.unembed()?)?;
        if mso.doc_type != doc_type {
            return Err(MdocError::DocTypeMismatch);
        }
        for (ns, items) in &self.name_spaces {
            for item_bytes in items {
                let item = IssuerSignedItem::from_embedded(item_bytes)?;
                let digest: [u8; 32] = Sha256::digest(item_bytes.to_vec()?).into();
                let expected = mso
                    .value_digests
                    .get(ns)
                    .and_then(|digests| digests.get(&item.digest_id));
                if expected != Some(&digest) {
                    return Err(MdocError::DigestMismatch(ns.clone(), item.digest_id));
                }
            }
        }
        Ok(mso)
    }
}
