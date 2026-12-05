//! Building an `IssuerSigned`.

use std::collections::{BTreeMap, BTreeSet};

use komainu_cose::cbor::Value;
use komainu_cose::{Algorithm, CoseError, CoseKey, HeaderMap, Sign1Builder, UnsignedSign1};
use komainu_jose::{CertificateChain, SigningKey};
use rand::TryRng;
use rand::rngs::SysRng;
use sha2::{Digest, Sha256};

use crate::issuer_signed::{IssuerSigned, item_value};
use crate::mso::{MobileSecurityObject, ValidityInfo};
use crate::{MdocError, tdate};

/// `digestID`s are drawn from `0..2^31`.
const DIGEST_ID_MASK: u32 = 0x7fff_ffff;

/// Builds an [`IssuerSigned`].
#[derive(Debug, Clone)]
pub struct IssuerSignedBuilder {
    doc_type: String,
    device_key: CoseKey,
    validity: ValidityInfo,
    elements: Vec<(String, String, Value)>,
    status: Option<Value>,
}

impl IssuerSignedBuilder {
    /// Starts an `IssuerSigned` for `doc_type` bound to `device_key`.
    pub fn new(doc_type: impl Into<String>, device_key: CoseKey, validity: ValidityInfo) -> Self {
        Self {
            doc_type: doc_type.into(),
            device_key,
            validity,
            elements: Vec::new(),
            status: None,
        }
    }

    /// Adds a data element. The order is kept.
    pub fn element(
        mut self,
        name_space: impl Into<String>,
        identifier: impl Into<String>,
        value: Value,
    ) -> Self {
        self.elements
            .push((name_space.into(), identifier.into(), value));
        self
    }

    /// Sets the `status` of the MSO, which is put in as it is.
    pub fn status(mut self, status: Value) -> Self {
        self.status = Some(status);
        self
    }

    /// Chooses the `digestID`s and the random bytes, builds the MSO and the `issuerAuth` to sign.
    ///
    /// `x5chain` goes in the unprotected header. Fails with [`MdocError::Empty`] without
    /// elements, [`MdocError::EmptyName`] for an empty name space or identifier,
    /// [`MdocError::DuplicateElement`] for a repeated identifier in a name space and
    /// [`MdocError::InvalidValidity`] unless `signed <= valid_from < valid_until` (after
    /// truncating to seconds).
    pub fn prepare(self, x5chain: &CertificateChain) -> Result<UnsignedIssuerSigned, MdocError> {
        if self.elements.is_empty() {
            return Err(MdocError::Empty);
        }
        let validity = self.validity.truncated();
        validity.check()?;
        for t in [validity.signed, validity.valid_from, validity.valid_until] {
            tdate::to_value(t)?;
        }

        // Group by name space, in the order they first appear.
        let mut name_spaces: Vec<(String, Vec<(String, Value)>)> = Vec::new();
        for (ns, id, value) in self.elements {
            if ns.is_empty() || id.is_empty() {
                return Err(MdocError::EmptyName);
            }
            match name_spaces.iter_mut().find(|(n, _)| *n == ns) {
                Some((_, items)) => {
                    if items.iter().any(|(i, _)| *i == id) {
                        return Err(MdocError::DuplicateElement(ns, id));
                    }
                    items.push((id, value));
                }
                None => name_spaces.push((ns, vec![(id, value)])),
            }
        }

        let mut value_digests = BTreeMap::new();
        let mut items_by_ns = Vec::with_capacity(name_spaces.len());
        for (ns, elements) in name_spaces {
            let mut used = BTreeSet::new();
            let mut digests = BTreeMap::new();
            let mut items = Vec::with_capacity(elements.len());
            for (identifier, value) in elements {
                let digest_id = loop {
                    let id = SysRng.try_next_u32().map_err(|_| MdocError::Random)? & DIGEST_ID_MASK;
                    if used.insert(id) {
                        break id;
                    }
                };
                let mut random = vec![0u8; 32];
                SysRng
                    .try_fill_bytes(&mut random)
                    .map_err(|_| MdocError::Random)?;
                let item_bytes = Value::embed(&item_value(digest_id, random, identifier, value))?;
                digests.insert(digest_id, Sha256::digest(item_bytes.to_vec()?).into());
                items.push(item_bytes);
            }
            value_digests.insert(ns.clone(), digests);
            items_by_ns.push((ns, items));
        }

        let mso = MobileSecurityObject {
            doc_type: self.doc_type,
            value_digests,
            device_key: self.device_key,
            validity_info: validity,
            status: self.status,
        };
        let payload = Value::embed(&mso.to_value())?.to_vec()?;
        let mut unprotected = HeaderMap::new();
        unprotected.set_x5chain(x5chain);
        let sign1 = Sign1Builder::new(payload)
            .unprotected(unprotected)
            .unsigned(Algorithm::Es256)?;
        Ok(UnsignedIssuerSigned {
            mso,
            name_spaces: items_by_ns,
            sign1,
        })
    }

    /// [`prepare`](Self::prepare) and signs with `key`, which must be an ES256 key and the key of
    /// the first certificate of `x5chain`.
    pub fn sign(
        self,
        key: &SigningKey,
        x5chain: &CertificateChain,
    ) -> Result<IssuerSigned, MdocError> {
        if key.algorithm() != komainu_jose::Algorithm::Es256 {
            return Err(CoseError::UnsupportedKey("ES256 only").into());
        }
        let unsigned = self.prepare(x5chain)?;
        let signature = key
            .sign_message(unsigned.to_be_signed())
            .map_err(CoseError::from)?;
        unsigned.attach_signature(&signature)
    }
}

/// An `IssuerSigned` waiting for its signature.
#[derive(Debug)]
pub struct UnsignedIssuerSigned {
    mso: MobileSecurityObject,
    name_spaces: Vec<(String, Vec<Value>)>,
    sign1: UnsignedSign1,
}

impl UnsignedIssuerSigned {
    /// The MSO that is signed.
    pub fn mso(&self) -> &MobileSecurityObject {
        &self.mso
    }

    /// The COSE `Sig_structure` (RFC 9052 §4.4) to sign.
    pub fn to_be_signed(&self) -> &[u8] {
        self.sign1.to_be_signed()
    }

    /// Attaches a 64-byte ES256 signature (`r || s`) made over [`to_be_signed`](Self::to_be_signed).
    ///
    /// It is verified with the key of the first certificate of `x5chain`; a signature that does
    /// not verify is [`CoseError::CertificateKeyMismatch`].
    pub fn attach_signature(self, signature: &[u8]) -> Result<IssuerSigned, MdocError> {
        let issuer_auth = self.sign1.attach_signature(signature)?;
        Ok(IssuerSigned::new(self.name_spaces, issuer_auth))
    }
}
