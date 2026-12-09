use std::cmp::Reverse;
use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use crate::disclosure::digest_of;
use crate::pointer::{Pointer, array_index, to_pointer};
use crate::{Disclosure, SD_ALG, SdJwtError, UnsignedSdJwt, b64, random};

const RESERVED: [&str; 3] = ["_sd", "...", "_sd_alg"];
const CRITICAL: [&str; 4] = ["iss", "exp", "nbf", "cnf"];

/// Builds an SD-JWT (RFC 9901) from a JSON object and JSON Pointers to the
/// values that are to be selectively disclosable.
#[derive(Clone)]
pub struct SdJwtBuilder {
    claims: Value,
    pointers: Vec<String>,
    decoys: Decoys,
    holder_key: Option<Value>,
    extra_critical: &'static [&'static str],
}

/// How many decoy digests to add to each object that has `_sd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Decoys {
    /// No decoy digests.
    None,
    /// A number chosen at random in `min..=max` for each object.
    Between {
        /// The fewest decoys per object.
        min: u8,
        /// The most decoys per object.
        max: u8,
    },
}

impl Decoys {
    /// `Decoys::Between { min, max }`. `min > max` is reported by `build`.
    pub const fn between(min: u8, max: u8) -> Self {
        Self::Between { min, max }
    }
}

impl Default for Decoys {
    /// `Decoys::Between { min: 1, max: 3 }`.
    fn default() -> Self {
        Self::Between { min: 1, max: 3 }
    }
}

impl std::fmt::Debug for SdJwtBuilder {
    // Claim values stay out of logs (RFC 9901 §10.2).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SdJwtBuilder")
            .field("pointers", &self.pointers)
            .field("decoys", &self.decoys)
            .field("holder_key", &self.holder_key.is_some())
            .finish()
    }
}

impl SdJwtBuilder {
    /// Starts a builder. `claims` must be a JSON object; this is checked by `build`.
    pub fn new(claims: Value) -> Self {
        Self {
            claims,
            pointers: Vec::new(),
            decoys: Decoys::default(),
            holder_key: None,
            extra_critical: &[],
        }
    }

    /// Claim names, besides `CRITICAL`, that `disclosable` must refuse (SD-JWT VC §2.2.2.3).
    pub(crate) fn extra_critical(mut self, names: &'static [&'static str]) -> Self {
        self.extra_critical = names;
        self
    }

    /// Discards the claims passed to `new` and replaces them. Used by `vc`, which builds them after checking the input.
    pub(crate) fn with_claims(mut self, claims: Value) -> Self {
        self.claims = claims;
        self
    }

    /// Makes the value at `pointer` (RFC 6901) selectively disclosable.
    pub fn disclosable(mut self, pointer: impl Into<String>) -> Self {
        self.pointers.push(pointer.into());
        self
    }

    /// Same as calling `disclosable` for each pointer.
    pub fn disclosables<I, S>(mut self, pointers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.pointers.extend(pointers.into_iter().map(Into::into));
        self
    }

    /// Sets how many decoy digests to add. Default: `Decoys::default()` (1 to 3).
    pub fn decoys(mut self, decoys: Decoys) -> Self {
        self.decoys = decoys;
        self
    }

    /// Binds the SD-JWT to the Holder's key with `cnf` (`{"jwk": ...}`).
    pub fn holder_key(mut self, key: &komainu_jose::VerifyingKey) -> Self {
        self.holder_key = Some(serde_json::from_str(&key.to_jwk()).expect("to_jwk returns JSON"));
        self
    }

    /// Checks the input, creates the Disclosures and returns the unsigned SD-JWT.
    pub fn build(self) -> Result<UnsignedSdJwt, SdJwtError> {
        let Self {
            claims,
            pointers,
            decoys,
            holder_key,
            extra_critical,
        } = self;

        // 1. Validate the input.
        let Value::Object(root) = &claims else {
            return Err(SdJwtError::ClaimsNotObject);
        };
        check_reserved(&claims, &mut Vec::new())?;
        if holder_key.is_some() && root.contains_key("cnf") {
            return Err(SdJwtError::CnfConflict);
        }
        if let Decoys::Between { min, max } = decoys
            && min > max
        {
            return Err(SdJwtError::InvalidDecoys { min, max });
        }
        let parsed = pointers
            .iter()
            .map(|p| Pointer::parse(p))
            .collect::<Result<Vec<_>, _>>()?;
        for (i, p) in parsed.iter().enumerate() {
            if parsed[..i].iter().any(|q| q.tokens == p.tokens) {
                return Err(SdJwtError::DuplicatePointer {
                    pointer: p.raw.clone(),
                });
            }
        }
        for p in &parsed {
            check_critical(root, p, extra_critical)?;
        }
        for p in &parsed {
            check_exists(&claims, p)?;
        }

        // 2. Children before parents, so that a parent's Disclosure holds the
        //    children's digests (RFC 9901 §4.2.6).
        let mut order: Vec<&Pointer> = parsed.iter().collect();
        order.sort_by_key(|p| Reverse(p.tokens.len()));

        let mut payload = claims;
        let mut candidates: BTreeMap<Vec<String>, Vec<String>> = BTreeMap::new();
        let mut disclosures = Vec::with_capacity(order.len());
        for p in order {
            let (last, parent_path) = p.tokens.split_last().expect("pointer is not the root");
            finalize_under(&mut payload, &mut candidates, &p.tokens, decoys)?;
            let not_found = || SdJwtError::PointerNotFound {
                pointer: p.raw.clone(),
            };
            let disclosure = match get_mut(&mut payload, parent_path).ok_or_else(not_found)? {
                Value::Object(map) => {
                    let value = map.remove(last).ok_or_else(not_found)?;
                    let d = Disclosure::property(random::salt()?, last, value);
                    candidates
                        .entry(parent_path.to_vec())
                        .or_default()
                        .push(d.digest().to_owned());
                    d
                }
                Value::Array(items) => {
                    let slot = array_index(last)
                        .and_then(|i| items.get_mut(i))
                        .ok_or_else(not_found)?;
                    let d = Disclosure::element(random::salt()?, slot.take());
                    *slot = json!({ "...": d.digest() });
                    d
                }
                _ => return Err(not_found()),
            };
            disclosures.push(disclosure);
        }
        finalize_under(&mut payload, &mut candidates, &[], decoys)?;

        // 3. `_sd_alg` and `cnf`.
        if let Value::Object(map) = &mut payload {
            map.insert("_sd_alg".to_owned(), SD_ALG.into());
            if let Some(jwk) = holder_key {
                map.insert("cnf".to_owned(), json!({ "jwk": jwk }));
            }
        }
        debug_assert!({
            let mut digests: Vec<&str> = disclosures.iter().map(Disclosure::digest).collect();
            digests.sort_unstable();
            digests.windows(2).all(|w| w[0] != w[1])
        });
        let payload = serde_json::to_vec(&payload).expect("a JSON value serializes");
        Ok(UnsignedSdJwt {
            payload,
            disclosures,
        })
    }
}

fn check_reserved(value: &Value, path: &mut Vec<String>) -> Result<(), SdJwtError> {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                path.push(key.clone());
                if RESERVED.contains(&key.as_str()) {
                    return Err(SdJwtError::ReservedClaimName {
                        pointer: to_pointer(path),
                        name: key.clone(),
                    });
                }
                check_reserved(child, path)?;
                path.pop();
            }
        }
        Value::Array(items) => {
            for (i, child) in items.iter().enumerate() {
                path.push(i.to_string());
                check_reserved(child, path)?;
                path.pop();
            }
        }
        _ => {}
    }
    Ok(())
}

/// Claims a verifier needs must stay in the clear (RFC 9901 §9.7).
fn check_critical(
    root: &Map<String, Value>,
    p: &Pointer,
    extra: &[&str],
) -> Result<(), SdJwtError> {
    let first = p.tokens[0].as_str();
    let critical = CRITICAL.contains(&first)
        || extra.contains(&first)
        || (first == "aud"
            && !(p.tokens.len() == 2 && root.get("aud").is_some_and(Value::is_array)));
    if critical {
        return Err(SdJwtError::CriticalClaim {
            name: first.to_owned(),
        });
    }
    Ok(())
}

fn check_exists(claims: &Value, p: &Pointer) -> Result<(), SdJwtError> {
    let mut current = claims;
    for token in &p.tokens {
        current = match current {
            Value::Object(map) => map.get(token),
            Value::Array(items) => {
                let index = array_index(token).ok_or_else(|| SdJwtError::InvalidPointer {
                    pointer: p.raw.clone(),
                })?;
                items.get(index)
            }
            _ => None,
        }
        .ok_or_else(|| SdJwtError::PointerNotFound {
            pointer: p.raw.clone(),
        })?;
    }
    Ok(())
}

fn get_mut<'a>(value: &'a mut Value, path: &[String]) -> Option<&'a mut Value> {
    path.iter().try_fold(value, |v, token| match v {
        Value::Object(map) => map.get_mut(token),
        Value::Array(items) => items.get_mut(array_index(token)?),
        _ => None,
    })
}

/// Writes `_sd` into every object at or below `prefix` that has candidates.
fn finalize_under(
    payload: &mut Value,
    candidates: &mut BTreeMap<Vec<String>, Vec<String>>,
    prefix: &[String],
    decoys: Decoys,
) -> Result<(), SdJwtError> {
    let paths: Vec<Vec<String>> = candidates
        .keys()
        .filter(|path| path.starts_with(prefix))
        .cloned()
        .collect();
    for path in paths {
        let mut digests = candidates.remove(&path).unwrap_or_default();
        if let Decoys::Between { min, max } = decoys {
            let count = u32::from(min) + random::below(u32::from(max - min) + 1)?;
            for _ in 0..count {
                digests.push(decoy_digest()?);
            }
        }
        digests.sort();
        if let Some(Value::Object(map)) = get_mut(payload, &path) {
            map.insert("_sd".to_owned(), digests.into());
        }
    }
    Ok(())
}

/// The digest of 32 random bytes, which looks like a Disclosure digest.
fn decoy_digest() -> Result<String, SdJwtError> {
    let mut buf = [0u8; 32];
    random::fill(&mut buf)?;
    Ok(digest_of(&b64(buf)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoy_digest_has_digest_shape() {
        let a = decoy_digest().unwrap();
        assert_eq!(a.len(), 43);
        assert_ne!(a, decoy_digest().unwrap());
        let d = Disclosure::property("saltsaltsaltsaltsalt12".to_owned(), "n", json!(1));
        assert_ne!(a, d.digest());
        assert_eq!(a.len(), d.digest().len());
    }

    #[test]
    fn builder_debug_hides_claims() {
        let b = SdJwtBuilder::new(json!({"secret": "hunter2"})).disclosable("/secret");
        let debug = format!("{b:?}");
        assert!(!debug.contains("hunter2"));
    }
}
