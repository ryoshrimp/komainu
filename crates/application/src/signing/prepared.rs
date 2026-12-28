//! Signing keys taken out before a unit of work opens.

use std::sync::Arc;

use komainu_domain::SigningAlgorithm;
use komainu_jose::SigningKey;

use super::SigningKeyService;

/// Why [`PreparedSigners::get`] has no key. The caller words the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SignerUnavailable {
    /// `Dependencies::signing_keys` is `None`.
    NotConfigured,
    /// The algorithm is not in `SigningConfig::algorithms()`.
    NotEnabled(SigningAlgorithm),
    /// `SigningKeyService::signer` failed; holds the `Display` of its error.
    Failed(String),
}

type Entry = (SigningAlgorithm, Result<Arc<SigningKey>, String>);

/// One entry per enabled algorithm.
pub(crate) struct PreparedSigners {
    /// `None` when `Dependencies::signing_keys` is `None`.
    entries: Option<Vec<Entry>>,
}

impl PreparedSigners {
    /// For each algorithm in `SigningConfig::algorithms()`, calls `SigningKeyService::signer`.
    /// A failure is kept as its `Display` and is only reported when that algorithm is used.
    pub(crate) async fn prepare(signing_keys: Option<&SigningKeyService>) -> Self {
        let Some(service) = signing_keys else {
            return Self { entries: None };
        };
        let mut entries = Vec::new();
        for &algorithm in service.config().algorithms() {
            let key = service.signer(algorithm).await.map_err(|e| e.to_string());
            entries.push((algorithm, key));
        }
        Self {
            entries: Some(entries),
        }
    }

    /// The key of `algorithm`.
    pub(crate) fn get(
        &self,
        algorithm: SigningAlgorithm,
    ) -> Result<&SigningKey, SignerUnavailable> {
        let entries = self
            .entries
            .as_ref()
            .ok_or(SignerUnavailable::NotConfigured)?;
        match entries.iter().find(|(a, _)| *a == algorithm) {
            None => Err(SignerUnavailable::NotEnabled(algorithm)),
            Some((_, Err(message))) => Err(SignerUnavailable::Failed(message.clone())),
            Some((_, Ok(key))) => Ok(key),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_a_service_nothing_is_configured() {
        let signers = PreparedSigners { entries: None };
        assert_eq!(
            signers.get(SigningAlgorithm::Es256).err(),
            Some(SignerUnavailable::NotConfigured)
        );
    }

    #[test]
    fn an_algorithm_outside_the_entries_is_not_enabled() {
        let signers = PreparedSigners {
            entries: Some(vec![(SigningAlgorithm::Es256, Err("no key".to_owned()))]),
        };
        assert_eq!(
            signers.get(SigningAlgorithm::Rs256).err(),
            Some(SignerUnavailable::NotEnabled(SigningAlgorithm::Rs256))
        );
        assert_eq!(
            signers.get(SigningAlgorithm::Es256).err(),
            Some(SignerUnavailable::Failed("no key".to_owned()))
        );
    }
}
