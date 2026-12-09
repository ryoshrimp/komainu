//! The registry of resource servers (RSs), keyed by resource URI.

use time::OffsetDateTime;

use crate::error::DomainError;
use crate::{ClientKeys, JweSettings, ResourceUri};

/// A registered RS: where its encryption keys are and how to encrypt for it. One per resource URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceServer {
    uri: ResourceUri,
    keys: ClientKeys,
    encryption: JweSettings,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

/// Input of [`ResourceServer::new`].
#[derive(Debug, Clone)]
pub struct NewResourceServer {
    pub uri: ResourceUri,
    pub keys: ClientKeys,
    pub encryption: JweSettings,
    pub now: OffsetDateTime,
}

/// Input of [`ResourceServer::update`]. `None` means "leave unchanged".
#[derive(Debug, Clone, Default)]
pub struct ResourceServerUpdate {
    pub keys: Option<ClientKeys>,
    pub encryption: Option<JweSettings>,
}

/// Persistence form of [`ResourceServer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceServerRecord {
    pub uri: ResourceUri,
    pub keys: ClientKeys,
    pub encryption: JweSettings,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl ResourceServer {
    pub fn new(new: NewResourceServer) -> Result<Self, DomainError> {
        Ok(Self {
            uri: new.uri,
            keys: new.keys,
            encryption: new.encryption,
            created_at: new.now,
            updated_at: new.now,
        })
    }

    /// Restores a resource server from storage. Does not validate.
    pub fn from_record(record: ResourceServerRecord) -> Self {
        Self {
            uri: record.uri,
            keys: record.keys,
            encryption: record.encryption,
            created_at: record.created_at,
            updated_at: record.updated_at,
        }
    }

    pub fn to_record(&self) -> ResourceServerRecord {
        ResourceServerRecord {
            uri: self.uri.clone(),
            keys: self.keys.clone(),
            encryption: self.encryption,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }

    pub fn uri(&self) -> &ResourceUri {
        &self.uri
    }

    pub fn keys(&self) -> &ClientKeys {
        &self.keys
    }

    pub fn encryption(&self) -> JweSettings {
        self.encryption
    }

    pub fn created_at(&self) -> OffsetDateTime {
        self.created_at
    }

    pub fn updated_at(&self) -> OffsetDateTime {
        self.updated_at
    }

    /// Replaces `keys` and `encryption`; `None` leaves a value unchanged.
    pub fn update(
        &self,
        update: ResourceServerUpdate,
        now: OffsetDateTime,
    ) -> Result<Self, DomainError> {
        Ok(Self {
            uri: self.uri.clone(),
            keys: update.keys.unwrap_or_else(|| self.keys.clone()),
            encryption: update.encryption.unwrap_or(self.encryption),
            created_at: self.created_at,
            updated_at: now,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{JweAlgorithm, JweEncryption, JwksDocument};

    fn settings(alg: JweAlgorithm) -> JweSettings {
        JweSettings {
            alg,
            enc: JweEncryption::A128Gcm,
        }
    }

    #[test]
    fn update_replaces_only_given_values() {
        let t0 = OffsetDateTime::UNIX_EPOCH;
        let t1 = t0 + time::Duration::seconds(5);
        let keys = ClientKeys::Jwks(JwksDocument::try_new("{\"keys\":[]}".to_owned()).unwrap());
        let rs = ResourceServer::new(NewResourceServer {
            uri: ResourceUri::try_new("https://rs.example").unwrap(),
            keys: keys.clone(),
            encryption: settings(JweAlgorithm::EcdhEs),
            now: t0,
        })
        .unwrap();
        let same = rs.update(ResourceServerUpdate::default(), t1).unwrap();
        assert_eq!(same.keys(), &keys);
        assert_eq!(same.encryption(), settings(JweAlgorithm::EcdhEs));
        assert_eq!((same.created_at(), same.updated_at()), (t0, t1));
        let changed = rs
            .update(
                ResourceServerUpdate {
                    keys: None,
                    encryption: Some(settings(JweAlgorithm::RsaOaep256)),
                },
                t1,
            )
            .unwrap();
        assert_eq!(changed.encryption().alg, JweAlgorithm::RsaOaep256);
        assert_eq!(ResourceServer::from_record(changed.to_record()), changed);
    }
}
