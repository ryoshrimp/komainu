//! Administration of the resource server registry (the keys that tokens for a resource are
//! encrypted to).

use komainu_domain::{
    ClientKeys, JweAlgorithm, JweEncryption, JweSettings, NewResourceServer, ResourceServer,
    ResourceServerUpdate, ResourceUri,
};
use time::OffsetDateTime;

use super::{AdminError, AdminService};
use crate::audit::{AuditActor, AuditEvent, AuditKind, AuditOutcome};
use crate::context::RequestContext;
use crate::deps::Dependencies;
use crate::encryption::select_key;
use crate::port::ListPage;
use crate::support::{AuditEventExt, append_all, audit_event};

/// Input of [`AdminService::register_resource_server`].
#[derive(Debug, Clone)]
pub struct RegisterResourceServer {
    /// Parsed as a [`ResourceUri`].
    pub uri: String,
    pub keys: ClientKeys,
    pub alg: JweAlgorithm,
    pub enc: JweEncryption,
}

/// Input of [`AdminService::update_resource_server`]. `None` leaves a value unchanged.
#[derive(Debug, Clone, Default)]
pub struct UpdateResourceServer {
    pub keys: Option<ClientKeys>,
    pub encryption: Option<JweSettings>,
}

/// Read model of a registered resource server.
#[derive(Debug, Clone)]
pub struct ResourceServerView {
    pub uri: ResourceUri,
    pub keys: ClientKeys,
    pub encryption: JweSettings,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl ResourceServerView {
    fn of(rs: &ResourceServer) -> Self {
        Self {
            uri: rs.uri().clone(),
            keys: rs.keys().clone(),
            encryption: rs.encryption(),
            created_at: rs.created_at(),
            updated_at: rs.updated_at(),
        }
    }
}

/// A `jwks` must be usable and hold a key for `alg`. A `jwks_uri` is fetched at issuance.
fn check_encryption_keys(keys: &ClientKeys, alg: JweAlgorithm) -> Result<(), AdminError> {
    if let ClientKeys::Jwks(doc) = keys {
        select_key(doc.as_str(), alg).map_err(|e| AdminError::InvalidJwks(e.to_string()))?;
    }
    Ok(())
}

fn keys_kind(keys: &ClientKeys) -> &'static str {
    match keys {
        ClientKeys::Jwks(_) => "jwks",
        ClientKeys::JwksUri(_) => "jwks_uri",
    }
}

fn event(
    deps: &Dependencies,
    ctx: &RequestContext,
    kind: AuditKind,
    rs: &ResourceServer,
) -> AuditEvent {
    audit_event(deps, ctx, kind, AuditOutcome::Success, AuditActor::Admin)
        .detail("uri", rs.uri().as_str())
        .detail("alg", rs.encryption().alg.as_str())
        .detail("enc", rs.encryption().enc.as_str())
        .detail("keys", keys_kind(rs.keys()))
}

impl AdminService {
    pub async fn register_resource_server(
        &self,
        ctx: &RequestContext,
        input: RegisterResourceServer,
    ) -> Result<ResourceServerView, AdminError> {
        let deps = &self.deps;
        let uri = ResourceUri::try_new(input.uri)?;
        check_encryption_keys(&input.keys, input.alg)?;
        let rs = ResourceServer::new(NewResourceServer {
            uri,
            keys: input.keys,
            encryption: JweSettings {
                alg: input.alg,
                enc: input.enc,
            },
            now: deps.clock.now(),
        })?;
        let mut uow = deps.store.begin().await?;
        uow.resource_servers().insert(&rs).await?;
        let audit = event(deps, ctx, AuditKind::ResourceServerRegistered, &rs);
        append_all(uow.as_mut(), vec![audit]).await?;
        uow.commit().await?;
        Ok(ResourceServerView::of(&rs))
    }

    pub async fn update_resource_server(
        &self,
        ctx: &RequestContext,
        uri: &ResourceUri,
        update: UpdateResourceServer,
    ) -> Result<ResourceServerView, AdminError> {
        let deps = &self.deps;
        let mut uow = deps.store.begin().await?;
        let current = uow
            .resource_servers()
            .find_for_update(uri)
            .await?
            .ok_or(AdminError::NotFound)?;
        let rs = current.update(
            ResourceServerUpdate {
                keys: update.keys,
                encryption: update.encryption,
            },
            deps.clock.now(),
        )?;
        check_encryption_keys(rs.keys(), rs.encryption().alg)?;
        uow.resource_servers().update(&rs).await?;
        let audit = event(deps, ctx, AuditKind::ResourceServerUpdated, &rs);
        append_all(uow.as_mut(), vec![audit]).await?;
        uow.commit().await?;
        Ok(ResourceServerView::of(&rs))
    }

    pub async fn remove_resource_server(
        &self,
        ctx: &RequestContext,
        uri: &ResourceUri,
    ) -> Result<(), AdminError> {
        let deps = &self.deps;
        let mut uow = deps.store.begin().await?;
        if !uow.resource_servers().delete(uri).await? {
            return Err(AdminError::NotFound);
        }
        let audit = audit_event(
            deps,
            ctx,
            AuditKind::ResourceServerRemoved,
            AuditOutcome::Success,
            AuditActor::Admin,
        )
        .detail("uri", uri.as_str());
        append_all(uow.as_mut(), vec![audit]).await?;
        uow.commit().await?;
        Ok(())
    }

    pub async fn get_resource_server(
        &self,
        _ctx: &RequestContext,
        uri: &ResourceUri,
    ) -> Result<ResourceServerView, AdminError> {
        let mut uow = self.deps.store.begin().await?;
        let rs = uow
            .resource_servers()
            .find(uri)
            .await?
            .ok_or(AdminError::NotFound)?;
        Ok(ResourceServerView::of(&rs))
    }

    pub async fn list_resource_servers(
        &self,
        _ctx: &RequestContext,
        page: ListPage<ResourceUri>,
    ) -> Result<Vec<ResourceServerView>, AdminError> {
        let page = ListPage {
            limit: page.limit.clamp(1, 1000),
            ..page
        };
        let mut uow = self.deps.store.begin().await?;
        let list = uow.resource_servers().list(&page).await?;
        Ok(list.iter().map(ResourceServerView::of).collect())
    }
}
