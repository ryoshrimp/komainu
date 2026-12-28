//! The `serve` and `migrate` commands: listeners, background jobs and graceful shutdown.

use std::net::SocketAddr;
use std::sync::Arc;

use komainu::adapter_postgres::{PgUnitOfWorkFactory, connect, migrate};
use komainu_vc_postgres::{PostgresIssuanceStore, PostgresStatusListStore};
use listenfd::ListenFd;
use metrics_exporter_prometheus::PrometheusHandle;
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::credential_issuer::{self, ServerCredentialDatasets};
use crate::wiring::{Settings, background_context, services_with_datasets};
use crate::{Exit, cleanup, ops, rotation};

/// `komainu migrate`: applies the embedded migrations.
pub(crate) async fn run_migrate(settings: Settings) -> Result<(), Exit> {
    let pool = connect(&settings.pg).await.map_err(Exit::runtime)?;
    migrate(&pool).await.map_err(Exit::runtime)?;
    PostgresIssuanceStore::new(pool.clone())
        .migrate()
        .await
        .map_err(Exit::runtime)?;
    PostgresStatusListStore::new(pool)
        .migrate()
        .await
        .map_err(Exit::runtime)?;
    Ok(())
}

/// `komainu serve`. Returns when the servers have stopped; the error carries the exit code.
pub(crate) async fn run_serve(
    settings: Settings,
    migrate_first: bool,
    metrics: PrometheusHandle,
    mut inherited: ListenFd,
) -> Result<(), Exit> {
    // Handlers are installed before anything else so an early signal is not lost.
    let mut sigterm = signal(SignalKind::terminate()).map_err(Exit::runtime)?;
    let mut sigint = signal(SignalKind::interrupt()).map_err(Exit::runtime)?;

    let pool = match connect(&settings.pg).await {
        Ok(pool) => pool,
        Err(error) => {
            tracing::error!(%error, "cannot connect to the database");
            return Err(Exit::runtime(error));
        }
    };
    if migrate_first && let Err(error) = migrate(&pool).await {
        tracing::error!(%error, "migration failed");
        return Err(Exit::runtime(error));
    }
    if migrate_first && let Err(error) = PostgresIssuanceStore::new(pool.clone()).migrate().await {
        tracing::error!(%error, "migration of the issuance store failed");
        return Err(Exit::runtime(error));
    }
    if migrate_first && let Err(error) = PostgresStatusListStore::new(pool.clone()).migrate().await
    {
        tracing::error!(%error, "migration of the status list store failed");
        return Err(Exit::runtime(error));
    }

    let Settings {
        application,
        http,
        listen,
        ops_listen,
        shutdown_timeout,
        cleanup: cleanup_config,
        key_sealer,
        rotation_interval,
        metadata_document_fetcher,
        metadata,
        wallet_attestation,
        credential_issuer,
        credential_keys,
        ..
    } = settings;
    let (credential_key_config, datasets) = match &credential_issuer {
        Some(issuer) => {
            if issuer.issuer_state_key.is_none() {
                tracing::warn!(
                    "credential_issuer.issuer_state_secret is empty: issuer_state values are signed with a key made at start and are not valid on other instances"
                );
            }
            (
                Some(credential_keys.load().map_err(Exit::usage)?),
                Some(
                    Arc::new(ServerCredentialDatasets::new(issuer).map_err(Exit::runtime)?)
                        as Arc<dyn komainu::application::port::CredentialDatasets>,
                ),
            )
        }
        None => (None, None),
    };
    let services = services_with_datasets(
        PgUnitOfWorkFactory::new(pool.clone()),
        application,
        http,
        key_sealer,
        metadata_document_fetcher,
        metadata,
        credential_key_config,
        wallet_attestation,
        datasets,
    )
    .map_err(Exit::runtime)?;
    let signing_keys = services.komainu.signing_keys().cloned();
    if let Some(service) = &signing_keys
        && let Err(error) = rotation::run_once(service).await
    {
        tracing::error!(%error, "initial signing key rotation failed");
        return Err(Exit::runtime(error));
    }
    match services
        .komainu
        .admin()
        .clients_with_disabled_access_token_alg(&background_context())
        .await
    {
        Ok(clients) => {
            for (id, alg) in clients {
                tracing::warn!(
                    client_id = %id.as_inner(),
                    alg = alg.as_str(),
                    "jwt access token client uses a signing algorithm that is not enabled; token requests will fail"
                );
            }
        }
        Err(error) => tracing::warn!(%error, "cannot check jwt access token clients"),
    }
    match services
        .komainu
        .admin()
        .introspection_clients_with_disabled_alg(&background_context())
        .await
    {
        Ok(clients) => {
            for (id, alg) in clients {
                tracing::warn!(
                    client_id = %id.as_inner(),
                    alg = alg.as_str(),
                    "introspection client uses a signing algorithm that is not enabled; JWT introspection responses will fail"
                );
            }
        }
        Err(error) => {
            tracing::warn!(%error, "cannot check introspection client signing algorithms")
        }
    }
    match services
        .komainu
        .admin()
        .clients_with_disabled_authorization_response_alg(&background_context())
        .await
    {
        Ok(clients) => {
            for (id, alg) in clients {
                tracing::warn!(
                    client_id = %id.as_inner(),
                    alg = alg.as_str(),
                    "client uses the jwt response mode with a signing algorithm that is not enabled; its jwt authorization responses will fail"
                );
            }
        }
        Err(error) => {
            tracing::warn!(%error, "cannot check authorization response signing algorithms")
        }
    }
    match services
        .komainu
        .admin()
        .introspection_clients_without_resources(&background_context())
        .await
    {
        Ok(clients) => {
            for id in clients {
                tracing::warn!(
                    client_id = %id.as_inner(),
                    "introspection client has no introspection_resources; every introspection answer will be active: false"
                );
            }
        }
        Err(error) => tracing::warn!(%error, "cannot check introspection clients"),
    }

    let is_inherited = inherited.len() > 0;
    let (main_listener, ops_listener) = if is_inherited {
        (
            take_inherited(&mut inherited, 0, 2)?,
            take_inherited(&mut inherited, 1, 2)?,
        )
    } else {
        (bind(listen).await?, bind(ops_listen).await?)
    };

    let main_addr = main_listener.local_addr().map_err(Exit::runtime)?;
    let ops_addr = ops_listener.local_addr().map_err(Exit::runtime)?;

    let (stop_tx, stop_rx) = watch::channel(false);
    let mut tasks = JoinSet::new();
    let mut router = services.komainu.router();
    let mut issuance_store = None;
    let mut offer_store = None;
    if let Some(issuer) = &credential_issuer {
        let built = credential_issuer::build(issuer, &services.komainu, &pool).map_err(|e| {
            tracing::error!(error = %e, "cannot set up the Credential Issuer");
            Exit::runtime(e)
        })?;
        // The body limit of these routes is set by the issuer router (`DefaultBodyLimit` of
        // 256 KiB and the `MAX_REQUEST_BYTES` of komainu-vci), not by the layers of the AS router.
        router = router.merge(built.router.layer(axum::middleware::from_fn(
            komainu::http::strip_client_certificate_headers,
        )));
        issuance_store = built.issuance_store;
        offer_store = Some(built.offer_store);
    }
    let app = router.into_make_service_with_connect_info::<SocketAddr>();
    let stop = stopped(stop_rx.clone());
    tasks.spawn(async move {
        axum::serve(main_listener, app)
            .with_graceful_shutdown(stop)
            .await
    });
    let ops_app = ops::router(services.komainu.maintenance().clone(), metrics);
    let stop = stopped(stop_rx.clone());
    tasks.spawn(async move {
        axum::serve(ops_listener, ops_app)
            .with_graceful_shutdown(stop)
            .await
    });
    if cleanup_config.enabled {
        let interval = std::time::Duration::from_secs(cleanup_config.interval_secs);
        let stop = stopped(stop_rx.clone());
        let maintenance = services.komainu.maintenance().clone();
        tasks.spawn(async move {
            cleanup::run_periodic(maintenance, interval, stop).await;
            Ok(())
        });
    }

    if cleanup_config.enabled && (issuance_store.is_some() || offer_store.is_some()) {
        let interval = std::time::Duration::from_secs(cleanup_config.interval_secs);
        let stop = stopped(stop_rx.clone());
        tasks.spawn(async move {
            let mut stop = std::pin::pin!(stop);
            loop {
                tokio::select! {
                    () = &mut stop => return Ok(()),
                    () = tokio::time::sleep(interval) => {
                        let now = time::OffsetDateTime::now_utc();
                        if let Some(store) = &issuance_store {
                            match store.delete_expired(now).await {
                                Ok(count) => tracing::info!(count, "expired issuance records deleted"),
                                Err(error) => tracing::warn!(%error, "cannot delete expired issuance records"),
                            }
                        }
                        if let Some(store) = &offer_store {
                            match store.delete_expired(now).await {
                                Ok(count) => tracing::info!(count, "expired credential offers deleted"),
                                Err(error) => tracing::warn!(%error, "cannot delete expired credential offers"),
                            }
                        }
                    }
                }
            }
        });
    }

    if let Some(service) = signing_keys {
        let stop = stopped(stop_rx.clone());
        tasks.spawn(async move {
            rotation::run_periodic(service, rotation_interval, stop).await;
            Ok(())
        });
    }

    tracing::info!(
        listen = %main_addr,
        ops_listen = %ops_addr,
        inherited = is_inherited,
        version = env!("CARGO_PKG_VERSION"),
        "komainu started"
    );

    let mut failed = false;
    tokio::select! {
        _ = sigterm.recv() => tracing::info!("shutdown requested"),
        _ = sigint.recv() => tracing::info!("shutdown requested"),
        finished = tasks.join_next() => {
            // A server or job ended before any signal: treat it as a failure and stop the rest.
            failed = true;
            tracing::error!(result = ?finished, "a server task ended unexpectedly");
        }
    }
    let _ = stop_tx.send(true);

    let drain = async {
        while let Some(finished) = tasks.join_next().await {
            if !matches!(finished, Ok(Ok(()))) {
                failed = true;
            }
        }
        failed
    };
    match tokio::time::timeout(shutdown_timeout, drain).await {
        Ok(false) => Ok(()),
        Ok(true) => Err(Exit::runtime("a server task failed")),
        Err(_) => {
            tracing::warn!(
                timeout_secs = shutdown_timeout.as_secs(),
                "shutdown timed out with requests still in flight"
            );
            Err(Exit::runtime("shutdown timed out"))
        }
    }
}

/// Takes the inherited TCP listener at `index`; any other layout than `expected` listeners is
/// an error.
fn take_inherited(
    inherited: &mut ListenFd,
    index: usize,
    expected: usize,
) -> Result<TcpListener, Exit> {
    let listener = match inherited.take_tcp_listener(index) {
        Ok(Some(listener)) if inherited.len() == expected => listener,
        _ => {
            tracing::error!("inherited sockets: expected 2 TCP listeners (main, ops)");
            return Err(Exit::runtime(
                "inherited sockets: expected 2 TCP listeners (main, ops)",
            ));
        }
    };
    listener.set_nonblocking(true).map_err(Exit::runtime)?;
    TcpListener::from_std(listener).map_err(Exit::runtime)
}

async fn bind(addr: SocketAddr) -> Result<TcpListener, Exit> {
    TcpListener::bind(addr).await.map_err(|error| {
        tracing::error!(%error, %addr, "cannot bind the listener");
        Exit::runtime(format!("cannot bind {addr}: {error}"))
    })
}

/// Resolves once the shutdown flag is set.
async fn stopped(mut stop: watch::Receiver<bool>) {
    let _ = stop.wait_for(|stopped| *stopped).await;
}
