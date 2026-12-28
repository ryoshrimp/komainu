//! Periodic purge of expired data.

use std::time::Duration;

use komainu::application::{MaintenanceService, PurgeReport, StoreError};
use metrics::counter;

use crate::wiring::background_context;

/// Runs one purge and records logs/metrics. Never panics on store errors.
pub async fn run_once(service: &MaintenanceService) -> Result<PurgeReport, StoreError> {
    match service.purge_expired(&background_context()).await {
        Ok(report) => {
            let counts = report.counts;
            let kinds = [
                ("authorization_requests", counts.authorization_requests),
                (
                    "deferred_authorization_errors",
                    counts.deferred_authorization_errors,
                ),
                (
                    "pushed_authorization_requests",
                    counts.pushed_authorization_requests,
                ),
                ("authorization_codes", counts.authorization_codes),
                ("pre_authorized_codes", counts.pre_authorized_codes),
                ("device_authorizations", counts.device_authorizations),
                ("user_code_attempts", counts.user_code_attempts),
                ("access_tokens", counts.access_tokens),
                ("refresh_tokens", counts.refresh_tokens),
                ("login_sessions", counts.login_sessions),
                ("grants", counts.grants),
                ("used_assertions", counts.used_assertions),
                ("audit_events", report.audit_events),
                ("unused_clients", report.unused_clients_deleted),
                (
                    "unused_metadata_document_clients",
                    report.unused_metadata_document_clients_deleted,
                ),
            ];
            for (kind, deleted) in kinds {
                counter!("komainu_cleanup_deleted_total", "kind" => kind).increment(deleted);
            }
            counter!("komainu_cleanup_runs_total", "result" => "success").increment(1);
            tracing::info!(
                authorization_requests = counts.authorization_requests,
                deferred_authorization_errors = counts.deferred_authorization_errors,
                pushed_authorization_requests = counts.pushed_authorization_requests,
                authorization_codes = counts.authorization_codes,
                pre_authorized_codes = counts.pre_authorized_codes,
                device_authorizations = counts.device_authorizations,
                user_code_attempts = counts.user_code_attempts,
                access_tokens = counts.access_tokens,
                refresh_tokens = counts.refresh_tokens,
                login_sessions = counts.login_sessions,
                grants = counts.grants,
                used_assertions = counts.used_assertions,
                audit_events = report.audit_events,
                unused_clients = report.unused_clients_deleted,
                unused_metadata_document_clients = report.unused_metadata_document_clients_deleted,
                "cleanup finished"
            );
            Ok(report)
        }
        Err(error) => {
            counter!("komainu_cleanup_runs_total", "result" => "failure").increment(1);
            tracing::warn!(%error, "cleanup failed");
            Err(error)
        }
    }
}

/// Calls run_once every interval until `shutdown` resolves. The first run is one interval after start.
pub async fn run_periodic(
    service: MaintenanceService,
    interval: Duration,
    shutdown: impl Future<Output = ()>,
) {
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => return,
            () = tokio::time::sleep(interval) => {
                // A failure is already logged and counted; try again next interval.
                let _ = run_once(&service).await;
            }
        }
    }
}
