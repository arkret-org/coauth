//! Admin endpoint for checking connector provider health.
//!
//! Wire shape lives in `coauth-admin-types::connector_health` so codmin
//! and any other admin client deserialize the same struct rustc has
//! type-checked the backend against.

use coauth_admin_types::{ConnectorHealthReport, ConnectorHealthStatus, ConnectorHealthView};
use coauth_principal::ConnectorRegistry;
use salvo::prelude::*;

use crate::JsonResult;
use crate::handlers::admin::call_context::extract_call_context;
use crate::handlers::common::DepotExt;
use crate::salvo_utils::endpoint;

/// Try to obtain a [`ConnectorRegistry`] from the depot.
fn get_registry(depot: &Depot) -> Option<ConnectorRegistry> {
    depot
        .get::<ConnectorRegistry>("connector_registry")
        .cloned()
        .ok()
}
#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.connector_health", skip_all)]
pub async fn handler(req: &mut Request, depot: &Depot) -> JsonResult<ConnectorHealthReport> {
    // Finish the admin authorization transaction before a provider borrows
    // a connection for its own probe.
    // Token and user lookups are read-only. Session activity is recorded
    // by the independent activity tracker outside this repository.
    extract_call_context(req, depot)
        .await?
        .repo
        .cancel()
        .await?;

    let providers = if let Some(registry) = get_registry(depot) {
        // Use the registry: check health for every registered provider.
        let health_results = registry.check_all_health().await;
        health_results
            .into_iter()
            .map(|(name, result)| {
                let provider_ref = registry.get(name);
                let account_id = provider_ref.map_or_default(|p| p.account_id().to_owned());
                let (status, error) = match result {
                    Ok(()) => (ConnectorHealthStatus::Healthy, None),
                    Err(e) => (ConnectorHealthStatus::Unhealthy, Some(e)),
                };
                ConnectorHealthView {
                    provider: name.to_owned(),
                    account_id,
                    status,
                    error,
                }
            })
            .collect()
    } else {
        let station = depot.station()?;
        let (status, error) = match station.is_handle_available("__health_check__").await {
            Ok(_) => (ConnectorHealthStatus::Healthy, None),
            Err(e) => (ConnectorHealthStatus::Unhealthy, Some(e.to_string())),
        };
        vec![ConnectorHealthView {
            provider: "principal".to_owned(),
            account_id: station.account_id().to_owned(),
            status,
            error,
        }]
    };

    Ok(Json(ConnectorHealthReport { providers }))
}

#[cfg(test)]
mod tests {
    use hyper::{Request, StatusCode};

    use super::ConnectorHealthReport;
    use crate::handlers::test_utils::{RequestBuilderExt, ResponseExt, TestState, setup};

    #[tokio::test]
    async fn principal_probe_can_reuse_the_admin_connection() {
        setup();
        let Some(pool) =
            coauth_storage_postgres::test_utils::setup_test_pool_with_max_size(1).await
        else {
            return;
        };
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:coauth:admin").await;
        let response = state
            .request(
                Request::get("/_coauth/admin/connector-health")
                    .bearer(&token)
                    .empty(),
            )
            .await;
        response.assert_status(StatusCode::OK);
        let report: ConnectorHealthReport = response.json();
        assert_eq!(report.providers.len(), 1);
        assert!(report.providers[0].status.is_healthy());
        state.shutdown().await;
    }
}
