// Copyright 2024, 2025 Taidge Ltd.
// Copyright 2021-2024 The Matrix.org Foundation C.I.C.
//
// SPDX-License-Identifier: Apache-2.0

use anyhow::Context as _;
use coauth_admin_types::health::{AuthorityHealth, Readiness};
use coauth_config::ArkretConfig;
use coauth_keyring::Keyring;
use diesel_async::pooled_connection::deadpool::Pool as DieselPool;
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use http::HeaderValue;
use salvo::prelude::*;
use tracing::{Instrument, info_span};

use crate::salvo_utils::InternalError;
use crate::services::station_trust;

/// Process liveness must not depend on PostgreSQL or signing-key readiness.
#[handler]
pub async fn livez() -> &'static str {
    "ok"
}

#[handler]
pub async fn get(depot: &Depot) -> Result<Json<AuthorityHealth>, InternalError> {
    check_postgres(depot).await?;
    Ok(Json(health_payload(depot, true, None)))
}

#[handler]
pub async fn readyz(
    depot: &Depot,
    res: &mut Response,
) -> Result<Json<AuthorityHealth>, InternalError> {
    check_postgres(depot).await?;
    check_jwks(depot)?;
    let station_trust_ready = station_trust_ready(depot);
    let pq_hybrid_tls_ready = pq_hybrid_tls_ready(depot);
    let ready = station_trust_ready && pq_hybrid_tls_ready;
    let reason = if !station_trust_ready {
        Some("station_trust_waiting")
    } else if !pq_hybrid_tls_ready {
        Some("pq_hybrid_tls_probe_missing")
    } else {
        None
    };
    if !ready {
        res.status_code(StatusCode::SERVICE_UNAVAILABLE);
        res.headers_mut()
            .insert("retry-after", HeaderValue::from_static("5"));
    }
    Ok(Json(health_payload(depot, ready, reason)))
}

fn health_payload(depot: &Depot, ok: bool, reason: Option<&str>) -> AuthorityHealth {
    let owning_station = depot
        .get::<ArkretConfig>("arkret_config")
        .ok()
        .and_then(|config| config.owning_station())
        .map(|station| station.name.clone());
    AuthorityHealth {
        ok,
        service: "coauth".into(),
        component_role: "station_account_authority".into(),
        owning_station,
        station_trust: Readiness::from_ready(station_trust_ready(depot)),
        pq_hybrid_tls: Readiness::from_ready(pq_hybrid_tls_ready(depot)),
        reason: reason.map(str::to_owned),
    }
}

fn station_trust_ready(depot: &Depot) -> bool {
    depot
        .get::<ArkretConfig>("arkret_config")
        .is_ok_and(station_trust::is_ready)
}

fn pq_hybrid_tls_ready(depot: &Depot) -> bool {
    let development_mode = depot
        .get::<bool>("development_mode")
        .copied()
        .unwrap_or(false);
    depot
        .get::<ArkretConfig>("arkret_config")
        .is_ok_and(|config| config.pq_hybrid_tls_ready(development_mode))
}

async fn check_postgres(depot: &Depot) -> Result<(), InternalError> {
    let pool = depot
        .get::<DieselPool<AsyncPgConnection>>("pg_pool")
        .map_err(|_| InternalError::from_anyhow(anyhow::anyhow!("pg_pool not found in depot")))?;

    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut conn = coauth_storage_postgres::pool::get_connection(pool).await?;
        diesel::sql_query("SELECT 1")
            .execute(&mut *conn)
            .instrument(info_span!("DB health"))
            .await?;
        Ok::<_, anyhow::Error>(())
    })
    .await
    .map_err(|error| InternalError::from_anyhow(error.into()))?
    .map_err(InternalError::from_anyhow)?;

    Ok(())
}

fn check_jwks(depot: &Depot) -> Result<(), InternalError> {
    let keyring = depot
        .get::<Keyring>("keyring")
        .map_err(|_| InternalError::from_anyhow(anyhow::anyhow!("keyring not found in depot")))?;

    let public_jwks = keyring.public_jwks();
    if public_jwks.is_empty() {
        return Err(InternalError::from_anyhow(anyhow::anyhow!(
            "keyring does not expose any public JWKS keys"
        )));
    }
    serde_json::to_value(&public_jwks)
        .context("public JWKS could not be serialized")
        .map_err(InternalError::from_anyhow)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use coauth_keyring::{JsonWebKey, JsonWebKeySet, Keyring, PrivateKey};

    use super::*;

    #[test]
    fn jwks_check_accepts_materialized_public_keys() {
        let rsa = PrivateKey::load_pem(include_str!("../../../keyring/tests/keys/rsa.pkcs1.pem"))
            .expect("test RSA key should load");
        let keyring = Keyring::new(JsonWebKeySet::new(vec![
            JsonWebKey::new(rsa).with_kid("readyz-rsa"),
        ]));
        let mut depot = Depot::new();
        depot.insert("keyring", keyring);

        assert!(check_jwks(&depot).is_ok());
    }

    #[test]
    fn jwks_check_rejects_empty_keyring() {
        let mut depot = Depot::new();
        depot.insert("keyring", Keyring::default());

        assert!(check_jwks(&depot).is_err());
    }

    #[test]
    fn pq_hybrid_tls_readiness_gates_high_security_profiles() {
        use coauth_config::{DeploymentProfileConfig, PqHybridTlsProbeState};

        let mut depot = Depot::new();
        let cfg = ArkretConfig {
            deployment_profile: DeploymentProfileConfig::SovereignDeployment,
            pq_hybrid_tls_probe: PqHybridTlsProbeState::from_value(None),
            ..ArkretConfig::default()
        };
        depot.insert("arkret_config", cfg.clone());
        depot.insert("development_mode", false);
        assert!(!pq_hybrid_tls_ready(&depot));

        cfg.set_pq_hybrid_tls_probe_verified();
        assert!(pq_hybrid_tls_ready(&depot));
    }
}
