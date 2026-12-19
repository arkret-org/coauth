//! Database-backed [`ConnectorAdmin`] for coauth's account/profile facade.
//!
//! Replaces the former in-memory connector mock, whose
//! non-persistent state lost all accounts on every coauth restart and made the
//! OIDC token-exchange device upsert fail with "No account found" (a
//! `session-grants` 500 when logging back into a pre-existing account).
//!
//! coauth's own persistent `users` table is the authoritative account store —
//! registration, profile updates and lifecycle changes write it directly (see
//! `services::user_profile` / `services::user_admin`). This adapter therefore:
//!
//! * resolves reads (`query_user`, `is_handle_available`) straight from `users`, so the value is
//!   always the real, persisted profile; and
//! * treats the account/device *mutation* hooks as no-ops — they exist to mirror state into a
//!   downstream principal projection, but here there is no separate projection to keep (the device
//!   set has no reader: the admin device list aggregates session grants, and coland is the
//!   authoritative device store).
//!
//! The result removes the mock-vs-real divergence entirely: a single source of
//! truth (`users`), persistent across restarts, no shadow state to drift.

use std::collections::HashSet;

use anyhow::Context as _;
use async_trait::async_trait;
use coauth_config::{ArkretConfig, StationConfig};
use coauth_data::{BoxRepositoryFactory, RepositoryAccess};
use coauth_principal::{
    ConnectorAccountProfile, ConnectorAdmin, ConnectorProvider, ConnectorProvisionRequest,
    PrincipalAccountStatusPublicationRequest, PrincipalErasureReceiptRequest,
};

/// `ConnectorAdmin` backed by coauth's own Postgres (`users`).
pub struct DbConnectorAdmin {
    account_id: String,
    repository_factory: BoxRepositoryFactory,
    arkret_config: ArkretConfig,
    http_client: reqwest::Client,
    peer_signing: Option<PeerSigningContext>,
}

#[derive(Clone)]
struct PeerSigningContext {
    keyring: coauth_keyring::Keyring,
    source_trust_domain: arkret_identifiers::TrustDomainId,
    url_builder: coauth_data::UrlBuilder,
}

impl DbConnectorAdmin {
    /// Create a facade rooted at `account_id`, reading accounts
    /// through `repository_factory`.
    #[must_use]
    pub fn new(
        account_id: impl Into<String>,
        repository_factory: BoxRepositoryFactory,
        arkret_config: ArkretConfig,
        http_client: reqwest::Client,
    ) -> Self {
        Self {
            account_id: account_id.into(),
            repository_factory,
            arkret_config,
            http_client,
            peer_signing: None,
        }
    }

    /// Attach the private Account Authority signing material used for RFC
    /// 9421 peer requests on behalf of the owning Station.
    #[must_use]
    pub fn with_peer_signing(
        mut self,
        keyring: coauth_keyring::Keyring,
        source_trust_domain: arkret_identifiers::TrustDomainId,
        url_builder: coauth_data::UrlBuilder,
    ) -> Self {
        self.peer_signing = Some(PeerSigningContext {
            keyring,
            source_trust_domain,
            url_builder,
        });
        self
    }
}

fn default_station(arkret_config: &ArkretConfig) -> Result<&StationConfig, anyhow::Error> {
    arkret_config.owning_station().context(
        "account-status publication has no configured owning Station or its selection is ambiguous",
    )
}

/// Resolve the verified owning Station identity delegated to this private
/// Account Authority component.
fn owning_station_peer_identity(
    arkret_config: &ArkretConfig,
) -> Result<(arkret_identifiers::DidCoreId, arkret_identifiers::Did), anyhow::Error> {
    let identity = arkret_config
        .runtime_owning_station_identity
        .get()
        .ok_or_else(|| anyhow::anyhow!("owning Station identity is not verified"))?;
    Ok((identity.station_id, identity.did))
}

#[async_trait]
impl ConnectorAdmin for DbConnectorAdmin {
    fn account_id(&self) -> &str {
        self.account_id.as_str()
    }

    fn account_status_destination(
        &self,
    ) -> Result<(String, arkret_identifiers::DidCoreId), anyhow::Error> {
        let target = default_station(&self.arkret_config)?;
        let audience = crate::services::station_trust::effective_audience_shared(target)
            .context("configured Station identity is unavailable or stale")?;
        Ok((target.name.clone(), audience))
    }

    async fn verify_token(&self, _token: &str) -> Result<bool, anyhow::Error> {
        // coauth IS the principal authority — there is no separate downstream
        // principal service whose bearer this would validate. Session-grant
        // introspection uses its own static Station bearer check, so
        // this never honours a token of its own.
        Ok(false)
    }

    async fn query_user(&self, handle: &str) -> Result<ConnectorAccountProfile, anyhow::Error> {
        let mut repo = self
            .repository_factory
            .read()
            .await
            .map_err(|error| anyhow::anyhow!("acquire repository: {error}"))?;
        let user = repo
            .user()
            .find_by_handle(handle)
            .await
            .map_err(|error| anyhow::anyhow!("user lookup: {error}"))?;
        repo.cancel().await.ok();
        let user = user.ok_or_else(|| anyhow::anyhow!("No account found for {handle}"))?;
        Ok(ConnectorAccountProfile {
            displayname: user.display_name.clone(),
            avatar_url: user.avatar_url.clone(),
            deactivated: user.deactivated_at.is_some(),
        })
    }

    async fn is_handle_available(&self, handle: &str) -> Result<bool, anyhow::Error> {
        let mut repo = self
            .repository_factory
            .read()
            .await
            .map_err(|error| anyhow::anyhow!("acquire repository: {error}"))?;
        let exists = repo
            .user()
            .exists(handle)
            .await
            .map_err(|error| anyhow::anyhow!("user exists: {error}"))?;
        repo.cancel().await.ok();
        Ok(!exists)
    }

    // ── Mutation hooks: intentional no-ops ────────────────────────────────
    // coauth maintains the authoritative `users` row directly for each of
    // these (registration creates it; `user_profile`/`user_admin` patch the
    // profile + activation; account deletion runs through the user repo /
    // DeactivateUserJob). There is no separate persistent projection to update,
    // and the device set has no reader, so mirroring here would only
    // reintroduce drift.

    async fn provision_user(
        &self,
        _request: &ConnectorProvisionRequest,
    ) -> Result<bool, anyhow::Error> {
        Ok(false)
    }

    async fn upsert_device(
        &self,
        _handle: &str,
        _device_id: &str,
        _initial_display_name: Option<&str>,
    ) -> Result<(), anyhow::Error> {
        Ok(())
    }

    async fn update_device_display_name(
        &self,
        _handle: &str,
        _device_id: &str,
        _display_name: &str,
    ) -> Result<(), anyhow::Error> {
        Ok(())
    }

    async fn delete_device(&self, _handle: &str, _device_id: &str) -> Result<(), anyhow::Error> {
        Ok(())
    }

    async fn sync_devices(
        &self,
        _handle: &str,
        _devices: HashSet<String>,
    ) -> Result<(), anyhow::Error> {
        Ok(())
    }

    async fn submit_account_status_publication(
        &self,
        request: &PrincipalAccountStatusPublicationRequest,
    ) -> Result<
        arkret_models_kernel::account_lifecycle::AccountStatusPublicationResponseBody,
        anyhow::Error,
    > {
        let target = self
            .arkret_config
            .stations
            .iter()
            .find(|server| server.name == request.destination_name())
            .context("account-status destination Station is no longer configured")?;
        let signing = self
            .peer_signing
            .as_ref()
            .context("account-status peer signing configuration is unavailable")?;
        let (source_id, source_did) = owning_station_peer_identity(&self.arkret_config)?;
        let destination_id = crate::services::station_trust::effective_audience_shared(target)
            .context("owning Station identity is unavailable or stale")?;
        let identity = arkret_models_crypto::http_bodies::KeyPackagesClaimServiceBinding {
            source_id,
            destination_id: destination_id.clone(),
        };
        let client = crate::services::peer_protocol_client::PeerProtocolClient::new(
            target,
            &self.http_client,
            &signing.keyring,
            source_did,
            identity,
            signing.source_trust_domain.clone(),
        )?;
        anyhow::ensure!(
            destination_id == request.body().record().account_id.station_id,
            "account-status destination differs from the signed owning Station"
        );
        let outcome = match client
            .post_account_status_publication(request.body(), request.idempotency_key())
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                use crate::services::peer_protocol_client::PeerProtocolClientError;
                if let PeerProtocolClientError::Status {
                    status,
                    problem: Some(problem),
                } = &error
                    && let Some(reason) =
                        coauth_principal::PublicationRejection::from_problem(*status, problem)
                {
                    if reason == coauth_principal::PublicationRejection::Fork {
                        let mut repo = self.repository_factory.create().await?;
                        repo.account_status_ledger()
                            .quarantine_fork(request.body().record(), &destination_id, problem)
                            .await?;
                        repo.save().await?;
                    }
                    return Err(anyhow::Error::new(error).context(reason));
                }
                return Err(error.into());
            }
        };
        outcome.validate_for_request(request.body())?;
        if outcome.status == arkret_models_kernel::account_lifecycle::AccountStatusPublicationStatus::DependencyMissing {
            return Ok(outcome);
        }
        let receipt = outcome
            .receipt
            .as_ref()
            .context("terminal account-status outcome lacks a receipt")?;
        anyhow::ensure!(
            receipt.receiver_id == destination_id,
            "account-status receipt names another Station"
        );
        let enrollment = {
            let mut repo = self.repository_factory.read().await?;
            let enrollment = repo.station_trust().find_by_name(&target.name).await?;
            repo.cancel().await?;
            enrollment.context("account-status receiver is no longer enrolled")?
        };
        crate::services::station_trust::verify_status_receipt(
            &self.http_client,
            target,
            &enrollment,
            receipt,
        )
        .await?;
        let mut repo = self.repository_factory.create().await?;
        repo.account_status_ledger().retain_receipt(receipt).await?;
        repo.save().await?;
        Ok(outcome)
    }

    async fn erasure_receipt(
        &self,
        request: &PrincipalErasureReceiptRequest,
    ) -> Result<
        Option<arkret_models_kernel::governance::erasure::ErasureReceiptPackage>,
        anyhow::Error,
    > {
        use arkret_models_kernel::governance::erasure::{
            ErasureStorageBoundary, ErasureSubjectKind, account_erasure_receipt_id,
        };

        use crate::services::peer_protocol_client::PeerProtocolClientError;

        let target = self
            .arkret_config
            .stations
            .iter()
            .find(|server| server.name == request.destination_name())
            .context("erasure-receipt destination Station is no longer configured")?;
        let signing = self
            .peer_signing
            .as_ref()
            .context("erasure-receipt peer signing configuration is unavailable")?;
        let (source_id, source_did) = owning_station_peer_identity(&self.arkret_config)?;
        let destination_id = crate::services::station_trust::effective_audience_shared(target)
            .context("owning Station identity is unavailable or stale")?;
        let identity = arkret_models_crypto::http_bodies::KeyPackagesClaimServiceBinding {
            source_id,
            destination_id,
        };
        let client = crate::services::peer_protocol_client::PeerProtocolClient::new(
            target,
            &self.http_client,
            &signing.keyring,
            source_did,
            identity,
            signing.source_trust_domain.clone(),
        )?;
        let receipt_id = account_erasure_receipt_id(
            request.triggering_status_record_id(),
            ErasureStorageBoundary::AccountPrivateStore,
        );
        let package = match client.get_erasure_receipt(&receipt_id).await {
            Ok(resource) => resource,
            Err(PeerProtocolClientError::Status { status: 404, .. }) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        package.validate_bindings()?;
        anyhow::ensure!(
            package.receipt.receipt_id == receipt_id,
            "receipt id mismatch"
        );
        anyhow::ensure!(
            package.receipt.trigger
                == arkret_models_kernel::events_payloads::event_wire::ErasureTrigger::AccountStatusRecord {
                    account_status_record_id: request.triggering_status_record_id().clone(),
                },
            "receipt triggering status record mismatch"
        );
        anyhow::ensure!(
            package.receipt.subject.kind == ErasureSubjectKind::Principal
                && package.receipt.subject.subject_ref == request.principal_id().as_str(),
            "receipt principal subject mismatch"
        );
        anyhow::ensure!(
            package.receipt.scope.storage_boundary == ErasureStorageBoundary::AccountPrivateStore,
            "receipt storage boundary mismatch"
        );
        anyhow::ensure!(
            package.receipt.scope.service_scope.as_deref()
                == Some("account_status.erasure_execution"),
            "receipt service scope mismatch"
        );
        anyhow::ensure!(
            package.receipt.scope.target_refs.is_none(),
            "principal erasure requires an unqualified target scope"
        );
        anyhow::ensure!(
            !request.account_id().trim().is_empty(),
            "account id is empty"
        );
        let mut repo = self.repository_factory.read().await?;
        let resolver =
            crate::services::did_resolver::default_did_resolver_service(&self.arkret_config);
        let binding_store = crate::services::did_binding::shared_verified_did_binding_store();
        crate::services::erasure_receipt::verify_erasure_receipt_package(
            &self.http_client,
            &signing.url_builder,
            &self.arkret_config,
            &signing.keyring,
            &mut repo,
            resolver.as_ref(),
            binding_store.as_ref(),
            &package,
            arkret_canonical::Timestamp::now(),
        )
        .await?;
        Ok(Some(package))
    }

    async fn delete_user(&self, _handle: &str, erase: bool) -> Result<(), anyhow::Error> {
        anyhow::bail!(unsupported_principal_delete_reason(erase))
    }

    async fn set_displayname(
        &self,
        _handle: &str,
        _displayname: &str,
    ) -> Result<(), anyhow::Error> {
        Ok(())
    }

    async fn unset_displayname(&self, _handle: &str) -> Result<(), anyhow::Error> {
        Ok(())
    }
}

impl ConnectorProvider for DbConnectorAdmin {
    #[allow(
        clippy::unnecessary_literal_bound,
        reason = "the public provider trait permits names borrowed from provider state"
    )]
    fn provider_name(&self) -> &str {
        "principal"
    }
}

fn unsupported_principal_delete_reason(erase: bool) -> &'static str {
    if erase {
        "hard erasure cannot be requested: the peer protocol has no typed erasure command carrier"
    } else {
        "principal account deactivation must be driven by the signed account-status publication"
    }
}

#[cfg(test)]
mod tests {
    use super::{default_station, unsupported_principal_delete_reason};

    fn station(name: &str) -> coauth_config::StationConfig {
        coauth_config::StationConfig {
            name: name.to_owned(),
            endpoint: "https://principal.example/".parse().unwrap(),
            internal_authority_shared_secret: None,
            embedded_webvh_registration_bearer: None,
            trust_domain: None,
        }
    }

    #[test]
    fn account_status_destination_uses_the_only_configured_station() {
        let config = coauth_config::ArkretConfig {
            stations: vec![station("coland-dev")],
            ..coauth_config::ArkretConfig::default()
        };

        let server = default_station(&config).expect("single destination");

        assert_eq!(server.name, "coland-dev");
    }

    #[test]
    fn account_status_destination_fails_closed_when_not_unique() {
        let empty = coauth_config::ArkretConfig::default();
        assert!(
            default_station(&empty)
                .unwrap_err()
                .to_string()
                .contains("no configured owning Station")
        );

        let ambiguous = coauth_config::ArkretConfig {
            stations: vec![station("a"), station("b")],
            ..coauth_config::ArkretConfig::default()
        };
        assert!(
            default_station(&ambiguous)
                .unwrap_err()
                .to_string()
                .contains("ambiguous")
        );
    }

    #[test]
    fn account_status_destination_uses_the_owning_station_among_peers() {
        let mut config = coauth_config::ArkretConfig {
            owning_station: Some("b".to_owned()),
            stations: vec![station("a"), station("b")],
            ..coauth_config::ArkretConfig::default()
        };
        assert_eq!(default_station(&config).unwrap().name, "b");
        config.stations.reverse();
        assert_eq!(default_station(&config).unwrap().name, "b");
        config.owning_station = Some("missing".to_owned());
        assert!(default_station(&config).is_err());
        config.stations.truncate(1);
        assert!(default_station(&config).is_err());
    }

    #[test]
    fn unsupported_principal_delete_never_reports_false_success() {
        assert!(unsupported_principal_delete_reason(false).contains("account-status publication"));
        assert!(unsupported_principal_delete_reason(true).contains("no typed erasure command"));
    }
}
