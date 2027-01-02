//! Local account directory and signed lifecycle publication gateway.

use anyhow::Context as _;
use arkret_models_kernel::governance::erasure::{AccountErasureHomeSeal, ErasureReceiptPackage};

use crate::services::peer_protocol_client::InternalAuthorityChannel;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct HomeAdmission {
    outcome: arkret_models_kernel::account_lifecycle::AccountStatusPublicationResponseBody,
    seal: Option<AccountErasureHomeSeal>,
}

fn verify_home_seal_signature(
    seal: &AccountErasureHomeSeal,
    document: &arkret_models_identity::W3cDidDocument,
) -> anyhow::Result<()> {
    let manifest = &seal.manifest;
    arkret_identity::verify_native_with_document_relationship(
        &manifest.canonical_proof_input()?,
        &manifest.proof.signature,
        &manifest.proof.verification_method,
        &document.id,
        document,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )?;
    Ok(())
}

use async_trait::async_trait;
use coauth_config::{ArkretConfig, StationConfig};
use coauth_data::{BoxRepositoryFactory, RepositoryAccess};
use coauth_principal::{
    ConnectorAccountProfile, ConnectorAdmin, ConnectorProvider,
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

    fn uses_local_user_directory(&self) -> bool {
        true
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
        let record = request.body().record();
        anyhow::ensure!(
            destination_id == record.account_id.station_id
                && source_id == record.account_authority_id,
            "account-status destination or issuer differs from signed record"
        );
        let erasing = record.status
            == arkret_models_kernel::objects::account_status::AccountStatus::ErasurePending;
        let result = if erasing {
            let channel = InternalAuthorityChannel::new(
                &target.endpoint,
                &self.http_client,
                target.internal_authority_shared_secret(),
                destination_id.clone(),
            )?;
            let mut repo = self.repository_factory.read().await?;
            let row = repo
                .user_erasure_request()
                .lookup_by_status(record.account_status_record_id.as_str())
                .await?;
            repo.cancel().await?;
            let retention_expires_at = row
                .as_ref()
                .map(|row| {
                    crate::handlers::arkret::erasure_retention(row, &record.account_id, &source_id)
                })
                .transpose()?;
            channel.post_private_json("private_account_status_admit", "/_coland/account-authority/account-status/admit",
                &serde_json::json!({"publication":request.body(),"retention_expires_at":retention_expires_at}),
                Some(request.idempotency_key())).await
        } else {
            let identity = arkret_models_crypto::http_bodies::KeyPackagesClaimServiceBinding {
                source_id,
                destination_id: destination_id.clone(),
            };
            crate::services::peer_protocol_client::PeerProtocolClient::new(
                target,
                &self.http_client,
                &signing.keyring,
                source_did,
                identity,
                signing.source_trust_domain.clone(),
            )?
            .post_account_status_publication(request.body(), request.idempotency_key())
            .await
            .map(|outcome| HomeAdmission {
                outcome,
                seal: None,
            })
        };
        let HomeAdmission { outcome, seal } = match result {
            Ok(admission) => admission,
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
        let home_document = crate::services::station_trust::verify_status_receipt(
            &self.http_client,
            target,
            &enrollment,
            receipt,
        )
        .await?;
        if erasing {
            let seal = seal
                .as_ref()
                .context("home Station has not sealed the erasure history")?;
            seal.validate()?;
            let manifest = &seal.manifest;
            manifest.validate_for_record(record, receipt.accepted_at)?;
            verify_home_seal_signature(seal, &home_document)?;
        }
        let mut repo = self.repository_factory.create().await?;
        repo.account_status_ledger().retain_receipt(receipt).await?;
        if let Some(seal) = seal {
            repo.account_status_ledger()
                .seal_erasure_peers(&seal)
                .await?;
        }
        repo.save().await?;
        Ok(outcome)
    }

    async fn erasure_receipts(
        &self,
        request: &PrincipalErasureReceiptRequest,
    ) -> Result<Vec<ErasureReceiptPackage>, anyhow::Error> {
        use arkret_models_kernel::governance::erasure::{
            ErasureStorageBoundary, ErasureSubjectKind,
        };

        let target = default_station(&self.arkret_config)?;
        anyhow::ensure!(
            target.name == request.destination_name(),
            "erasure-receipt reader must target the owning Station"
        );
        let signing = self
            .peer_signing
            .as_ref()
            .context("erasure-receipt peer signing configuration is unavailable")?;
        let (source_id, _) = owning_station_peer_identity(&self.arkret_config)?;
        let destination_id = crate::services::station_trust::effective_audience_shared(target)
            .context("owning Station identity is unavailable or stale")?;
        anyhow::ensure!(
            request.account_id()
                == arkret_wire::AccountId::new(
                    request.principal_id().clone(),
                    destination_id.clone()
                )
                .to_string(),
            "account id differs from the owning station and principal"
        );
        let mut repo = self.repository_factory.read().await?;
        let resolver =
            crate::services::did_resolver::default_did_resolver_service(&self.arkret_config);
        let binding_store = crate::services::did_binding::shared_verified_did_binding_store();
        let seal = repo
            .account_status_ledger()
            .erasure_peers(
                request.triggering_status_record_id().as_str(),
                destination_id.as_str(),
            )
            .await?
            .context("missing sealed recipient set")?;
        seal.validate()?;
        anyhow::ensure!(
            seal.manifest.account_id.principal_id == *request.principal_id()
                && seal.manifest.account_id.station_id == destination_id
                && &seal.manifest.account_status_record_id == request.triggering_status_record_id()
                && seal.manifest.account_authority_id == source_id,
            "erasure seal owner mismatch"
        );
        // Both initial reads and continuations use a fresh verified home
        // history. Never use a locator from the returned receipt package.
        let enrollment = repo
            .station_trust()
            .find_by_name(&target.name)
            .await?
            .context("home Station is no longer enrolled")?;
        let history = crate::services::station_trust::pinned_station_history(
            &self.http_client,
            target,
            &enrollment,
            &destination_id,
        )
        .await?;
        let document = arkret_identity::authenticated_service_document_at(
            &history,
            &destination_id,
            seal.manifest.issued_at,
        )?;
        verify_home_seal_signature(&seal, &document)?;
        let mut histories = std::collections::HashMap::from([(destination_id.clone(), history)]);
        let client = InternalAuthorityChannel::new(
            &target.endpoint,
            &self.http_client,
            target.internal_authority_shared_secret(),
            destination_id.clone(),
        )?;
        let packages: Vec<ErasureReceiptPackage> = client
            .post_private_json(
                "private_erasure_receipt_read",
                "/_coland/account-authority/erasure-receipts/read",
                &serde_json::json!({
                    "account_authority_id": source_id,
                    "account_status_record_id": request.triggering_status_record_id(),
                    "account_id": seal.manifest.account_id,
                }),
                None,
            )
            .await?;
        let allowed = seal
            .peers
            .iter()
            .map(|peer| &peer.service_id)
            .collect::<std::collections::BTreeSet<_>>();
        for package in &packages {
            let receipt = &package.receipt;
            let local = receipt.issuer_id == destination_id || receipt.issuer_id == source_id;
            anyhow::ensure!(
                local || allowed.contains(&receipt.issuer_id),
                "erasure receipt issuer outside the home seal"
            );
            anyhow::ensure!(receipt.trigger == arkret_models_kernel::events_payloads::event_wire::ErasureTrigger::AccountStatusRecord{
                    account_status_record_id:request.triggering_status_record_id().clone()
                } && receipt.subject.kind==ErasureSubjectKind::Principal && receipt.subject.subject_ref==request.principal_id().as_str(),
                "receipt differs from the triggering account or record");
            if local {
                anyhow::ensure!(
                    receipt
                        .applicable_storage_boundaries
                        .contains(&ErasureStorageBoundary::AccountPrivateStore),
                    "home receipt lacks the private account boundary"
                );
            }
            if let Some(scope) = &receipt.scope {
                anyhow::ensure!(
                    scope.realm_id.is_none() && scope.target_refs.is_none(),
                    "unexpected qualified account erasure scope"
                );
            }
            crate::services::erasure_receipt::verify_erasure_receipt_package(
                &self.http_client,
                &signing.url_builder,
                &self.arkret_config,
                &signing.keyring,
                &mut repo,
                resolver.as_ref(),
                binding_store.as_ref(),
                &mut histories,
                package,
                arkret_canonical::Timestamp::now(),
            )
            .await?;
        }
        repo.cancel().await?;
        Ok(packages)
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

#[cfg(test)]
mod tests {
    use super::default_station;

    fn station(name: &str) -> coauth_config::StationConfig {
        coauth_config::StationConfig {
            name: name.to_owned(),
            endpoint: "https://principal.example/".parse().unwrap(),
            internal_authority_shared_secret: None,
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
}
