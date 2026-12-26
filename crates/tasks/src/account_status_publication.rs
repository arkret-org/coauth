//! Durable delivery of exact account-status publication bodies.

use arkret_canonical::canonical_sha256;
use async_trait::async_trait;
use coauth_data::queue::AccountStatusPublicationJob;
use coauth_data::storage::RepositoryAccess as _;
use coauth_principal::{
    PrincipalAccountStatusPublicationRequest, PrincipalErasureReceiptRequest, PublicationRejection,
};

use crate::State;
use crate::new_queue::{JobCompletion, JobContext, JobError, RunnableJob};

fn publication_error(error: anyhow::Error) -> JobError {
    match error.downcast_ref::<PublicationRejection>() {
        Some(rejection) => {
            if *rejection == PublicationRejection::Fork {
                tracing::error!("account-status fork quarantined for manual review");
            }
            JobError::fail(error)
        }
        None => JobError::retry(error),
    }
}

fn page_limit(required: u64, target: u64) -> Result<u16, JobError> {
    let gap = target
        .checked_sub(required)
        .filter(|gap| *gap > 0)
        .ok_or_else(|| {
            JobError::fail(anyhow::anyhow!("invalid account-status predecessor range"))
        })?;
    u16::try_from(gap.min(128)).map_err(JobError::fail)
}

#[async_trait]
impl RunnableJob for AccountStatusPublicationJob {
    #[tracing::instrument(
        name = "job.account_status_publication",
        fields(
            destination = self.destination_name(),
            record_id = %self.record_id(),
        ),
        skip_all,
    )]
    async fn run(&self, state: &State, _ctx: JobContext) -> Result<JobCompletion, JobError> {
        self.body().validate_shape().map_err(JobError::fail)?;
        if self.record_id() != &self.body().record().account_status_record_id {
            return Err(JobError::fail(anyhow::anyhow!(
                "account-status publication record id does not match immutable job index"
            )));
        }
        let digest = arkret_wire::Hash::new(canonical_sha256(self.body()).map_err(JobError::fail)?)
            .map_err(JobError::fail)?;
        if &digest != self.body_digest() {
            return Err(JobError::fail(anyhow::anyhow!(
                "account-status publication body digest mismatch"
            )));
        }

        let request = PrincipalAccountStatusPublicationRequest::new(
            self.destination_name().to_owned(),
            self.idempotency_key().to_owned(),
            digest,
            self.body().clone(),
        );
        let mut outcome = state
            .principal_connection()
            .submit_account_status_publication(&request)
            .await
            .map_err(publication_error)?;
        if outcome.status
            == arkret_models_kernel::account_lifecycle::AccountStatusPublicationStatus::DependencyMissing
        {
            let required = outcome.required_status_sequence.ok_or_else(|| {
                JobError::fail(anyhow::anyhow!(
                    "dependency_missing outcome omits required_status_sequence"
                ))
            })?;
            let record = self.body().record();
            let limit = page_limit(required, record.status_sequence)?;
            let mut repo = state.repository().await.map_err(JobError::retry)?;
            let missing = repo
                .account_status_ledger()
                .resolve(
                    record.account_authority_id.as_str(),
                    self.local_account_id().as_str(),
                    required,
                    limit,
                )
                .await
                .map_err(JobError::retry)?;
            repo.cancel().await.map_err(JobError::retry)?;
            if missing.is_empty() {
                return Err(JobError::fail(anyhow::anyhow!(
                    "issuer ledger cannot satisfy receiver predecessor gap"
                )));
            }
            let mut expected = required;
            for predecessor in missing {
                if predecessor.status_sequence != expected || expected >= record.status_sequence
                    || predecessor.account_id != record.account_id
                    || predecessor.account_authority_id != record.account_authority_id {
                    return Err(JobError::fail(anyhow::anyhow!("issuer ledger returned an unrelated or noncontiguous predecessor")));
                }
                expected += 1;
                let body = arkret_models_kernel::account_lifecycle::AccountStatusPublicationRequestBody {
                    record: predecessor.clone(),
                };
                let body_digest = arkret_wire::Hash::new(
                    canonical_sha256(&body).map_err(JobError::fail)?,
                )
                .map_err(JobError::fail)?;
                let recovery = PrincipalAccountStatusPublicationRequest::new(
                    self.destination_name().to_owned(),
                    format!("account-status:{}", predecessor.account_status_record_id),
                    body_digest,
                    body,
                );
                let recovered = match state.principal_connection()
                    .submit_account_status_publication(&recovery).await {
                    Ok(outcome) => outcome,
                    // Another publisher overtook this page. Stop sending
                    // predecessors and ask about the distinct target below.
                    Err(error) if matches!(error.downcast_ref::<PublicationRejection>(),
                        Some(PublicationRejection::Stale)) => break,
                    Err(error) => return Err(publication_error(error)),
                };
                if !matches!(
                    recovered.status,
                    arkret_models_kernel::account_lifecycle::AccountStatusPublicationStatus::Accepted
                        | arkret_models_kernel::account_lifecycle::AccountStatusPublicationStatus::Duplicate
                ) {
                    return Err(JobError::retry(anyhow::anyhow!(
                        "receiver still reports an account-status predecessor gap"
                    )));
                }
            }
            // Probe the target before yielding. The receiver's durable head
            // is the checkpoint, including when another writer advanced it.
            outcome = state.principal_connection().submit_account_status_publication(&request)
                .await.map_err(publication_error)?;
            if outcome.status == arkret_models_kernel::account_lifecycle::AccountStatusPublicationStatus::DependencyMissing {
                let next = outcome.required_status_sequence.ok_or_else(|| JobError::fail(anyhow::anyhow!("missing predecessor checkpoint")))?;
                page_limit(next, record.status_sequence)?;
                if next <= required {
                    return Err(JobError::retry(anyhow::anyhow!("receiver made no progress")));
                }
                // One bounded page per job. A confirmed advance schedules fresh
                // work without consuming the transient failure retry budget.
                return Ok(JobCompletion::ContinueImmediately);
            }
        }

        let record = self.body().record();
        if record.status
            != arkret_models_kernel::objects::account_status::AccountStatus::ErasurePending
        {
            return Ok(JobCompletion::Completed);
        }
        let receipt_request = PrincipalErasureReceiptRequest::new(
            self.destination_name().to_owned(),
            self.record_id().clone(),
            record.account_id.to_string(),
            record.account_id.principal_id.clone(),
        );
        let packages = state
            .principal_connection()
            .erasure_receipts(&receipt_request)
            .await
            .map_err(JobError::retry)?;
        let Some(package) = packages.iter().find(|p|
            p.receipt.issuer_id == record.account_id.station_id &&
            p.receipt.scope.as_ref().is_some_and(|scope|scope.storage_boundary == arkret_models_kernel::governance::erasure::ErasureStorageBoundary::AccountPrivateStore))
        else {
            return Err(JobError::retry(anyhow::anyhow!(
                "physical erasure receipt is not available yet"
            )));
        };
        tracing::info!(
            receipt_id = package.receipt.receipt_id,
            outcome = ?package.receipt.outcome,
            "verified terminal physical-erasure receipt"
        );
        Ok(JobCompletion::Completed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn page_is_bounded_before_narrowing() {
        for gap in [1, 128, 129, 1537, 65536, u64::MAX - 1] {
            assert_eq!(u64::from(page_limit(1, 1 + gap).unwrap()), gap.min(128));
        }
        assert!(page_limit(1, 1).is_err());
        assert!(page_limit(2, 1).is_err());
    }

    #[test]
    fn structured_terminal_rejections_do_not_retry() {
        for reason in [
            "account_status_binding_rollback",
            "account_status_record_fork",
            "account_status_record_stale",
            "account_status_transition_invalid",
            "erasure_pending_is_terminal",
        ] {
            let marker = PublicationRejection::from_reason(reason).unwrap();
            let error = anyhow::anyhow!("peer error").context(marker);
            assert_eq!(publication_error(error).decision.to_string(), "fail");
        }
        assert_eq!(
            publication_error(anyhow::anyhow!("account_status_record_fork"))
                .decision
                .to_string(),
            "retry"
        );
    }
}
