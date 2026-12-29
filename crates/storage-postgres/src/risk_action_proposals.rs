//! PostgreSQL persistence for risk action proposals.

use arkret_canonical::Timestamp;
use async_trait::async_trait;
use coauth_data::risk_action_proposals::*;
use diesel::QueryableByName;
use diesel::sql_types::{Int4, Jsonb, Nullable, Text, Timestamptz, Uuid as DieselUuid};
use horme::{OptionalExtension as _, RunQueryDsl as _};
use serde_json::Value;
use ulid::Ulid;
use uuid::Uuid;

pub(crate) struct PgRiskActionProposalsRepository<'a>(pub(crate) &'a mut crate::pool::PgConnection);

#[derive(Debug, QueryableByName)]
struct ProposalRow {
    #[diesel(sql_type = DieselUuid)]
    id: Uuid,
    #[diesel(sql_type = DieselUuid)]
    account_id: Uuid,
    #[diesel(sql_type = Text)]
    action: String,
    #[diesel(sql_type = Text)]
    proposer_id: arkret_identifiers::DidCoreId,
    #[diesel(sql_type = Text)]
    reason: String,
    #[diesel(sql_type = Nullable<Text>)]
    ticket: Option<String>,
    #[diesel(sql_type = Text)]
    state: String,
    #[diesel(sql_type = Jsonb)]
    approval_proofs: Value,
    #[diesel(sql_type = Int4)]
    required_approvals: i32,
    #[diesel(sql_type = Timestamptz)]
    created_at: Timestamp,
    #[diesel(sql_type = Timestamptz)]
    updated_at: Timestamp,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    approved_at: Option<Timestamp>,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    executed_at: Option<Timestamp>,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    cancelled_at: Option<Timestamp>,
}

impl ProposalRow {
    fn try_into_record(self) -> Result<RiskActionProposalRecord, RiskActionProposalsError> {
        let approvals: Vec<ApprovalProof> = serde_json::from_value(self.approval_proofs)
            .map_err(|error| RiskActionProposalsError::Storage(error.into()))?;
        Ok(RiskActionProposalRecord {
            id: Ulid::from(self.id),
            account_id: Ulid::from(self.account_id),
            action: self.action,
            proposer_id: self.proposer_id,
            reason: self.reason,
            ticket: self.ticket,
            state: ProposalState::parse(&self.state).unwrap_or(ProposalState::Draft),
            approval_proofs: approvals,
            required_approvals: u32::try_from(self.required_approvals.max(1)).unwrap_or(1),
            created_at: self.created_at,
            updated_at: self.updated_at,
            approved_at: self.approved_at,
            executed_at: self.executed_at,
            cancelled_at: self.cancelled_at,
        })
    }
}

#[async_trait]
impl RiskActionProposalsRepository for PgRiskActionProposalsRepository<'_> {
    async fn create(
        &mut self,
        input: CreateProposal,
    ) -> Result<RiskActionProposalRecord, RiskActionProposalsError> {
        let id = Uuid::now_v7();
        let required = i32::try_from(input.required_approvals.max(1)).unwrap_or(1);
        let row = diesel::sql_query(
            r"
            INSERT INTO risk_action_proposals (
                id, account_id, action, proposer_id, reason, ticket,
                state, approval_proofs, required_approvals,
                created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, 'draft', '[]'::jsonb, $7, $8, $8)
            RETURNING
                id, account_id, action, proposer_id, reason, ticket,
                state, approval_proofs, required_approvals,
                created_at, updated_at, approved_at, executed_at, cancelled_at
            ",
        )
        .bind::<DieselUuid, _>(id)
        .bind::<DieselUuid, _>(Uuid::from(input.account_id))
        .bind::<Text, _>(input.action)
        .bind::<Text, _>(input.proposer_id)
        .bind::<Text, _>(input.reason)
        .bind::<Nullable<Text>, _>(input.ticket)
        .bind::<Int4, _>(required)
        .bind::<Timestamptz, _>(input.now)
        .get_result::<ProposalRow>(self.0)
        .await
        .map_err(|e| RiskActionProposalsError::Storage(e.into()))?;

        row.try_into_record()
    }

    async fn get(
        &mut self,
        id: Ulid,
    ) -> Result<Option<RiskActionProposalRecord>, RiskActionProposalsError> {
        let row = diesel::sql_query(
            r"
            SELECT id, account_id, action, proposer_id, reason, ticket,
                   state, approval_proofs, required_approvals,
                   created_at, updated_at, approved_at, executed_at, cancelled_at
            FROM risk_action_proposals
            WHERE id = $1
            ",
        )
        .bind::<DieselUuid, _>(Uuid::from(id))
        .get_results::<ProposalRow>(self.0)
        .await
        .map_err(|e| RiskActionProposalsError::Storage(e.into()))?;
        row.into_iter()
            .next()
            .map(ProposalRow::try_into_record)
            .transpose()
    }

    async fn latest_for_account(
        &mut self,
        account_id: Ulid,
    ) -> Result<Option<RiskActionProposalRecord>, RiskActionProposalsError> {
        let rows = diesel::sql_query(
            r"
            SELECT id, account_id, action, proposer_id, reason, ticket,
                   state, approval_proofs, required_approvals,
                   created_at, updated_at, approved_at, executed_at, cancelled_at
            FROM risk_action_proposals
            WHERE account_id = $1
            ORDER BY updated_at DESC, id DESC
            LIMIT 1
            ",
        )
        .bind::<DieselUuid, _>(Uuid::from(account_id))
        .get_results::<ProposalRow>(self.0)
        .await
        .map_err(|e| RiskActionProposalsError::Storage(e.into()))?;
        rows.into_iter()
            .next()
            .map(ProposalRow::try_into_record)
            .transpose()
    }

    async fn approve(
        &mut self,
        id: Ulid,
        proof: ApprovalProof,
    ) -> Result<RiskActionProposalRecord, RiskActionProposalsError> {
        let existing = diesel::sql_query(
            r"
            SELECT
                id, account_id, action, proposer_id, reason, ticket,
                state, approval_proofs, required_approvals,
                created_at, updated_at, approved_at, executed_at, cancelled_at
            FROM risk_action_proposals
            WHERE id = $1
            FOR UPDATE
            ",
        )
        .bind::<DieselUuid, _>(Uuid::from(id))
        .get_result::<ProposalRow>(self.0)
        .await
        .optional()
        .map_err(|e| RiskActionProposalsError::Storage(e.into()))?
        .ok_or(RiskActionProposalsError::NotFound)?
        .try_into_record()?;

        if existing.state != ProposalState::Draft {
            return Err(RiskActionProposalsError::NotDraft);
        }

        if existing.proposer_id == proof.admin_id {
            return Err(RiskActionProposalsError::SelfApproval);
        }
        if existing
            .approval_proofs
            .iter()
            .any(|p| p.admin_id == proof.admin_id)
        {
            return Err(RiskActionProposalsError::DuplicateApproval(
                proof.admin_id.to_string(),
            ));
        }

        let mut proofs = existing.approval_proofs.clone();
        proofs.push(proof.clone());
        let new_state = if proofs.len() as u32 >= existing.required_approvals {
            ProposalState::Approved
        } else {
            ProposalState::Draft
        };
        let approved_at = if new_state == ProposalState::Approved {
            Some(proof.recorded_at)
        } else {
            None
        };
        let proofs_json = serde_json::to_value(&proofs)
            .map_err(|e| RiskActionProposalsError::Storage(e.into()))?;

        let row = diesel::sql_query(
            r"
            UPDATE risk_action_proposals
            SET approval_proofs = $2,
                state = $3,
                approved_at = COALESCE(approved_at, $4),
                updated_at = $5
            WHERE id = $1 AND state = 'draft'
            RETURNING
                id, account_id, action, proposer_id, reason, ticket,
                state, approval_proofs, required_approvals,
                created_at, updated_at, approved_at, executed_at, cancelled_at
            ",
        )
        .bind::<DieselUuid, _>(Uuid::from(id))
        .bind::<Jsonb, _>(proofs_json)
        .bind::<Text, _>(new_state.as_str())
        .bind::<Nullable<Timestamptz>, _>(approved_at)
        .bind::<Timestamptz, _>(proof.recorded_at)
        .get_result::<ProposalRow>(self.0)
        .await
        .map_err(|e| RiskActionProposalsError::Storage(e.into()))?;
        row.try_into_record()
    }

    async fn mark_executed(
        &mut self,
        id: Ulid,
        executed_at: Timestamp,
    ) -> Result<RiskActionProposalRecord, RiskActionProposalsError> {
        // Atomic compare-and-set: only the `approved` row transitions to
        // `executed`, and PostgreSQL serialises concurrent UPDATEs on the same
        // row. Exactly one of N concurrent callers carrying the same approved
        // proposal observes `state = 'approved'` and gets the RETURNING row;
        // the others match zero rows. This closes the execute-then-mark TOCTOU
        // (an N-of-M approved proposal MUST be consumed once).
        let updated = diesel::sql_query(
            r"
            UPDATE risk_action_proposals
            SET state = 'executed',
                executed_at = $2,
                updated_at = $2
            WHERE id = $1 AND state = 'approved'
            RETURNING
                id, account_id, action, proposer_id, reason, ticket,
                state, approval_proofs, required_approvals,
                created_at, updated_at, approved_at, executed_at, cancelled_at
            ",
        )
        .bind::<DieselUuid, _>(Uuid::from(id))
        .bind::<Timestamptz, _>(executed_at)
        .get_result::<ProposalRow>(self.0)
        .await
        .optional()
        .map_err(|e| RiskActionProposalsError::Storage(e.into()))?;

        if let Some(row) = updated {
            return row.try_into_record();
        }

        // Lost the race (or never eligible). Re-read the committed row to
        // report the precise reason instead of a generic failure.
        let existing = self
            .get(id)
            .await?
            .ok_or(RiskActionProposalsError::NotFound)?;
        match existing.state {
            ProposalState::Executed => Err(RiskActionProposalsError::AlreadyExecuted),
            ProposalState::Cancelled | ProposalState::Rejected => {
                Err(RiskActionProposalsError::AlreadyCancelled)
            }
            ProposalState::Draft => Err(RiskActionProposalsError::NotApproved {
                got: existing.approval_proofs.len() as u32,
                need: existing.required_approvals,
            }),
            // Still `approved` yet our conditional UPDATE matched nothing: the
            // row must have flipped to a non-approved state between the UPDATE
            // and this re-read (another executor won). Treat as already
            // executed — never run the mutation twice.
            ProposalState::Approved => Err(RiskActionProposalsError::AlreadyExecuted),
        }
    }

    async fn cancel(
        &mut self,
        id: Ulid,
        cancelled_at: Timestamp,
    ) -> Result<RiskActionProposalRecord, RiskActionProposalsError> {
        let existing = diesel::sql_query(
            r"
            SELECT
                id, account_id, action, proposer_id, reason, ticket,
                state, approval_proofs, required_approvals,
                created_at, updated_at, approved_at, executed_at, cancelled_at
            FROM risk_action_proposals
            WHERE id = $1
            FOR UPDATE
            ",
        )
        .bind::<DieselUuid, _>(Uuid::from(id))
        .get_result::<ProposalRow>(self.0)
        .await
        .optional()
        .map_err(|e| RiskActionProposalsError::Storage(e.into()))?
        .ok_or(RiskActionProposalsError::NotFound)?
        .try_into_record()?;

        if existing.state == ProposalState::Executed {
            return Err(RiskActionProposalsError::AlreadyExecuted);
        }
        if matches!(
            existing.state,
            ProposalState::Cancelled | ProposalState::Rejected
        ) {
            return Err(RiskActionProposalsError::AlreadyCancelled);
        }

        let row = diesel::sql_query(
            r"
            UPDATE risk_action_proposals
            SET state = 'cancelled',
                cancelled_at = $2,
                updated_at = $2
            WHERE id = $1 AND state IN ('draft', 'approved')
            RETURNING
                id, account_id, action, proposer_id, reason, ticket,
                state, approval_proofs, required_approvals,
                created_at, updated_at, approved_at, executed_at, cancelled_at
            ",
        )
        .bind::<DieselUuid, _>(Uuid::from(id))
        .bind::<Timestamptz, _>(cancelled_at)
        .get_result::<ProposalRow>(self.0)
        .await
        .map_err(|e| RiskActionProposalsError::Storage(e.into()))?;
        row.try_into_record()
    }
}

#[cfg(test)]
mod tests {
    use coauth_data::{RepositoryAccess as _, RepositoryFactory as _};

    use super::*;

    #[tokio::test]
    async fn latest_is_scoped_and_breaks_update_ties_by_id() {
        let Some(pool) = crate::test_utils::setup_test_pool().await else {
            return;
        };
        let mut repo = crate::PgRepositoryFactory::new(pool.clone())
            .create()
            .await
            .unwrap();
        use rand_core::SeedableRng as _;
        let clock = coauth_data::SystemClock::default();
        let mut rng = rand_chacha::ChaChaRng::seed_from_u64(211);
        let account = repo
            .user()
            .add(&mut rng, &clock, "risk-first".into())
            .await
            .unwrap()
            .id;
        let other = repo
            .user()
            .add(&mut rng, &clock, "risk-second".into())
            .await
            .unwrap()
            .id;
        let mut proposals = repo.risk_action_proposals();
        assert!(
            proposals
                .latest_for_account(account)
                .await
                .unwrap()
                .is_none()
        );
        let now = Timestamp::now();
        let proposal = |account_id, now| CreateProposal {
            account_id,
            action: "lock".into(),
            reason: "review".into(),
            ticket: None,
            proposer_id: arkret_identifiers::DidCoreId::new("ak:did_core:web:alice.example")
                .unwrap(),
            required_approvals: 1,
            now,
        };
        let a = proposals.create(proposal(account, now)).await.unwrap();
        let b = proposals.create(proposal(account, now)).await.unwrap();
        proposals
            .create(proposal(account, now - jiff::SignedDuration::from_secs(1)))
            .await
            .unwrap();
        proposals
            .create(proposal(other, now + jiff::SignedDuration::from_secs(1)))
            .await
            .unwrap();
        assert_eq!(
            proposals
                .latest_for_account(account)
                .await
                .unwrap()
                .unwrap()
                .id,
            a.id.max(b.id)
        );
        drop(proposals);
        repo.cancel().await.unwrap();
    }
}
