//! Durable storage for risk-action proposals.
//!
//! Persists proposal records to the `risk_action_proposals` table. Approval
//! proofs (admin id + detached JWS approval proof + recorded-at timestamp)
//! are stored as a JSON array in the `approval_proofs` column. The HTTP
//! handler verifies each JWS against the approver DID before calling this
//! service. High-risk actions require `ArkretConfig::high_risk_threshold`
//! distinct admin identities to approve before the proposal transitions to
//! `approved`.

use arkret_canonical::Timestamp;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use ulid::Ulid;

/// Lifecycle states for a proposal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProposalState {
    Draft,
    Approved,
    Executed,
    Cancelled,
    Rejected,
}

impl ProposalState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Approved => "approved",
            Self::Executed => "executed",
            Self::Cancelled => "cancelled",
            Self::Rejected => "rejected",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "draft" => Some(Self::Draft),
            "approved" => Some(Self::Approved),
            "executed" => Some(Self::Executed),
            "cancelled" => Some(Self::Cancelled),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovalProof {
    /// Stable admin identity that signed the approval.
    pub admin_id: arkret_identifiers::DidCoreId,
    /// Detached approval JWS. The admin handler validates it before storage.
    pub signature: String,
    /// Free-form approval note for audit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// When the approval was recorded.
    pub recorded_at: Timestamp,
}

#[derive(Clone, Debug)]
pub struct RiskActionProposalRecord {
    pub id: Ulid,
    pub account_id: Ulid,
    pub action: String,
    pub proposer_id: arkret_identifiers::DidCoreId,
    pub reason: String,
    pub ticket: Option<String>,
    pub state: ProposalState,
    pub approval_proofs: Vec<ApprovalProof>,
    pub required_approvals: u32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub approved_at: Option<Timestamp>,
    pub executed_at: Option<Timestamp>,
    pub cancelled_at: Option<Timestamp>,
}

#[derive(Clone, Debug)]
pub struct CreateProposal {
    pub account_id: Ulid,
    pub action: String,
    pub proposer_id: arkret_identifiers::DidCoreId,
    pub reason: String,
    pub ticket: Option<String>,
    pub required_approvals: u32,
    pub now: Timestamp,
}

#[derive(Debug, Error)]
pub enum RiskActionProposalsError {
    #[error("proposal storage failed: {0}")]
    Storage(#[source] Box<dyn std::error::Error + Send + Sync>),

    #[error("proposal not found")]
    NotFound,

    #[error("proposal is not in draft state")]
    NotDraft,

    #[error("proposer cannot approve their own proposal")]
    SelfApproval,

    #[error("admin {0} has already approved this proposal")]
    DuplicateApproval(String),

    #[error("proposal not yet approved (got {got}, need {need})")]
    NotApproved { got: u32, need: u32 },

    #[error("proposal already executed")]
    AlreadyExecuted,

    #[error("proposal already cancelled")]
    AlreadyCancelled,
}

#[async_trait]
pub trait RiskActionProposalsRepository: Send {
    async fn create(
        &mut self,
        input: CreateProposal,
    ) -> Result<RiskActionProposalRecord, RiskActionProposalsError>;

    async fn get(
        &mut self,
        id: Ulid,
    ) -> Result<Option<RiskActionProposalRecord>, RiskActionProposalsError>;

    /// Latest transition, ordered by update time and then proposal ID.
    async fn latest_for_account(
        &mut self,
        account_id: Ulid,
    ) -> Result<Option<RiskActionProposalRecord>, RiskActionProposalsError>;

    /// Append an approval. When the resulting count reaches
    /// `required_approvals`, transitions the proposal from `draft` →
    /// `approved` and stamps `approved_at`.
    async fn approve(
        &mut self,
        id: Ulid,
        proof: ApprovalProof,
    ) -> Result<RiskActionProposalRecord, RiskActionProposalsError>;

    /// Mark an approved proposal as `executed`. Returns
    /// [`RiskActionProposalsError::NotApproved`] if the proposal has not
    /// reached `approved` yet.
    async fn mark_executed(
        &mut self,
        id: Ulid,
        executed_at: Timestamp,
    ) -> Result<RiskActionProposalRecord, RiskActionProposalsError>;

    async fn cancel(
        &mut self,
        id: Ulid,
        cancelled_at: Timestamp,
    ) -> Result<RiskActionProposalRecord, RiskActionProposalsError>;
}

/// Returns whether `action` is considered "high-risk" — i.e. requires the
/// configured high-risk threshold of admin approvals.
#[must_use]
pub fn is_high_risk_action(action: &str) -> bool {
    matches!(action, "disable" | "erase" | "reset_recovery")
}

/// Compute the required-approvals count for an action given the
/// deployment's high-risk threshold. Low-risk actions need exactly 1
/// approval (the proposer's own).
#[must_use]
pub fn required_approvals_for(action: &str, high_risk_threshold: u32) -> u32 {
    if is_high_risk_action(action) {
        high_risk_threshold.max(1)
    } else {
        1
    }
}
