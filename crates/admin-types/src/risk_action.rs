//! Admin risk-action workflow request and read-side shapes.
//!
//! These are the input bodies for the
//! `POST /_coauth/admin/accounts/{id}/risk-action`,
//! `…/risk-action/{proposal_id}/approve`, and `…/{proposal_id}/execute`
//! endpoints, plus the GET-side `current` snapshot and history transition
//! record. They migrated out of
//! `coauth/crates/backend/src/handlers/admin/v1/accounts/risk_action.rs`
//! so that `codmin` can build the same struct it serializes against the
//! one the backend deserializes.

use arkret_canonical::Timestamp;
use arkret_identifiers::DidCoreId;
use serde::{Deserialize, Serialize};

use crate::envelope::Resource;

/// Stage a new risk-action proposal against an account.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(
    feature = "openapi",
    derive(schemars::JsonSchema, salvo::oapi::ToSchema),
    serde(rename = "AccountRiskActionProposalRequestBody")
)]
pub struct AccountRiskActionProposalRequestBody {
    /// Risk action to stage for approval: `lock`, `disable`, `erase`, or
    /// `reset_recovery`.
    #[serde(default)]
    pub action: String,

    /// Human reason for the requested action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,

    /// Optional ticket or incident reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,

    /// Optional approver identifier. Leave empty while the request is still a
    /// draft proposal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schemars(with = "Option<String>"))]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Option<String>)))]
    pub approved_by: Option<DidCoreId>,
}

/// Approve a previously staged risk-action proposal.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(
    feature = "openapi",
    derive(schemars::JsonSchema, salvo::oapi::ToSchema),
    serde(rename = "AccountRiskActionApprovalRequestBody")
)]
pub struct AccountRiskActionApprovalRequestBody {
    /// Risk action being approved.
    #[serde(default)]
    pub action: String,

    /// Optional ticket or incident reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,

    /// Optional approver identifier. If present, the backend requires it to
    /// match the authenticated caller's stable admin identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schemars(with = "Option<String>"))]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Option<String>)))]
    pub approved_by: Option<DidCoreId>,

    /// Human approval note for the audit trail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_note: Option<String>,

    /// Detached Ed25519 JWS over the canonical approval transcript.
    ///
    /// The payload segment MUST be empty (`protected..signature`). The
    /// detached payload is canonical JSON binding
    /// `proposal_id`, `account_id`, `action`, `ticket`, `approval_note`,
    /// and `approved_by`.
    #[serde(default)]
    pub approval_proof_jws: String,
}

/// Execute an approved risk-action proposal.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(
    feature = "openapi",
    derive(schemars::JsonSchema, salvo::oapi::ToSchema),
    serde(rename = "AccountRiskActionExecuteRequestBody")
)]
pub struct AccountRiskActionExecuteRequestBody {
    /// Risk action being executed.
    #[serde(default)]
    pub action: String,

    /// Optional ticket or incident reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,

    /// Human execution note for the audit trail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_note: Option<String>,
}

/// Outcome of staging a new risk-action proposal.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(
    feature = "openapi",
    derive(schemars::JsonSchema, salvo::oapi::ToSchema)
)]
pub struct AccountRiskActionProposalOutcome {
    /// Stable persisted state-record identifier for this risk-action state
    /// machine.
    #[serde(default)]
    pub state_record_id: String,

    /// Proposal identifier for tracking and later approval.
    #[serde(default)]
    pub proposal_id: String,

    /// Account targeted by the proposal.
    #[serde(default)]
    pub account_id: String,

    /// Requested action.
    #[serde(default)]
    pub action: String,

    /// Human reason supplied by the caller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,

    /// Optional ticket or incident reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,

    /// Optional approver identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schemars(with = "Option<String>"))]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Option<String>)))]
    pub approved_by: Option<DidCoreId>,

    /// When the proposal was requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_at: Option<Timestamp>,

    /// Admin identifier that submitted the proposal, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schemars(with = "Option<String>"))]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Option<String>)))]
    pub requested_by: Option<DidCoreId>,

    /// Admin handle that submitted the proposal, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_by_handle: Option<String>,

    /// Previous lifecycle state before this transition.
    #[serde(default)]
    pub previous_state: String,

    /// Proposal state reported by the workflow.
    #[serde(default)]
    pub proposal_state: String,

    /// Monotonic state-machine revision.
    #[serde(default)]
    pub state_revision: u64,

    /// Explicit transition kind written by the workflow.
    #[serde(default)]
    pub transition_kind: String,

    /// Approval mode expected before executing the real mutation endpoint.
    #[serde(default)]
    pub approval_mode: String,

    /// Allowed next transitions from this proposal state.
    #[serde(default)]
    pub allowed_next_transitions: Vec<String>,
}

/// Outcome of approving a previously staged risk-action proposal.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(
    feature = "openapi",
    derive(schemars::JsonSchema, salvo::oapi::ToSchema)
)]
pub struct AccountRiskActionApprovalOutcome {
    /// Stable persisted state-record identifier for this risk-action state
    /// machine.
    #[serde(default)]
    pub state_record_id: String,

    /// Proposal identifier being approved.
    #[serde(default)]
    pub proposal_id: String,

    /// Account targeted by the proposal.
    #[serde(default)]
    pub account_id: String,

    /// Approved action.
    #[serde(default)]
    pub action: String,

    /// Optional ticket or incident reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,

    /// Previous lifecycle state before this transition.
    #[serde(default)]
    pub previous_state: String,

    /// Approval state reported by the workflow.
    #[serde(default)]
    pub approval_state: String,

    /// Monotonic state-machine revision.
    #[serde(default)]
    pub state_revision: u64,

    /// Explicit transition kind written by the workflow.
    #[serde(default)]
    pub transition_kind: String,

    /// When the approval was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_at: Option<Timestamp>,

    /// Admin identifier that approved the proposal, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schemars(with = "Option<String>"))]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Option<String>)))]
    pub approved_by: Option<DidCoreId>,

    /// Admin handle that approved the proposal, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by_handle: Option<String>,

    /// Human approval note for the audit trail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_note: Option<String>,

    /// Allowed next transitions from this approved state.
    #[serde(default)]
    pub allowed_next_transitions: Vec<String>,
}

/// Current risk-action lifecycle snapshot for one account.
///
/// `recorded_at` is `Option` because an account that has never had a
/// risk-action proposal returns an empty snapshot; clients should treat
/// missing fields as "no transition has been recorded yet".
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(
    feature = "openapi",
    derive(schemars::JsonSchema, salvo::oapi::ToSchema)
)]
pub struct AccountRiskActionCurrentOutcome {
    /// Account targeted by the current risk-action state machine.
    #[serde(default)]
    pub account_id: String,

    /// Stable persisted state-record identifier, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_record_id: Option<String>,

    /// Latest proposal identifier, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal_id: Option<String>,

    /// Latest recorded action, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,

    /// Current lifecycle state derived from the latest workflow record.
    #[serde(default)]
    pub lifecycle_state: String,

    /// Latest recorded operation name, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_operation: Option<String>,

    /// Explicit transition kind on the current record, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transition_kind: Option<String>,

    /// Previous lifecycle state before the current transition, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_state: Option<String>,

    /// Monotonic state-machine revision, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_revision: Option<u64>,

    /// Allowed next transitions from the current lifecycle state.
    #[serde(default)]
    pub allowed_next_transitions: Vec<String>,

    /// Optional ticket or incident reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,

    /// When the current state record was written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_at: Option<Timestamp>,

    /// Admin identifier associated with the latest state record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schemars(with = "Option<String>"))]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Option<String>)))]
    pub recorded_by: Option<DidCoreId>,

    /// Admin handle associated with the latest state record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_by_handle: Option<String>,
}

impl Resource for AccountRiskActionCurrentOutcome {
    const KIND: &'static str = "account-risk-action-current";
    const PATH: &'static str = "/_coauth/admin/accounts";

    fn id(&self) -> String {
        self.account_id.clone()
    }

    fn path(&self) -> String {
        format!(
            "/_coauth/admin/accounts/{}/risk-action/current",
            self.account_id
        )
    }
}

/// Page of risk-action transitions for an account.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(
    feature = "openapi",
    derive(schemars::JsonSchema, salvo::oapi::ToSchema)
)]
pub struct AccountRiskActionHistoryOutcome {
    #[serde(default)]
    pub data: Vec<AccountRiskActionTransitionRecord>,
}

/// One persisted entry in the risk-action transition history.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(
    feature = "openapi",
    derive(schemars::JsonSchema, salvo::oapi::ToSchema)
)]
pub struct AccountRiskActionTransitionRecord {
    /// Account targeted by the persisted transition record.
    #[serde(default)]
    pub account_id: String,

    /// Stable persisted state-record identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_record_id: Option<String>,

    /// Proposal identifier associated with the state machine, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal_id: Option<String>,

    /// Action tracked by the state machine, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,

    /// Explicit transition kind recorded for this transition.
    #[serde(default)]
    pub transition_kind: String,

    /// Previous lifecycle state before this transition, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_state: Option<String>,

    /// Lifecycle state after this transition.
    #[serde(default)]
    pub next_state: String,

    /// Monotonic state-machine revision, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_revision: Option<u64>,

    /// Optional ticket or incident reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,

    /// When the transition record was written.
    ///
    /// Wire-side this is always present, but is `Option` here so a
    /// backend that cannot supply it deserializes cleanly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_at: Option<Timestamp>,

    /// Admin identifier associated with the transition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schemars(with = "Option<String>"))]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Option<String>)))]
    pub recorded_by: Option<DidCoreId>,

    /// Admin handle associated with the transition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_by_handle: Option<String>,

    /// Approval note captured by this transition, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_note: Option<String>,

    /// Execution note captured by this transition, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(
    feature = "openapi",
    derive(schemars::JsonSchema, salvo::oapi::ToSchema)
)]
pub struct AccountRiskActionExecuteOutcome<
    Account = crate::SingleOutcome<crate::AdminAccountAttributes>,
> {
    /// Stable persisted state-record identifier for this risk-action state
    /// machine.
    pub state_record_id: String,

    /// Proposal identifier being executed.
    pub proposal_id: String,

    /// Account targeted by the proposal.
    pub account_id: String,

    /// Executed action.
    pub action: String,

    /// Optional ticket or incident reference.
    pub ticket: Option<String>,

    /// Previous lifecycle state before this transition.
    pub previous_state: String,

    /// Execution state reported by the workflow.
    pub execution_state: String,

    /// Account mutation kind performed by the controlled executor.
    pub mutation_kind: String,

    /// Monotonic state-machine revision.
    pub state_revision: u64,

    /// Explicit transition kind written by the workflow.
    pub transition_kind: String,

    /// When the execute step was recorded.
    pub executed_at: Timestamp,

    /// Human execution note for the audit trail.
    pub execution_note: Option<String>,

    /// Account state after the mutation was applied.
    pub account: Account,

    /// Allowed next transitions from this execution state.
    pub allowed_next_transitions: Vec<String>,
}
