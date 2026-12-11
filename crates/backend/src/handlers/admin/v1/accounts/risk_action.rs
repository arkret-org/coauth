//! Risk-action proposal/approval/execute workflow for admin account mutations.
//!
//! Split from `admin/v1/accounts.rs`. The execute step applies mutations via
//! `services::user_admin`; proposals are persisted before approval and
//! execution, with each transition recorded in the signed admin audit trail.
use arkret_canonical::canonical_json_bytes;
use chrono::{DateTime, Utc};
use coauth_admin_types::{
    AccountRiskActionApprovalOutcome, AccountRiskActionApprovalRequestBody,
    AccountRiskActionCurrentOutcome, AccountRiskActionExecuteRequestBody,
    AccountRiskActionHistoryOutcome, AccountRiskActionProposalOutcome,
    AccountRiskActionProposalRequestBody, AccountRiskActionTransitionRecord,
};
use coauth_data::audit::AdminOperation;
use coauth_data::{AdminUserPatch, RepositoryAccess};
use salvo::prelude::*;
use serde::Serialize;
use ulid::Ulid;

use crate::handlers::admin::audit_helper::{AdminAuditSigning, record_admin_operation_signed};
use crate::handlers::admin::call_context::extract_call_context;
use crate::handlers::admin::parameters::extract_ulid_param;
use crate::handlers::admin::response::SingleOutcome;
use crate::handlers::common::DepotExt;
use crate::salvo_utils::endpoint;
use crate::services::did_binding_proof::verify_detached_jws_with_sdk;
use crate::services::did_resolver::DidResolverService;
use crate::services::risk_action_proposals::{
    ApprovalProof, CreateProposal, ProposalState, RiskActionProposalRecord,
    RiskActionProposalsError, required_approvals_for,
};
use crate::services::station_trust::owning_station_id_for;
use crate::{AppError, JsonResult};

mod native_approval;

#[derive(Serialize)]
#[cfg_attr(
    feature = "openapi",
    derive(schemars::JsonSchema, salvo::oapi::ToSchema)
)]
pub struct AccountRiskActionExecuteOutcome {
    /// Stable persisted state-record identifier for this risk-action state
    /// machine.
    state_record_id: String,

    /// Proposal identifier being executed.
    proposal_id: String,

    /// Account targeted by the proposal.
    account_id: String,

    /// Executed action.
    action: String,

    /// Optional ticket or incident reference.
    ticket: Option<String>,

    /// Previous lifecycle state before this transition.
    previous_state: String,

    /// Execution state reported by the workflow.
    execution_state: String,

    /// Account mutation kind performed by the controlled executor.
    mutation_kind: String,

    /// Monotonic state-machine revision.
    state_revision: u64,

    /// Explicit transition kind written by the workflow.
    transition_kind: String,

    /// When the execute step was recorded.
    executed_at: DateTime<Utc>,

    /// Human execution note for the audit trail.
    execution_note: Option<String>,

    /// Account state after the mutation was applied.
    account: SingleOutcome<super::AccountRecord>,

    /// Allowed next transitions from this execution state.
    allowed_next_transitions: Vec<String>,
}

// `impl Resource for AccountRiskActionCurrentOutcome` lives next to the
// type in `coauth_admin_types::risk_action` — both moved together to
// satisfy the orphan rule.
//
// The bridge risk-action example structs and example constructor now
// live in `coauth_admin_types::bridge_admin`, keeping the OpenAPI
// example payload and admin bridge discovery response in one shared
// contract.

/// How the execute step applies an approved risk action.
enum AccountRiskActionOperation {
    /// Patch the account row through `services::user_admin::patch_user`.
    PatchUser {
        patch: AdminUserPatch,
        principal_erase: bool,
    },
    /// Bulk-finish the account's active browser sessions (the former
    /// immediate `users/{id}/risk-action` `terminate_sessions` action,
    /// folded into this accountable workflow).
    TerminateSessions,
}

struct AccountRiskActionMutation {
    operation: AccountRiskActionOperation,
    mutation_kind: &'static str,
    mutation_description: &'static str,
}

impl AccountRiskActionMutation {
    fn principal_erase(&self) -> bool {
        matches!(
            self.operation,
            AccountRiskActionOperation::PatchUser {
                principal_erase: true,
                ..
            }
        )
    }
}

fn lock_patch() -> AdminUserPatch {
    AdminUserPatch {
        status: Some(arkret_models_collaboration::objects::account_status::AccountStatus::Locked),
        locked: Some(true),
        ..AdminUserPatch::default()
    }
}

fn account_risk_action_mutation(action: &str) -> Result<AccountRiskActionMutation, AppError> {
    match action {
        "lock" => Ok(AccountRiskActionMutation {
            operation: AccountRiskActionOperation::PatchUser {
                patch: lock_patch(),
                principal_erase: false,
            },
            mutation_kind: "account_locked",
            mutation_description: "account locked through services.user_admin",
        }),
        // Former `users` immediate risk action: lock the account so the
        // holder must run a password reset. Low-risk tier (single approval).
        "force_password_reset" => Ok(AccountRiskActionMutation {
            operation: AccountRiskActionOperation::PatchUser {
                patch: lock_patch(),
                principal_erase: false,
            },
            mutation_kind: "account_locked_pending_password_reset",
            mutation_description: "account locked pending a password reset",
        }),
        // Former `users` immediate risk action: end every active browser
        // session for the account. Low-risk tier (single approval).
        "terminate_sessions" => Ok(AccountRiskActionMutation {
            operation: AccountRiskActionOperation::TerminateSessions,
            mutation_kind: "account_sessions_terminated",
            mutation_description: "active browser sessions bulk-finished",
        }),
        "disable" => Ok(AccountRiskActionMutation {
            operation: AccountRiskActionOperation::PatchUser {
                patch: AdminUserPatch {
                    status: Some(arkret_models_collaboration::objects::account_status::AccountStatus::Deactivated),
                    deactivated: Some(true),
                    ..AdminUserPatch::default()
                },
                principal_erase: false,
            },
            mutation_kind: "account_disabled",
            mutation_description: "account disabled through services.user_admin",
        }),
        "erase" => Ok(AccountRiskActionMutation {
            operation: AccountRiskActionOperation::PatchUser {
                patch: AdminUserPatch {
                    status: Some(arkret_models_collaboration::objects::account_status::AccountStatus::ErasurePending),
                    deactivated: Some(true),
                    ..AdminUserPatch::default()
                },
                principal_erase: true,
            },
            mutation_kind: "account_erasure_scheduled",
            mutation_description: "account disabled and Station erasure job scheduled through services.user_admin",
        }),
        "reset_recovery" => Ok(AccountRiskActionMutation {
            operation: AccountRiskActionOperation::PatchUser {
                patch: lock_patch(),
                principal_erase: false,
            },
            mutation_kind: "account_locked_pending_recovery_reset",
            mutation_description: "account locked pending dedicated recovery reset workflow",
        }),
        other => Err(AppError::bad_request(format!(
            "Unknown account risk action: {other}"
        ))),
    }
}

fn parse_proposal_id(value: &str) -> Result<Ulid, AppError> {
    value
        .parse::<Ulid>()
        .map_err(|_| AppError::bad_request("invalid proposal_id"))
}

fn map_risk_action_proposals_error(error: RiskActionProposalsError) -> AppError {
    match error {
        RiskActionProposalsError::Storage(error) => {
            AppError::internal(std::io::Error::other(error.to_string()))
        }
        RiskActionProposalsError::NotFound => AppError::not_found("risk action proposal not found"),
        RiskActionProposalsError::NotDraft => {
            AppError::bad_request("risk action proposal is not in draft state")
        }
        RiskActionProposalsError::DuplicateApproval(admin_did) => AppError::conflict(format!(
            "risk action proposal already has an approval from {admin_did}"
        )),
        RiskActionProposalsError::NotApproved { got, need } => AppError::bad_request(format!(
            "risk action proposal must be approved before execution (got {got}, need {need})"
        )),
        RiskActionProposalsError::AlreadyExecuted => {
            AppError::conflict("risk action proposal has already been executed")
        }
        RiskActionProposalsError::AlreadyCancelled => {
            AppError::conflict("risk action proposal has already been cancelled")
        }
    }
}

/// The acting admin's identity as recorded by the same accepted principal
/// binding: the stable core id carried by approval transcripts and persisted
/// proposals, plus the binding's `verified_did` used as the authority
/// resolution input.
struct AdminActorIdentity {
    /// Stable principal core id (`approved_by` on the wire and in storage).
    principal_id: arkret_identifiers::DidCoreId,
    /// Complete DID from the same accepted binding row; authority resolution
    /// MUST resolve this, never the bare core id (`authority_document` keys on
    /// `Did`).
    verified_did: String,
}

async fn admin_actor_identity(
    repo: &mut coauth_data::BoxRepository,
    admin_user: Option<&coauth_data::User>,
    arkret_config: &coauth_config::ArkretConfig,
) -> Result<AdminActorIdentity, AppError> {
    let admin_user = admin_user.ok_or_else(|| {
        AppError::forbidden("risk action workflow requires a user-bound admin token")
    })?;
    let binding =
        crate::handlers::arkret::principal_did_binding_for_user(repo, arkret_config, admin_user)
            .await
            .map_err(|error| AppError::bad_request(format!("principal_id_policy: {error}")))?
            .ok_or_else(|| {
                AppError::bad_request("principal_id_policy: principal unknown".to_owned())
            })?;
    // Fail closed when the accepted binding's retained DID no longer
    // projects to the core id the approval transcript will carry.
    let projected = arkret_identifiers::project_did_to_core_id(&binding.did)
        .map_err(|error| AppError::bad_request(format!("principal_id_policy: {error}")))?;
    if projected != binding.principal_id {
        return Err(AppError::bad_request(
            "principal_id_policy: accepted binding DID does not project to its principal core id",
        ));
    }
    Ok(AdminActorIdentity {
        principal_id: binding.principal_id,
        verified_did: binding.did.to_string(),
    })
}

fn bind_approval_admin_did(
    caller_admin_did: String,
    request_approved_by: Option<&str>,
) -> Result<String, AppError> {
    let Some(request_approved_by) = request_approved_by
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Ok(caller_admin_did);
    };

    if request_approved_by != caller_admin_did {
        return Err(AppError::bad_request(
            "approved_by must match the authenticated admin id",
        ));
    }

    Ok(caller_admin_did)
}

fn ensure_proposal_targets(
    proposal: &RiskActionProposalRecord,
    account_id: Ulid,
    action: &str,
    ticket: Option<&str>,
) -> Result<(), AppError> {
    if proposal.account_id != account_id {
        return Err(AppError::not_found("risk action proposal not found"));
    }
    if proposal.action != action {
        return Err(AppError::bad_request(format!(
            "risk action proposal action mismatch: expected {}, got {action}",
            proposal.action
        )));
    }
    if let Some(ticket) = ticket
        && proposal.ticket.as_deref() != Some(ticket)
    {
        return Err(AppError::bad_request(
            "risk action proposal ticket does not match request",
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct RiskActionApprovalTranscript {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub proposal_id: String,
    pub account_id: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
    pub approval_note: String,
    pub approved_by: arkret_identifiers::DidCoreId,
}

pub(crate) fn risk_action_approval_transcript(
    proposal_id: &str,
    account_id: Ulid,
    action: &str,
    ticket: Option<&str>,
    approval_note: &str,
    approved_by: &str,
) -> RiskActionApprovalTranscript {
    RiskActionApprovalTranscript {
        kind: "org.arkret.coauth.account_risk_action.approval.v1",
        proposal_id: proposal_id.to_owned(),
        account_id: account_id.to_string(),
        action: action.to_owned(),
        ticket: ticket.map(str::to_owned),
        approval_note: approval_note.to_owned(),
        approved_by: arkret_identifiers::DidCoreId::new(approved_by.to_owned())
            .expect("authenticated admin id was validated before transcript construction"),
    }
}

pub(crate) fn risk_action_approval_transcript_bytes(
    proposal_id: &str,
    account_id: Ulid,
    action: &str,
    ticket: Option<&str>,
    approval_note: &str,
    approved_by: &str,
) -> Result<Vec<u8>, AppError> {
    canonical_json_bytes(&risk_action_approval_transcript(
        proposal_id,
        account_id,
        action,
        ticket,
        approval_note,
        approved_by,
    ))
    .map_err(|error| AppError::internal(std::io::Error::other(error.to_string())))
}

#[allow(clippy::too_many_arguments)]
async fn verify_approval_proof_jws(
    http_client: &reqwest::Client,
    url_builder: &coauth_data::UrlBuilder,
    arkret_config: &coauth_config::ArkretConfig,
    keyring: &coauth_keyring::Keyring,
    repo: &mut coauth_data::BoxRepository,
    did_resolver: &dyn DidResolverService,
    binding_store: &crate::services::did_binding::DurableVerifiedDidBindingStore,
    proof_jws: &str,
    authority_did: &str,
    proposal_id: &str,
    account_id: Ulid,
    action: &str,
    ticket: Option<&str>,
    approval_note: &str,
    approved_by: &str,
    clock: &dyn coauth_data::Clock,
) -> Result<(String, DateTime<Utc>), AppError> {
    if proof_jws.trim().is_empty() {
        return Err(AppError::bad_request(
            "risk action approvals require approval_proof_jws",
        ));
    }
    let payload = risk_action_approval_transcript_bytes(
        proposal_id,
        account_id,
        action,
        ticket,
        approval_note,
        approved_by,
    )?;
    if authority_did.starts_with("did:webvh:") {
        // A human DID document is an identity anchor, not a root-key registry.
        // The owning Station verifies native history/witnesses and returns its
        // closed current-control pin. Never derive authority from the proof's
        // did:key locator alone or synthesize a verificationMethod entry.
        let resolution = did_resolver
            .resolve_did_binding_evidence(
                http_client,
                url_builder,
                arkret_config,
                keyring,
                repo,
                authority_did,
            )
            .await
            .map_err(|error| AppError::bad_request(format!("admin_did_resolve_failed: {error}")))?;
        let principal = arkret_identifiers::DidCoreId::new(approved_by.to_owned())
            .map_err(|error| AppError::bad_request(error.to_string()))?;
        let method = native_approval::verify_native_approval_jws(
            &resolution,
            &principal,
            &payload,
            proof_jws,
        )
        .map_err(|error| AppError::bad_request(format!("approval_proof_jws_invalid: {error}")))?;
        let approved_at = clock.now();
        // Persist and grade the very same resolution at the durable approval
        // cut, with the acting admin's registered purpose and freshness. A new
        // approval always requests current native pins; document reuse cannot
        // stand in for a rotated or deactivated method-control key.
        crate::services::did_binding::accept_authority_resolution(
            url_builder,
            arkret_config,
            repo,
            binding_store,
            &resolution,
            authority_did,
            arkret_identity::DidBindingPurpose::AdminAction,
            crate::services::did_binding::high_risk_freshness(),
            approved_at,
        )
        .await
        .map_err(|error| AppError::bad_request(format!("admin_did_resolve_failed: {error}")))?;
        return Ok((method, approved_at));
    }
    // §4 row 7 — risk actions (`disable` / `erase` / `reset_recovery` /
    // `lock`) are high-risk writes, so the approving admin's own DID must
    // satisfy `fresh_within(HIGH_RISK_MAX_AGE)` under the closed `AdminAction`
    // purpose. Same purpose as `revocation_approval`, so two approvals inside
    // the window share one acceptance and one network fetch.
    //
    // The transcript and the persisted approval carry the principal core id
    // (`approved_by`), but authority resolution keys on a complete DID: it
    // resolves `authority_did` — the `verified_did` retained on the same
    // accepted binding, already projection-checked against `approved_by`.
    let approved_at = clock.now();
    let resolution = crate::services::did_binding::authority_document(
        http_client,
        url_builder,
        arkret_config,
        keyring,
        repo,
        did_resolver,
        binding_store,
        authority_did,
        arkret_identity::DidBindingPurpose::AdminAction,
        crate::services::did_binding::high_risk_freshness(),
        approved_at,
    )
    .await
    .map_err(|error| AppError::bad_request(format!("admin_did_resolve_failed: {error}")))?;
    if resolution.document.verification_method.is_empty() {
        return Err(AppError::bad_request(
            "approved_by DID document has no verificationMethod entries",
        ));
    }
    let method = verify_detached_jws_with_sdk(
        proof_jws,
        &payload,
        &resolution.document.verification_method,
    )
    .map_err(|error| AppError::bad_request(format!("approval_proof_jws_invalid: {error}")))?;
    Ok((method, approved_at))
}

fn state_revision_for(proposal: &RiskActionProposalRecord) -> u64 {
    1 + proposal.approval_proofs.len() as u64
        + u64::from(proposal.executed_at.is_some())
        + u64::from(proposal.cancelled_at.is_some())
}

fn transition_for_state(state: ProposalState) -> &'static str {
    match state {
        ProposalState::Draft => "proposal_approval_recorded",
        ProposalState::Approved => "proposal_approved",
        ProposalState::Executed => "proposal_executed",
        ProposalState::Cancelled => "proposal_cancelled",
        ProposalState::Rejected => "proposal_rejected",
    }
}

#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.accounts.risk_action", skip_all)]
pub async fn propose(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<AccountRiskActionProposalOutcome> {
    let parameters: AccountRiskActionProposalRequestBody =
        req.parse_json().await.map_err(AppError::internal)?;
    if parameters.action.trim().is_empty() {
        return Err(AppError::bad_request("risk action is required"));
    }
    if parameters
        .reason
        .as_deref()
        .is_none_or(|reason| reason.trim().is_empty())
    {
        return Err(AppError::bad_request(
            "risk action proposals require a non-empty reason",
        ));
    }

    let _mutation = account_risk_action_mutation(&parameters.action)?;
    let risk_action_state = depot.risk_action_state_service()?;
    let risk_action_proposals = depot.risk_action_proposals_service()?;
    let arkret_config = depot.arkret_config()?;
    let keyring = depot.keyring()?;
    let service_did = crate::services::station_trust::owning_station_did_for(&arkret_config);
    let crate::handlers::admin::call_context::CallContext {
        mut repo,
        clock,
        user: admin_user,
        ..
    } = extract_call_context(req, depot).await?;
    let requested_at = clock.now();
    let requested_by_handle = admin_user.as_ref().map(|user| user.localpart.clone());
    let id = extract_ulid_param(req)?;
    let account = repo
        .user()
        .lookup(id)
        .await?
        .ok_or_else(|| AppError::not_found(format!("Account ID {id} not found")))?;
    let proposer_id = admin_actor_identity(&mut repo, admin_user.as_ref(), &arkret_config)
        .await?
        .principal_id;
    let requested_by = Some(proposer_id.clone());
    let proposal = risk_action_proposals
        .create(CreateProposal {
            account_id: account.id,
            action: parameters.action.clone(),
            proposer_id,
            reason: parameters.reason.clone().unwrap_or_default(),
            ticket: parameters.ticket.clone(),
            required_approvals: required_approvals_for(
                &parameters.action,
                arkret_config.high_risk_threshold,
            ),
            now: requested_at,
        })
        .await
        .map_err(map_risk_action_proposals_error)?;
    let proposal_id = proposal.id.to_string();
    let state_record_id = risk_action_state.record_id(account.id, &proposal_id);
    let allowed_next_transitions = risk_action_state.allowed_next_transitions("draft");

    if admin_user.is_some() {
        let mut rng = crate::handlers::account::make_rng();
        record_admin_operation_signed(
            &mut repo,
            &mut rng,
            &*clock,
            &keyring,
            &service_did,
            arkret_config.audit_signature_fail_closed,
            admin_user.as_ref(),
            AdminOperation::Other(format!("account_{}_proposal", parameters.action)),
            "account",
            Some(account.id),
            serde_json::json!({
                "state_record_id": state_record_id,
                "state_revision": 1_u64,
                "proposal_id": proposal_id,
                "action": parameters.action,
                "transition_kind": "proposal_requested",
                "previous_state": "idle",
                "next_state": "draft",
                "reason": parameters.reason,
                "ticket": parameters.ticket,
                "approved_by": parameters.approved_by,
                "requested_by": requested_by,
                "requested_by_handle": requested_by_handle,
                "allowed_next_transitions": allowed_next_transitions.clone(),
            }),
        )
        .await?;
        repo.save().await?;
    } else {
        repo.cancel().await?;
    }

    Ok(Json(AccountRiskActionProposalOutcome {
        state_record_id,
        proposal_id,
        account_id: account.id.to_string(),
        action: parameters.action,
        reason: parameters.reason,
        ticket: parameters.ticket,
        approved_by: parameters.approved_by,
        requested_at: Some(requested_at),
        requested_by,
        requested_by_handle,
        previous_state: "idle".to_owned(),
        proposal_state: "draft".to_owned(),
        state_revision: 1,
        transition_kind: "proposal_requested".to_owned(),
        approval_mode: "durable_proposal_required".to_owned(),
        allowed_next_transitions,
    }))
}

#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.accounts.approve_risk_action", skip_all)]
pub async fn approve(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<AccountRiskActionApprovalOutcome> {
    let parameters: AccountRiskActionApprovalRequestBody =
        req.parse_json().await.map_err(AppError::internal)?;
    if parameters.action.trim().is_empty() {
        return Err(AppError::bad_request("risk action is required"));
    }
    if parameters
        .approval_note
        .as_deref()
        .is_none_or(|note| note.trim().is_empty())
    {
        return Err(AppError::bad_request(
            "risk action approvals require a non-empty approval_note",
        ));
    }
    if parameters.approval_proof_jws.trim().is_empty() {
        return Err(AppError::bad_request(
            "risk action approvals require approval_proof_jws",
        ));
    }

    let risk_action_state = depot.risk_action_state_service()?;
    let risk_action_proposals = depot.risk_action_proposals_service()?;
    let arkret_config = depot.arkret_config()?;
    let did_resolver = depot.did_resolver_service()?;
    let keyring = depot.keyring()?;
    let url_builder = depot.url_builder()?;
    let http_client = depot.http_client().map_err(AppError::internal)?;
    let service_did = crate::services::station_trust::owning_station_did_for(&arkret_config);
    let crate::handlers::admin::call_context::CallContext {
        mut repo,
        clock,
        user: admin_user,
        ..
    } = extract_call_context(req, depot).await?;
    let id = extract_ulid_param(req)?;
    let proposal_id = req
        .param::<String>("proposal_id")
        .ok_or_else(|| AppError::bad_request("missing proposal_id"))?;
    let proposal_ulid = parse_proposal_id(&proposal_id)?;
    let account = repo
        .user()
        .lookup(id)
        .await?
        .ok_or_else(|| AppError::not_found(format!("Account ID {id} not found")))?;
    let existing = risk_action_proposals
        .get(proposal_ulid)
        .await
        .map_err(map_risk_action_proposals_error)?
        .ok_or_else(|| AppError::not_found("risk action proposal not found"))?;
    ensure_proposal_targets(
        &existing,
        account.id,
        &parameters.action,
        parameters.ticket.as_deref(),
    )?;
    let caller_identity =
        admin_actor_identity(&mut repo, admin_user.as_ref(), &arkret_config).await?;
    let approved_by = bind_approval_admin_did(
        caller_identity.principal_id.to_string(),
        parameters
            .approved_by
            .as_ref()
            .map(arkret_identifiers::DidCoreId::as_str),
    )?;
    let approval_note = parameters.approval_note.as_deref().unwrap_or_default();
    let (verification_method, approved_at) = verify_approval_proof_jws(
        &http_client,
        &url_builder,
        &arkret_config,
        &keyring,
        &mut repo,
        did_resolver.as_ref(),
        depot.verified_did_binding_store()?.as_ref(),
        &parameters.approval_proof_jws,
        &caller_identity.verified_did,
        &proposal_id,
        account.id,
        &parameters.action,
        existing.ticket.as_deref(),
        approval_note,
        &approved_by,
        &*clock,
    )
    .await?;
    let approved = risk_action_proposals
        .approve(
            proposal_ulid,
            ApprovalProof {
                admin_id: arkret_identifiers::DidCoreId::new(approved_by.clone())
                    .map_err(|error| AppError::bad_request(error.to_string()))?,
                signature: parameters.approval_proof_jws.clone(),
                note: parameters.approval_note.clone(),
                recorded_at: approved_at,
            },
        )
        .await
        .map_err(map_risk_action_proposals_error)?;
    let state_record_id = risk_action_state.record_id(account.id, &proposal_id);
    let allowed_next_transitions =
        risk_action_state.allowed_next_transitions(approved.state.as_str());
    let state_revision = state_revision_for(&approved);
    let transition_kind = transition_for_state(approved.state).to_owned();

    if admin_user.is_some() {
        let mut rng = crate::handlers::account::make_rng();
        record_admin_operation_signed(
            &mut repo,
            &mut rng,
            &*clock,
            &keyring,
            &service_did,
            arkret_config.audit_signature_fail_closed,
            admin_user.as_ref(),
            AdminOperation::Other(format!("account_{}_proposal_approved", parameters.action)),
            "account",
            Some(account.id),
            serde_json::json!({
                "state_record_id": state_record_id,
                "state_revision": state_revision,
                "proposal_id": proposal_id,
                "action": parameters.action,
                "transition_kind": transition_kind,
                "previous_state": existing.state.as_str(),
                "next_state": approved.state.as_str(),
                "ticket": parameters.ticket,
                "approved_by": approved_by,
                "approval_verification_method": verification_method,
                "approved_by_handle": admin_user.as_ref().map(|user| user.localpart.as_str()),
                "approval_note": parameters.approval_note,
                "allowed_next_transitions": allowed_next_transitions.clone(),
            }),
        )
        .await?;
        repo.save().await?;
    } else {
        repo.cancel().await?;
    }

    Ok(Json(AccountRiskActionApprovalOutcome {
        state_record_id,
        proposal_id,
        account_id: account.id.to_string(),
        action: parameters.action,
        ticket: parameters.ticket,
        previous_state: existing.state.as_str().to_owned(),
        approval_state: approved.state.as_str().to_owned(),
        state_revision,
        transition_kind,
        approved_at: approved.approved_at.or(Some(approved_at)),
        approved_by: Some(
            arkret_identifiers::DidCoreId::new(approved_by)
                .map_err(|error| AppError::bad_request(error.to_string()))?,
        ),
        approved_by_handle: admin_user.as_ref().map(|user| user.localpart.clone()),
        approval_note: parameters.approval_note,
        allowed_next_transitions,
    }))
}

#[cfg(test)]
mod tests {
    use ulid::Ulid;

    use super::{bind_approval_admin_did, risk_action_approval_transcript};

    #[test]
    fn approval_admin_did_is_bound_to_authenticated_caller() {
        let caller = "ak:did_core:web:coauth.invalid:accounts:admin";

        assert_eq!(
            bind_approval_admin_did(caller.to_owned(), None).unwrap(),
            caller
        );
        assert_eq!(
            bind_approval_admin_did(caller.to_owned(), Some(caller)).unwrap(),
            caller
        );
        assert_eq!(
            bind_approval_admin_did(
                caller.to_owned(),
                Some("  ak:did_core:web:coauth.invalid:accounts:admin  ")
            )
            .unwrap(),
            caller
        );
        assert!(
            bind_approval_admin_did(caller.to_owned(), Some("ak:did_core:web:forged-admin"))
                .is_err()
        );
    }

    #[test]
    fn approval_transcript_binds_security_fields() {
        let account_id = Ulid::nil();
        let transcript = risk_action_approval_transcript(
            "01H00000000000000000000000",
            account_id,
            "erase",
            Some("INC-9"),
            "approved with incident note",
            "ak:did_core:web:admin.example",
        );

        assert_eq!(transcript.proposal_id, "01H00000000000000000000000");
        assert_eq!(transcript.account_id, account_id.to_string());
        assert_eq!(transcript.action, "erase");
        assert_eq!(transcript.ticket.as_deref(), Some("INC-9"));
        assert_eq!(transcript.approval_note, "approved with incident note");
        assert_eq!(
            transcript.approved_by.as_str(),
            "ak:did_core:web:admin.example"
        );
    }
}

#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.accounts.execute_risk_action", skip_all)]
pub async fn execute(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<AccountRiskActionExecuteOutcome> {
    let parameters: AccountRiskActionExecuteRequestBody =
        req.parse_json().await.map_err(AppError::internal)?;
    if parameters.action.trim().is_empty() {
        return Err(AppError::bad_request("risk action is required"));
    }
    if parameters
        .execution_note
        .as_deref()
        .is_none_or(|note| note.trim().is_empty())
    {
        return Err(AppError::bad_request(
            "risk action execute requires a non-empty execution_note",
        ));
    }

    let mutation = account_risk_action_mutation(&parameters.action)?;
    let risk_action_state = depot.risk_action_state_service()?;
    let risk_action_proposals = depot.risk_action_proposals_service()?;
    let crate::handlers::admin::call_context::CallContext {
        mut repo,
        clock,
        user: admin_user,
        ..
    } = extract_call_context(req, depot).await?;
    let arkret_config = depot.arkret_config()?;
    let station = depot.station()?;
    let keyring = depot.keyring()?;
    let service_id = owning_station_id_for(&arkret_config);
    let service_did = crate::services::station_trust::owning_station_did_for(&arkret_config);
    let issuer_context =
        crate::services::account_status_publication::AccountStatusIssuerContext::from_depot(depot)?;
    let audit_signing = AdminAuditSigning {
        issuer_context: &issuer_context,
        keyring: &keyring,
        service_id: &service_id,
        service_did: &service_did,
        fail_closed: arkret_config.audit_signature_fail_closed,
    };
    let executed_by = admin_actor_identity(&mut repo, admin_user.as_ref(), &arkret_config)
        .await?
        .principal_id;
    let executed_at = clock.now();
    let id = extract_ulid_param(req)?;
    let proposal_id = req
        .param::<String>("proposal_id")
        .ok_or_else(|| AppError::bad_request("missing proposal_id"))?;
    let proposal_ulid = parse_proposal_id(&proposal_id)?;
    let account = repo
        .user()
        .lookup(id)
        .await?
        .ok_or_else(|| AppError::not_found(format!("Account ID {id} not found")))?;
    let existing = risk_action_proposals
        .get(proposal_ulid)
        .await
        .map_err(map_risk_action_proposals_error)?
        .ok_or_else(|| AppError::not_found("risk action proposal not found"))?;
    ensure_proposal_targets(
        &existing,
        account.id,
        &parameters.action,
        parameters.ticket.as_deref(),
    )?;
    let executed_proposal = risk_action_proposals
        .mark_executed(proposal_ulid, executed_at)
        .await
        .map_err(map_risk_action_proposals_error)?;
    let state_record_id = risk_action_state.record_id(account.id, &proposal_id);
    let allowed_next_transitions = risk_action_state.allowed_next_transitions("mutation_recorded");
    let state_revision = state_revision_for(&executed_proposal);
    let mut rng = crate::handlers::account::make_rng();
    let mut sessions_terminated = None;
    let principal_erase = mutation.principal_erase();
    let updated_account = match mutation.operation {
        AccountRiskActionOperation::PatchUser {
            patch,
            principal_erase,
        } => crate::services::user_admin::patch_user(
            &mut repo,
            &mut rng,
            &*clock,
            station.as_ref(),
            admin_user.as_ref(),
            account.id,
            patch,
            principal_erase,
            Some(audit_signing),
        )
        .await
        .map_err(super::map_service_error)?,
        AccountRiskActionOperation::TerminateSessions => {
            use coauth_data::user::BrowserSessionFilter;

            let filter = BrowserSessionFilter::new().for_user(&account).active_only();
            let count = repo.browser_session().finish_bulk(&clock, filter).await?;
            sessions_terminated = Some(count);
            account.clone()
        }
    };

    record_admin_operation_signed(
        &mut repo,
        &mut rng,
        &*clock,
        &keyring,
        &service_did,
        arkret_config.audit_signature_fail_closed,
        admin_user.as_ref(),
        AdminOperation::Other(format!("account_{}_proposal_executed", parameters.action)),
        "account",
        Some(account.id),
        serde_json::json!({
            "state_record_id": state_record_id,
            "state_revision": state_revision,
            "proposal_id": proposal_id,
            "action": parameters.action,
            "transition_kind": "proposal_executed",
            "previous_state": existing.state.as_str(),
            "next_state": "mutation_recorded",
            "mutation_kind": mutation.mutation_kind,
            "mutation_description": mutation.mutation_description,
            "principal_erase": principal_erase,
            "sessions_terminated": sessions_terminated,
            "ticket": parameters.ticket,
            "executed_by": executed_by,
            "executed_by_handle": admin_user.as_ref().map(|user| user.localpart.as_str()),
            "execution_note": parameters.execution_note,
            "allowed_next_transitions": allowed_next_transitions.clone(),
        }),
    )
    .await?;
    repo.save().await?;

    let account_response = SingleOutcome::new_canonical(
        super::AccountRecord::from_user(updated_account, depot).await?,
    );

    Ok(Json(AccountRiskActionExecuteOutcome {
        state_record_id,
        proposal_id,
        account_id: account.id.to_string(),
        action: parameters.action,
        ticket: parameters.ticket,
        previous_state: existing.state.as_str().to_owned(),
        execution_state: "mutation_recorded".to_owned(),
        mutation_kind: mutation.mutation_kind.to_owned(),
        state_revision,
        transition_kind: "proposal_executed".to_owned(),
        executed_at,
        execution_note: parameters.execution_note,
        account: account_response,
        allowed_next_transitions,
    }))
}

#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.accounts.list_risk_action_history", skip_all)]
pub async fn list_history(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<AccountRiskActionHistoryOutcome> {
    let crate::handlers::admin::call_context::CallContext { mut repo, .. } =
        extract_call_context(req, depot).await?;
    let id = extract_ulid_param(req)?;
    repo.user()
        .lookup(id)
        .await?
        .ok_or_else(|| AppError::not_found(format!("Account ID {id} not found")))?;

    let logs = repo
        .audit()
        .list_admin_operations(
            coauth_data::audit::AdminOperationFilter::new()
                .for_resource_type("account")
                .for_resource(id)
                .with_limit(100),
        )
        .await?;

    repo.cancel().await?;

    let data = logs
        .into_iter()
        .filter(|log| is_account_risk_action_log(log, id))
        .map(|log| risk_action_transition_record(id, &log))
        .collect::<Result<Vec<_>, _>>()?;

    Ok(Json(AccountRiskActionHistoryOutcome { data }))
}

#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.accounts.get_risk_action_current", skip_all)]
pub async fn get_current(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<SingleOutcome<AccountRiskActionCurrentOutcome>> {
    let risk_action_state = depot.risk_action_state_service()?;
    let crate::handlers::admin::call_context::CallContext { mut repo, .. } =
        extract_call_context(req, depot).await?;
    let id = extract_ulid_param(req)?;
    repo.user()
        .lookup(id)
        .await?
        .ok_or_else(|| AppError::not_found(format!("Account ID {id} not found")))?;

    let logs = repo
        .audit()
        .list_admin_operations(
            coauth_data::audit::AdminOperationFilter::new()
                .for_resource_type("account")
                .for_resource(id)
                .with_limit(100),
        )
        .await?;

    repo.cancel().await?;

    let current = if let Some(log) = logs
        .into_iter()
        .find(|log| is_account_risk_action_log(log, id))
    {
        AccountRiskActionCurrentOutcome {
            account_id: id.to_string(),
            state_record_id: risk_action_detail_string(&log.details, "state_record_id"),
            proposal_id: risk_action_detail_string(&log.details, "proposal_id"),
            action: risk_action_detail_string(&log.details, "action"),
            lifecycle_state: risk_action_detail_string(&log.details, "next_state")
                .unwrap_or_else(|| "idle".to_owned()),
            last_operation: risk_action_operation_name(&log.operation),
            transition_kind: risk_action_detail_string(&log.details, "transition_kind"),
            previous_state: risk_action_detail_string(&log.details, "previous_state"),
            state_revision: risk_action_detail_u64(&log.details, "state_revision"),
            allowed_next_transitions: risk_action_detail_vec_string(
                &log.details,
                "allowed_next_transitions",
            ),
            ticket: risk_action_detail_string(&log.details, "ticket"),
            recorded_at: Some(log.created_at),
            recorded_by: risk_action_recorded_by(&log.details)?,
            recorded_by_handle: risk_action_detail_string(&log.details, "requested_by_handle")
                .or_else(|| risk_action_detail_string(&log.details, "approved_by_handle"))
                .or_else(|| risk_action_detail_string(&log.details, "executed_by_handle")),
        }
    } else {
        AccountRiskActionCurrentOutcome {
            account_id: id.to_string(),
            state_record_id: None,
            proposal_id: None,
            action: None,
            lifecycle_state: "idle".to_owned(),
            last_operation: None,
            transition_kind: None,
            previous_state: None,
            state_revision: None,
            allowed_next_transitions: risk_action_state.allowed_next_transitions("idle"),
            ticket: None,
            recorded_at: None,
            recorded_by: None,
            recorded_by_handle: None,
        }
    };

    Ok(Json(SingleOutcome::new_canonical(current)))
}

fn is_account_risk_action_log(
    log: &coauth_data::audit::AdminOperationLog,
    account_id: Ulid,
) -> bool {
    if log.resource_type != "account" || log.resource_id != Some(account_id) {
        return false;
    }

    matches!(
        &log.operation,
        coauth_data::audit::AdminOperation::Other(operation)
            if operation.starts_with("account_")
                && (operation.ends_with("_proposal")
                    || operation.ends_with("_proposal_approved")
                    || operation.ends_with("_proposal_executed"))
    )
}

fn risk_action_operation_name(operation: &coauth_data::audit::AdminOperation) -> Option<String> {
    match operation {
        coauth_data::audit::AdminOperation::Other(operation) => Some(operation.clone()),
        _ => None,
    }
}

fn risk_action_transition_record(
    account_id: Ulid,
    log: &coauth_data::audit::AdminOperationLog,
) -> Result<AccountRiskActionTransitionRecord, AppError> {
    Ok(AccountRiskActionTransitionRecord {
        account_id: account_id.to_string(),
        state_record_id: risk_action_detail_string(&log.details, "state_record_id"),
        proposal_id: risk_action_detail_string(&log.details, "proposal_id"),
        action: risk_action_detail_string(&log.details, "action"),
        transition_kind: risk_action_detail_string(&log.details, "transition_kind")
            .unwrap_or_else(|| "unknown_transition".to_owned()),
        previous_state: risk_action_detail_string(&log.details, "previous_state"),
        next_state: risk_action_detail_string(&log.details, "next_state")
            .unwrap_or_else(|| "idle".to_owned()),
        state_revision: risk_action_detail_u64(&log.details, "state_revision"),
        ticket: risk_action_detail_string(&log.details, "ticket"),
        recorded_at: Some(log.created_at),
        recorded_by: risk_action_recorded_by(&log.details)?,
        recorded_by_handle: risk_action_detail_string(&log.details, "requested_by_handle")
            .or_else(|| risk_action_detail_string(&log.details, "approved_by_handle"))
            .or_else(|| risk_action_detail_string(&log.details, "executed_by_handle")),
        approval_note: risk_action_detail_string(&log.details, "approval_note"),
        execution_note: risk_action_detail_string(&log.details, "execution_note"),
    })
}

fn risk_action_recorded_by(
    details: &serde_json::Value,
) -> Result<Option<arkret_identifiers::DidCoreId>, AppError> {
    risk_action_detail_string(details, "requested_by")
        .or_else(|| risk_action_detail_string(details, "approved_by"))
        .or_else(|| risk_action_detail_string(details, "executed_by"))
        .map(arkret_identifiers::DidCoreId::new)
        .transpose()
        .map_err(|error| {
            AppError::internal(std::io::Error::other(format!(
                "stored risk-action actor id is invalid: {error}"
            )))
        })
}

fn risk_action_detail_string(details: &serde_json::Value, field: &str) -> Option<String> {
    details
        .get(field)
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .filter(|value| !value.trim().is_empty())
}

fn risk_action_detail_u64(details: &serde_json::Value, field: &str) -> Option<u64> {
    details.get(field).and_then(serde_json::Value::as_u64)
}

fn risk_action_detail_vec_string(details: &serde_json::Value, field: &str) -> Vec<String> {
    details
        .get(field)
        .and_then(serde_json::Value::as_array)
        .map_or_default(|values| {
            values
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned)
                .collect()
        })
}
