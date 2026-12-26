//! agent runtime authentication (`agent_key_proof` branch of
//! `ak.gate.account.session_grant.command.issue.v1`).
//!
//! This is the independent validator the session-grant endpoint calls; it MUST
//! NOT fall back to the password / OIDC / passkey validators.

use std::collections::BTreeSet;

use arkret_deployment_contracts::agent_session_authority::AgentIssuanceBudget;
use arkret_identifiers::{DidCoreId, new_prefixed_uuid7};
use coauth_config::ArkretConfig;
use coauth_data::RepositoryAccess;
use coauth_data::agent_key::NewAgentSessionProofReplay;
use serde::Deserialize;
use serde_json::Value;

use super::error_matrix::{AgentAuthRejection, enforce_verification_method_binding};
use super::proof::{runtime_public_key_material_from_spec, verify_proof_signature_bytes};
use crate::handlers::arkret::is_allowed_session_grant_audience;

/// Replay grace window appended to the proof expiry. A consumed
/// challenge stays in the replay table until `proof.expires_at + this` so a
/// replay landing right after expiry is still rejected.
const AGENT_PROOF_REPLAY_GRACE: jiff::SignedDuration = jiff::SignedDuration::from_mins(5);

/// Rebuild the SDK refresh-intent digest from already-typed coordinates.
///
/// The inputs stay in their protocol types the whole way: the SDK signature is
/// `(&SessionGrantSecret, &AccountId, &EventId, &DidCoreId, &DidUrl)`, so a caller that hands over
/// a DID URL where a `did_core_id` belongs is a compile error rather than a
/// runtime `ProofInvalid`.
fn agent_session_refresh_request_digest(
    prior_session_grant: &arkret_identifiers::SessionGrantSecret,
    agent_account_id: &arkret_wire::AccountId,
    authorization_ref: &arkret_identifiers::EventId,
    audience: &DidCoreId,
    verification_method: &arkret_wire::DidUrl,
) -> Result<arkret_identifiers::Hash, AgentAuthRejection> {
    arkret_models_kernel::session_grant_bodies::agent_session_refresh_request_digest(
        prior_session_grant,
        agent_account_id,
        authorization_ref,
        audience,
        verification_method,
    )
    .map_err(|_| AgentAuthRejection::ProofInvalid)
}

/// Spec ceiling on the default agent session TTL (key-management
/// §3.6.1: default SHOULD be ≤ 15 minutes). coauth caps the agent branch to
/// this regardless of the (human-oriented) `arkret.session_grant_ttl`.
pub const AGENT_SESSION_MAX_TTL: jiff::SignedDuration = jiff::SignedDuration::from_mins(15);

/// Read the owning Station's private controller selection for a newly minted
/// session only. These observations never authorize an action at a later cut.
pub async fn fetch_agent_participation_overlay(
    http_client: &reqwest::Client,
    config: &ArkretConfig,
    agent: &DidCoreId,
    controller: &DidCoreId,
) -> Result<serde_json::Value, AgentAuthRejection> {
    use crate::services::peer_protocol_client::InternalAuthorityChannel;
    let station = config
        .owning_station()
        .ok_or(AgentAuthRejection::PolicyUnavailable)?;
    let station_id = crate::services::station_trust::effective_audience_shared(station)
        .ok_or(AgentAuthRejection::PolicyUnavailable)?;
    let channel = InternalAuthorityChannel::new(
        &station.endpoint,
        http_client,
        station.internal_authority_shared_secret(),
        station_id.clone(),
    )
    .map_err(|_| AgentAuthRejection::PolicyUnavailable)?;
    let accounts = (
        arkret_wire::AccountId::new(agent.clone(), station_id.clone()),
        arkret_wire::AccountId::new(controller.clone(), station_id),
    );
    let outcome: arkret_models_kernel::governance::agent_participation::AgentParticipationResponseBody = channel
        .post_private_json("private_agent_participation_read", "/_coland/account-authority/agent-participation/read", &accounts, None)
        .await.map_err(|_| AgentAuthRejection::PolicyUnavailable)?;
    let mut scopes = BTreeSet::new();
    if &outcome.agent_id != agent
        || outcome.has_more
        || outcome.next_cursor.is_some()
        || outcome
            .participation_entries
            .iter()
            .any(|e| e.validate().is_err() || !scopes.insert(e.target_scope.scope_key()))
    {
        return Err(AgentAuthRejection::PolicyUnavailable);
    }
    serde_json::to_value(outcome.participation_entries)
        .map_err(|_| AgentAuthRejection::PolicyUnavailable)
}

/// Preserve the authenticated owner observation under the sole registered
/// Agent scope member used by both issuance and refresh.
pub(crate) fn apply_agent_participation_overlay(
    details: &mut serde_json::Map<String, serde_json::Value>,
    participation: serde_json::Value,
) -> Result<(), AgentAuthRejection> {
    let entries: Vec<
        arkret_models_kernel::governance::agent_participation::AgentParticipationView,
    > = serde_json::from_value(participation.clone())
        .map_err(|_| AgentAuthRejection::PolicyUnavailable)?;
    if entries.iter().any(|entry| entry.validate().is_err()) {
        return Err(AgentAuthRejection::PolicyUnavailable);
    }
    details.insert("participations".to_owned(), participation);
    Ok(())
}

/// Outcome of validating an `agent_key_proof` session-grant request.
pub struct AgentSessionAuthorization {
    pub(crate) controller_user_id: ulid::Ulid,
    pub(crate) issuer_window: Option<(arkret_canonical::Timestamp, arkret_canonical::Timestamp)>,
    /// Agent principal DID the proof authenticated.
    pub agent_id: arkret_identifiers::DidCoreId,
    /// Controller principal DID accountable for the agent. Lifecycle payloads
    /// derive controller authority from the containing Event instead of
    /// carrying a duplicate controller field.
    pub controller_principal_id: arkret_identifiers::DidCoreId,
    /// Effective granted scope. Service-surface tokens are intersected with the
    /// authorized key scope and policy/resource constraints; content capability
    /// tokens are additionally intersected with active capability grants.
    pub granted_scope: Vec<String>,
    /// Materialized `scope_details` overlay retained in the immutable issuer metadata
    /// payload (canonical resource constraints + optional participation
    /// entries). This is the issuer-record metadata shape coland enforces against; it is
    /// not an unsigned field in the `SessionGrantResponseBody` wire DTO.
    pub scope_details: serde_json::Map<String, serde_json::Value>,
    /// Capped agent session TTL (≤ 15 min).
    pub ttl: jiff::SignedDuration,
}

/// Check the complete local controller binding only after proof of possession.
/// Keep the accepted account status locked through issuance or rotation.
async fn require_controller(
    repo: &mut coauth_data::BoxRepository,
    config: &ArkretConfig,
    view: &arkret_deployment_contracts::agent_runtime_key::AgentRuntimeKeySnapshot,
) -> Result<ulid::Ulid, AgentAuthRejection> {
    use arkret_models_kernel::objects::account_status::AccountStatus;
    use arkret_wire::ReasonCode;
    use coauth_data::user::{PrincipalDidRepository as _, UserRepository as _};
    use coauth_data::{AccountStatusLedgerRepository as _, LocalAccountId};
    let account = &view.controller_account_id;
    let authority = crate::services::station_trust::owning_station_id_for(config);
    let binding = repo
        .principal_did()
        .get_by_principal_id_and_audience(
            account.principal_id.as_str(),
            account.station_id.as_str(),
        )
        .await
        .map_err(|_| AgentAuthRejection::PolicyUnavailable)?
        .filter(|binding| binding.account_id == *account)
        .ok_or(AgentAuthRejection::ProofInvalid)?;
    // Match publication and the controller gate lock order: ledger, user,
    // then the exact binding. The first lookup only finds the local account.
    let local = LocalAccountId::new(binding.user_id.to_string())
        .map_err(|_| AgentAuthRejection::PolicyUnavailable)?;
    let head = repo
        .account_status_ledger()
        .current_for_gate(authority.as_str(), local.as_str())
        .await
        .map_err(|_| AgentAuthRejection::PolicyUnavailable)?;
    let user = repo
        .user()
        .lookup_for_gate(binding.user_id)
        .await
        .map_err(|_| AgentAuthRejection::PolicyUnavailable)?
        .ok_or(AgentAuthRejection::ProofInvalid)?;
    let locked = repo
        .principal_did()
        .get_by_principal_id_and_audience_for_gate(
            account.principal_id.as_str(),
            account.station_id.as_str(),
        )
        .await
        .map_err(|_| AgentAuthRejection::PolicyUnavailable)?;
    if locked.as_ref() != Some(&binding)
        || binding.binding_receipt.account_authority_id != authority
        || binding.accepted_id != account.station_id
        || head.is_some_and(|head| head.status != user.status)
    {
        return Err(AgentAuthRejection::PolicyUnavailable);
    }
    let reason = match user.status {
        AccountStatus::Active if user.deactivated_at.is_some() => ReasonCode::ACCOUNT_DEACTIVATED,
        AccountStatus::Active if user.locked_at.is_some() => ReasonCode::ACCOUNT_LOCKED,
        AccountStatus::Active => return Ok(binding.user_id),
        AccountStatus::SoftLoggedOut => ReasonCode::SOFT_LOGGED_OUT,
        AccountStatus::Locked => ReasonCode::ACCOUNT_LOCKED,
        AccountStatus::Suspended => ReasonCode::ACCOUNT_SUSPENDED,
        AccountStatus::Deactivated => ReasonCode::ACCOUNT_DEACTIVATED,
        AccountStatus::ErasurePending => ReasonCode::ACCOUNT_ERASED,
    };
    Err(AgentAuthRejection::ControllerBlocked(reason))
}

/// Validate the runtime-key proof used to rotate an existing Agent session.
/// Unlike initial issuance, refresh preserves the already-materialized scope
/// and therefore authenticates the current authorization rather than accepting
/// a new scope request.
pub(crate) async fn validate_agent_session_refresh_proof(
    repo: &mut coauth_data::BoxRepository,
    clock: &dyn coauth_data::Clock,
    authoritative_agent: &arkret_deployment_contracts::agent_runtime_key::AgentRuntimeKeySnapshot,
    encrypter: &coauth_keyring::Encrypter,
    arkret_config: &ArkretConfig,
    prior_claims: &arkret_models_identity::SessionGrantMetadata,
    prior_session_grant: &arkret_identifiers::SessionGrantSecret,
    request: &arkret_models_kernel::session_grant_bodies::AgentSessionGrantRefreshRequestBody,
    proof: &arkret_models_kernel::session_grant_bodies::AgentSessionRefreshProof,
) -> Result<(CurrentAgentAuthorization, ulid::Ulid), AgentSessionProofError> {
    let request_digest = &proof.request_canonical_digest;
    let proof_audience = &proof.audience_id;
    let signature = Some(proof.signature.trim())
        .filter(|value| !value.is_empty())
        .ok_or(AgentAuthRejection::ProofInvalid)?;
    let verification_method = &proof.verification_method;
    if proof.validate().is_err() {
        return Err(AgentAuthRejection::ProofInvalid.into());
    }
    if proof_audience.as_str() != prior_claims.audience_id.as_str()
        || prior_claims.proof_kind
            != Some(arkret_models_identity::SessionGrantProofKind::AgentKeyProof)
    {
        return Err(AgentAuthRejection::ProofInvalid.into());
    }
    match &prior_claims.holder_binding {
        arkret_models_identity::SessionGrantHolderBinding::AgentRuntime {
            agent_id,
            agent_key_authorization_ref,
            verification_method: bound_method,
        } if request.agent_account_id == prior_claims.account_id
            && &request.agent_key_authorization_ref == agent_key_authorization_ref
            && verification_method == bound_method
            && prior_claims.device_binding.is_none()
            && prior_claims.account_id.principal_id == *agent_id => {}
        _ => return Err(AgentAuthRejection::ProofInvalid.into()),
    }

    let authorization_ref = prior_claims
        .scope_details
        .as_ref()
        .map(|details| details.agent_key_authorization_ref.as_str())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or(AgentAuthRejection::ProofInvalid)?;
    if authorization_ref != request.agent_key_authorization_ref.as_str() {
        return Err(AgentAuthRejection::ProofInvalid.into());
    }
    let expected_digest = agent_session_refresh_request_digest(
        prior_session_grant,
        &request.agent_account_id,
        &request.agent_key_authorization_ref,
        proof_audience,
        verification_method,
    )?;
    if *request_digest != expected_digest {
        return Err(AgentAuthRejection::ProofInvalid.into());
    }
    let message = proof
        .canonical_signing_bytes()
        .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    verify_evaluated_proof(
        authoritative_agent,
        &request.agent_account_id,
        &request.agent_key_authorization_ref,
        verification_method,
        &message,
        signature,
    )?;
    if prior_claims.scope_details.as_ref().is_none_or(|scope| {
        scope.controller_principal_id != authoritative_agent.controller_account_id.principal_id
    }) {
        return Err(AgentAuthRejection::ProofInvalid.into());
    }
    let controller_user_id = require_controller(repo, arkret_config, authoritative_agent).await?;
    let now = clock.now();
    let authorization = current_agent_authorization(
        authoritative_agent,
        authorization_ref,
        prior_claims.account_id.principal_id.as_str(),
        verification_method.as_str(),
        now,
    )?;
    validate_current_agent_key_binding(
        &authorization,
        authoritative_agent,
        now,
        prior_claims.account_id.principal_id.as_str(),
        verification_method.as_str(),
        proof_audience.as_str(),
    )?;
    validate_authoritative_agent_session_evidence(
        &authorization,
        authoritative_agent,
        &prior_claims.scopes,
        encrypter,
        arkret_config,
        now,
    )?;

    // Unlike issue challenges, the inner intent digest stays fixed on a
    // re-sign. The issuer ledger consumes the full signed request atomically
    // with the predecessor and distinguishes an exact replay from a fork.
    Ok((authorization, controller_user_id))
}

/// Either a fail-closed wire rejection or a structured human-approval request.
pub enum AgentSessionProofError {
    /// Canonical fail-closed rejection (proof_invalid / agent_paused / …).
    Rejection(AgentAuthRejection),
    /// `claim_required` / `human_approval_required` structured error.
    HumanApprovalRequired(arkret_wire::AgentHumanApprovalProblemExtensions),
}

impl From<AgentAuthRejection> for AgentSessionProofError {
    fn from(value: AgentAuthRejection) -> Self {
        Self::Rejection(value)
    }
}

/// Narrowing selectors. Actual participation is separately supplied by the
/// authenticated owning Station, never selected by the runtime request.
#[derive(Debug, Clone, Default, Deserialize)]
struct AgentScopeRequestInput {
    #[serde(default)]
    realm_ids: Vec<String>,
    #[serde(default)]
    strand_ids: Vec<String>,
    #[serde(default)]
    track_names: Vec<String>,
    #[serde(default)]
    participation:
        Vec<arkret_models_kernel::governance::agent_participation::AgentParticipationView>,
}

/// Validate an `agent_key_proof` session-grant request. On success returns the
/// resolved scope material the caller mints the session from.
pub(crate) async fn authenticate_agent_issue_proof(
    repo: &mut coauth_data::BoxRepository,
    clock: &dyn coauth_data::Clock,
    url_builder: &coauth_data::UrlBuilder,
    arkret_config: &ArkretConfig,
    encrypter: &coauth_keyring::Encrypter,
    authoritative_agent: &arkret_deployment_contracts::agent_runtime_key::AgentRuntimeKeySnapshot,
    body: &arkret_models_kernel::session_grants::AgentSessionGrantRequestBody,
) -> Result<(CurrentAgentAuthorization, String, ulid::Ulid), AgentAuthRejection> {
    let now = clock.now();
    let proof = &body.proof;

    let agent_id = body.agent_account_id.principal_id.as_str();

    if body.agent_account_id.station_id != proof.audience_id {
        return Err(AgentAuthRejection::ProofInvalid);
    }
    // `proof.verification_method` MUST be present and its DID part MUST equal
    // the agent principal (AUTH-1, fail closed before crypto).
    let verification_method = proof.verification_method.as_str();
    if enforce_verification_method_binding(verification_method, agent_id).is_err() {
        tracing::warn!(
            agent_id,
            verification_method,
            "agent_key_proof rejected: verification method principal mismatch"
        );
        return Err(AgentAuthRejection::ProofInvalid);
    }
    // expiry / audience.
    let expires_at = proof.expires_at;
    if proof.validate_structure().is_err() {
        tracing::warn!(agent_id, verification_method, %expires_at, %now, "agent_key_proof rejected: invalid proof structure or time window");
        return Err(AgentAuthRejection::ProofInvalid);
    }
    if !is_allowed_session_grant_audience(
        url_builder,
        arkret_config,
        crate::services::station_trust::shared(),
        proof.audience_id.as_str(),
    ) {
        tracing::warn!(agent_id, verification_method, audience_id = %proof.audience_id, "agent_key_proof rejected: audience is not configured");
        return Err(AgentAuthRejection::ProofInvalid);
    }
    if !proof
        .request_canonical_digest
        .as_str()
        .starts_with("sha256:")
    {
        tracing::warn!(agent_id, verification_method, request_canonical_digest = %proof.request_canonical_digest, "agent_key_proof rejected: malformed request digest");
        return Err(AgentAuthRejection::ProofInvalid);
    }
    let request_digest = canonical_session_grant_request_digest_without_signature(body)?;
    if request_digest != proof.request_canonical_digest.as_str() {
        tracing::warn!(
            agent_id,
            verification_method,
            expected_request_digest = %request_digest,
            presented_request_digest = %proof.request_canonical_digest,
            "agent_key_proof rejected: request canonical digest mismatch"
        );
        return Err(AgentAuthRejection::ProofInvalid);
    }

    let signed_bytes = proof
        .canonical_signing_bytes()
        .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    verify_evaluated_proof(
        authoritative_agent,
        &body.agent_account_id,
        &body.agent_key_authorization_ref,
        &proof.verification_method,
        &signed_bytes,
        &proof.signature,
    )?;
    let authorization_ref = body.agent_key_authorization_ref.as_str();
    let controller_user_id = require_controller(repo, arkret_config, authoritative_agent).await?;
    let now = clock.now();
    let authorization = current_agent_authorization(
        authoritative_agent,
        authorization_ref,
        agent_id,
        verification_method,
        now,
    )?;

    if let Err(error) = validate_current_agent_key_binding(
        &authorization,
        authoritative_agent,
        now,
        agent_id,
        verification_method,
        proof.audience_id.as_str(),
    ) {
        tracing::warn!(agent_id, verification_method, authorization_ref, audience_id = %proof.audience_id, "agent_key_proof rejected: authorization binding mismatch");
        return Err(error);
    }
    let agent_key_scope = validate_authoritative_agent_session_evidence(
        &authorization,
        authoritative_agent,
        &body.requested_scope,
        encrypter,
        arkret_config,
        now,
    )?;
    Ok((authorization, agent_key_scope, controller_user_id))
}

pub async fn validate_agent_session_proof(
    repo: &mut coauth_data::BoxRepository,
    rng: &mut (dyn rand_core::RngCore + Send),
    clock: &dyn coauth_data::Clock,
    url_builder: &coauth_data::UrlBuilder,
    arkret_config: &ArkretConfig,
    encrypter: &coauth_keyring::Encrypter,
    authoritative_agent: &arkret_deployment_contracts::agent_runtime_key::AgentRuntimeKeySnapshot,
    body: &arkret_models_kernel::session_grants::AgentSessionGrantRequestBody,
    reservation: &coauth_data::SessionGrantOperation,
    http_client: &reqwest::Client,
) -> Result<AgentSessionAuthorization, AgentSessionProofError> {
    let (authorization, agent_key_scope, controller_user_id) = authenticate_agent_issue_proof(
        repo,
        clock,
        url_builder,
        arkret_config,
        encrypter,
        authoritative_agent,
        body,
    )
    .await?;
    let proof = &body.proof;
    proof
        .validate_at(clock.now())
        .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    let expires_at = proof.expires_at;
    let agent_id = body.agent_account_id.principal_id.as_str();
    let verification_method = proof.verification_method.as_str();
    let authorization_ref = body.agent_key_authorization_ref.as_str();
    let scope_request = AgentScopeRequestInput {
        realm_ids: body
            .agent_scope_request
            .realm_ids
            .iter()
            .map(ToString::to_string)
            .collect(),
        strand_ids: body
            .agent_scope_request
            .strand_ids
            .iter()
            .map(ToString::to_string)
            .collect(),
        track_names: body
            .agent_scope_request
            .track_names
            .iter()
            .map(ToString::to_string)
            .collect(),
        participation: Vec::new(),
    };

    let controller_principal_id = authorization.accountable_principal_id.clone();
    // The controller-authored accountability Event is validated by the
    // authoritative Agent projection. It is not a Realm capability grant and
    // therefore contributes no content actions or resource selectors here.
    let capability_scope = AgentSessionCapabilityScope::default();

    let policy_snapshot = repo
        .policy_data()
        .get()
        .await
        .map_err(|_| AgentAuthRejection::PolicyUnavailable)?;
    let mut realm_policy = policy_snapshot
        .as_ref()
        .and_then(|snapshot| AgentSessionRealmPolicy::from_policy_data(snapshot.data.as_json()));
    if let (Some(snapshot), Some(policy)) = (policy_snapshot.as_ref(), realm_policy.as_mut()) {
        policy.policy_refs.insert(snapshot.id.to_string());
    }
    let policy_data = policy_snapshot
        .as_ref()
        .map(|snapshot| snapshot.data.as_json());

    let effective_scope = if scope_request_has_resource_selectors(&scope_request) {
        let (source_request, outcome) = station_content_authority(
            http_client,
            arkret_config,
            authoritative_agent,
            &body.requested_scope,
            body.agent_scope_request.clone(),
            body.canonical_request_digest()
                .map_err(|_| AgentAuthRejection::ProofInvalid)?,
            body.approval_evidence_refs.as_deref().unwrap_or(&[]),
            Some(AgentIssuanceBudget {
                grant_id: reservation
                    .reserved_grant_id
                    .clone()
                    .ok_or(AgentAuthRejection::PolicyUnavailable)?,
                audience_id: body.proof.audience_id.clone(),
                started_at: reservation
                    .grant_not_before
                    .ok_or(AgentAuthRejection::PolicyUnavailable)?,
                checked_at: clock.now(),
                expires_at: reservation
                    .grant_expires_at
                    .ok_or(AgentAuthRejection::PolicyUnavailable)?,
            }),
        )
        .await?;
        if outcome.approval_required {
            if !outcome.matches_request(&source_request)
                || body.approval_evidence_refs.is_some()
                || !outcome.granted_scope.is_empty()
                || !outcome.realm_ids.is_empty()
                || !outcome.strand_ids.is_empty()
                || !outcome.allowed_tracks.is_empty()
                || !outcome.allowed_data_labels.is_empty()
                || !outcome.allowed_endpoints.is_empty()
                || !outcome.capability_grant_refs.is_empty()
                || !outcome.policy_refs.is_empty()
            {
                return Err(AgentAuthRejection::PolicyUnavailable.into());
            }
            let details =
                arkret_wire::AgentHumanApprovalProblemExtensions::new(new_prefixed_uuid7(""))
                    .map_err(|_| AgentAuthRejection::ProofInvalid)?;
            return Err(AgentSessionProofError::HumanApprovalRequired(details));
        }
        qualify_station_content_scope(outcome, &source_request)?
    } else {
        if body.approval_evidence_refs.is_some() {
            return Err(AgentAuthRejection::CapabilityDenied.into());
        }
        intersect_agent_session_scope(
            &agent_key_scope,
            &body.requested_scope,
            &scope_request,
            &capability_scope,
            realm_policy.as_ref(),
            policy_data,
            agent_id,
        )
        .inspect_err(|error| {
            tracing::warn!(
                agent_id,
                rejection_reason_code = error.code(),
                "agent_key_proof rejected: effective scope intersection failed"
            );
        })?
    };

    let scope_details = materialize_agent_scope_details(
        controller_principal_id.as_str(),
        authorization_ref,
        &effective_scope,
        &scope_request.participation,
    )?;

    // TTL: cap to the spec ceiling (≤ 15 min), never wider than the
    // (human-oriented) configured grant TTL.
    let configured = arkret_config.session_grant_ttl;
    let ttl = if configured < AGENT_SESSION_MAX_TTL {
        configured
    } else {
        AGENT_SESSION_MAX_TTL
    };

    {
        // Replay defense: consume the challenge exactly once. A replayed challenge
        // (or one already consumed within the grace window) fails closed.
        let prune_after = expires_at + AGENT_PROOF_REPLAY_GRACE;
        let won = repo
            .agent_session_proof_replay()
            .consume_proof_challenge(
                rng,
                clock,
                NewAgentSessionProofReplay {
                    agent_id: agent_id.to_owned(),
                    authorization_ref: authorization_ref.to_owned(),
                    verification_method: verification_method.to_owned(),
                    challenge: proof.challenge.clone(),
                    request_canonical_digest: proof.request_canonical_digest.as_str().to_owned(),
                    audience_id: proof.audience_id.to_string(),
                    proof_expires_at: expires_at,
                    prune_after,
                },
            )
            .await
            .map_err(|_| AgentAuthRejection::ProofInvalid)?;
        if !won {
            return Err(AgentAuthRejection::ProofInvalid.into());
        }
    }

    Ok(AgentSessionAuthorization {
        controller_user_id,
        issuer_window: effective_scope.issuer_window,
        agent_id: body.agent_account_id.principal_id.clone(),
        controller_principal_id,
        granted_scope: effective_scope.granted_scope,
        scope_details,
        ttl,
    })
}

fn canonical_session_grant_request_digest_without_signature(
    body: &arkret_models_kernel::session_grants::AgentSessionGrantRequestBody,
) -> Result<String, AgentAuthRejection> {
    body.canonical_request_digest()
        .map(|digest| digest.to_string())
        .map_err(|_| AgentAuthRejection::ProofInvalid)
}

/// Resolve immutable qualified pairing custody for the exact current source.
/// A replacement remains an accepted Station Event, never a fabricated row or
/// a second pairing request in this issuer ledger.
fn validate_issuer_signer_evidence_delivery(
    view: &arkret_deployment_contracts::agent_runtime_key::AgentRuntimeKeySnapshot,
) -> Result<(), AgentAuthRejection> {
    view.current_signer_evidence
        .as_ref()
        .ok_or(AgentAuthRejection::PolicyUnavailable)?
        .authenticated_signer_evidence
        .signer_evidence_ref()
        .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    let source = view
        .current_key_authorization
        .as_deref()
        .ok_or(AgentAuthRejection::PolicyUnavailable)?;
    source
        .validate_shape()
        .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    let event = source
        .reducer_input()
        .ok_or(AgentAuthRejection::ProofInvalid)?;
    let commit = source.commit();
    commit
        .validate_content_address()
        .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    let suite = view
        .principal_control_realm_id
        .digest_suite_code()
        .digest_suite();
    event
        .verify_event_id_matches_content_with_digest_suite(suite)
        .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    event
        .verify_producer_proof_self_consistency(suite)
        .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    let key =
        arkret_models_identity::agent_signer_evidence::AgentAuthorizedSigningKey::from_event(event)
            .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    if event.actor_id.as_account_id() != Some(&view.agent_account_id)
        || event.producer_proof.is_none()
        || event
            .executed_by
            .as_ref()
            .and_then(arkret_wire::ActorId::as_account_id)
            != Some(&view.controller_account_id)
        || event.scope_ref != arkret_wire::ScopeRef::realm(view.principal_control_realm_id.clone())
        || commit.stream_ref
            != (arkret_wire::StreamRef::Realm {
                realm_id: view.principal_control_realm_id.clone(),
            })
        || commit.event_ref != event.event_id
        || key.agent_id != view.agent_account_id.principal_id
        || key.controller_principal_id != view.controller_account_id.principal_id
    {
        return Err(AgentAuthRejection::ProofInvalid);
    }
    let evidence = &view
        .current_signer_evidence
        .as_ref()
        .ok_or(AgentAuthRejection::PolicyUnavailable)?
        .authenticated_signer_evidence;
    let jwk = evidence.public_key_jwk.as_map();
    if evidence.authority_commit_id != commit.commit_id
        || evidence.signer_kind
            != arkret_models_identity::authenticated_signer_resolution_evidence::AuthenticatedSignerKind::Agent
        || evidence.subject_id != view.agent_account_id.principal_id
        || evidence.verification_method != key.verification_method
        || jwk.get("kty").and_then(Value::as_str) != Some("OKP")
        || jwk.get("crv").and_then(Value::as_str) != Some("Ed25519")
        || jwk.get("x").and_then(Value::as_str) != Some(key.public_key.key.as_str())
    {
        return Err(AgentAuthRejection::ProofInvalid);
    }
    Ok(())
}

/// Authorization derived exclusively from the Station's authenticated issuer view.
#[derive(Debug, Clone)]
pub(crate) struct CurrentAgentAuthorization {
    pub(crate) authorized_event_id: String,
    agent_id: String,
    key_id: String,
    pub(crate) verification_method: String,
    pub(crate) public_key: serde_json::Value,
    pub(crate) accountable_principal_id: arkret_identifiers::DidCoreId,
    audience: Vec<String>,
    pub(crate) expires_at: Option<arkret_canonical::Timestamp>,
}

/// Verify possession against the exact evaluated instance, including historical
/// instances. Never disclose lifecycle or loss of authority before this check.
fn verify_evaluated_proof(
    view: &arkret_deployment_contracts::agent_runtime_key::AgentRuntimeKeySnapshot,
    account: &arkret_wire::AccountId,
    event: &arkret_identifiers::EventId,
    method: &arkret_wire::DidUrl,
    message: &[u8],
    signature: &str,
) -> Result<(), AgentAuthRejection> {
    view.validate_for_request(Some(event))
        .map_err(|_| AgentAuthRejection::PolicyUnavailable)?;
    let row = view
        .evaluated_authorization
        .as_ref()
        .ok_or(AgentAuthRejection::PolicyUnavailable)?;
    if &view.agent_account_id != account || row.verification_method.as_ref() != Some(method) {
        return Err(AgentAuthRejection::ProofInvalid);
    }
    let key = serde_json::to_value(
        row.public_key
            .as_ref()
            .ok_or(AgentAuthRejection::ProofInvalid)?,
    )
    .map_err(|_| AgentAuthRejection::PolicyUnavailable)?;
    let material = runtime_public_key_material_from_spec(&key, method.as_str())?;
    verify_proof_signature_bytes(&material, message, signature)
}

/// A missing historical view is an authority denial only if a previously
/// committed checkpoint can authenticate the original runtime key.
pub(crate) fn verify_retained_refresh_key(
    checkpoint: Option<&Value>,
    request: &arkret_models_kernel::session_grant_bodies::AgentSessionGrantRefreshRequestBody,
) -> Result<(), AgentAuthRejection> {
    let proof = &request.agent_session_refresh_proof;
    let checkpoint = checkpoint.ok_or(AgentAuthRejection::ProofInvalid)?;
    if checkpoint
        .get("agent_key_authorization_ref")
        .and_then(Value::as_str)
        != Some(request.agent_key_authorization_ref.as_str())
        || checkpoint
            .get("verification_method")
            .and_then(Value::as_str)
            != Some(proof.verification_method.as_str())
    {
        return Err(AgentAuthRejection::ProofInvalid);
    }
    let material = runtime_public_key_material_from_spec(
        checkpoint
            .get("runtime_public_key")
            .ok_or(AgentAuthRejection::ProofInvalid)?,
        proof.verification_method.as_str(),
    )?;
    let message = proof
        .canonical_signing_bytes()
        .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    verify_proof_signature_bytes(&material, &message, proof.signature.as_str())
}

fn require_live_instance(
    view: &arkret_deployment_contracts::agent_runtime_key::AgentRuntimeKeySnapshot,
    authorization_ref: &str,
    now: arkret_canonical::Timestamp,
) -> Result<(), AgentAuthRejection> {
    use arkret_deployment_contracts::agent_runtime_key::RuntimeKeyStatus as Status;
    use arkret_models_collaboration::agent_operations::AgentLifecycleState;
    let row = view
        .evaluated_authorization
        .as_ref()
        .ok_or(AgentAuthRejection::PolicyUnavailable)?;
    if row.authorization_event_id.as_str() != authorization_ref {
        return Err(AgentAuthRejection::PolicyUnavailable);
    }
    if row.status == Status::Unknown {
        return Err(AgentAuthRejection::ProofInvalid);
    }
    match view.lifecycle {
        AgentLifecycleState::Active => {}
        AgentLifecycleState::Paused => return Err(AgentAuthRejection::AgentPaused),
        AgentLifecycleState::Deactivated => return Err(AgentAuthRejection::AgentDeactivated),
    }
    match row.status {
        Status::Unknown => Err(AgentAuthRejection::ProofInvalid),
        Status::Revoked => Err(AgentAuthRejection::AgentKeyRevoked),
        Status::GenerationFenced => Err(AgentAuthRejection::AgentKeyGenerationFenced),
        Status::Superseded => Err(AgentAuthRejection::AgentKeyUnauthorized),
        Status::Expired => Err(AgentAuthRejection::AgentKeyAuthorizationExpired),
        Status::Current => {
            if row.accepted_at.is_none_or(|accepted| now < accepted) {
                return Err(AgentAuthRejection::PolicyUnavailable);
            }
            if now
                >= row
                    .effective_expires_at
                    .ok_or(AgentAuthRejection::PolicyUnavailable)?
            {
                return Err(AgentAuthRejection::AgentKeyAuthorizationExpired);
            }
            Ok(())
        }
    }
}

pub(crate) fn current_agent_authorization(
    view: &arkret_deployment_contracts::agent_runtime_key::AgentRuntimeKeySnapshot,
    authorization_ref: &str,
    agent_id: &str,
    method: &str,
    now: arkret_canonical::Timestamp,
) -> Result<CurrentAgentAuthorization, AgentAuthRejection> {
    require_live_instance(view, authorization_ref, now)?;
    validate_issuer_signer_evidence_delivery(view)
        .map_err(|_| AgentAuthRejection::PolicyUnavailable)?;
    let event = view
        .current_key_authorization
        .as_deref()
        .ok_or(AgentAuthRejection::PolicyUnavailable)?
        .reducer_input()
        .ok_or(AgentAuthRejection::ProofInvalid)?;
    let payload =
        arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload::try_from(
            event,
        )
        .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    if event.event_id.as_str() != authorization_ref
        || payload.agent_id.as_str() != agent_id
        || payload.public_key.verification_method.as_str() != method
    {
        return Err(AgentAuthRejection::ProofInvalid);
    }
    let public_key =
        serde_json::to_value(&payload.public_key).map_err(|_| AgentAuthRejection::ProofInvalid)?;
    Ok(CurrentAgentAuthorization {
        authorized_event_id: event.event_id.to_string(),
        agent_id: payload.agent_id.to_string(),
        key_id: payload.key_id.to_string(),
        verification_method: payload.public_key.verification_method.to_string(),
        public_key,
        accountable_principal_id: payload.accountable_principal_id.clone(),
        audience: payload.audience.clone(),
        expires_at: Some(
            view.current_effective_expires_at
                .filter(|cutoff| payload.expires_at.is_none_or(|expiry| *cutoff <= expiry))
                .ok_or(AgentAuthRejection::PolicyUnavailable)?,
        ),
    })
}

fn validate_current_agent_key_binding(
    retained: &CurrentAgentAuthorization,
    view: &arkret_deployment_contracts::agent_runtime_key::AgentRuntimeKeySnapshot,
    now: arkret_canonical::Timestamp,
    agent_id: &str,
    method: &str,
    audience: &str,
) -> Result<(), AgentAuthRejection> {
    validate_issuer_signer_evidence_delivery(view)?;
    let event = view
        .current_key_authorization
        .as_deref()
        .ok_or(AgentAuthRejection::PolicyUnavailable)?
        .reducer_input()
        .ok_or(AgentAuthRejection::ProofInvalid)?;
    let payload =
        arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload::try_from(
            event,
        )
        .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    if event.event_id.as_str() == retained.authorized_event_id {
        validate_agent_key_authorization_binding(retained, now, agent_id, method, audience)?;
    }
    if payload.expires_at.is_some_and(|expiry| expiry <= now) {
        return Err(AgentAuthRejection::AgentKeyAuthorizationExpired);
    }
    if payload.agent_id.as_str() != agent_id
        || payload.public_key.verification_method.as_str() != method
    {
        return Err(AgentAuthRejection::VerificationMethodPrincipalMismatch);
    }
    if !arkret_wire::ProtocolTimeToleranceScenario::AgentAuthorization
        .accepts_at(payload.issued_at, now)
        || !payload.audience.iter().any(|value| value == audience)
        || retained.agent_id != agent_id
        || retained.verification_method != method
        || retained.key_id != payload.key_id.as_str()
        || serde_json::to_value(&payload.public_key)
            .map_err(|_| AgentAuthRejection::ProofInvalid)?
            != retained.public_key
        || retained.accountable_principal_id != payload.accountable_principal_id
    {
        return Err(AgentAuthRejection::ProofInvalid);
    }
    Ok(())
}

fn validate_agent_key_authorization_binding(
    authorization: &CurrentAgentAuthorization,
    now: arkret_canonical::Timestamp,
    agent_id: &str,
    verification_method: &str,
    audience: &str,
) -> Result<(), AgentAuthRejection> {
    if let Some(expires_at) = authorization.expires_at
        && expires_at <= now
    {
        return Err(AgentAuthRejection::AgentKeyAuthorizationExpired);
    }
    if !authorization
        .audience
        .iter()
        .any(|authorized| authorized == audience)
    {
        return Err(AgentAuthRejection::ProofInvalid);
    }
    if authorization.agent_id != agent_id
        || authorization.verification_method != verification_method
    {
        return Err(AgentAuthRejection::VerificationMethodPrincipalMismatch);
    }
    Ok(())
}

pub(crate) fn validate_authoritative_agent_session_evidence(
    authorization: &CurrentAgentAuthorization,
    view: &arkret_deployment_contracts::agent_runtime_key::AgentRuntimeKeySnapshot,
    session_scope: &[String],
    _encrypter: &coauth_keyring::Encrypter,
    _arkret_config: &ArkretConfig,
    now: arkret_canonical::Timestamp,
) -> Result<String, AgentAuthRejection> {
    validate_issuer_signer_evidence_delivery(view)?;
    let current_event = view
        .current_key_authorization
        .as_deref()
        .ok_or(AgentAuthRejection::PolicyUnavailable)?
        .reducer_input()
        .ok_or(AgentAuthRejection::ProofInvalid)?;
    let current_payload =
        arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload::try_from(
            current_event,
        )
        .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    let evidence = &view
        .current_signer_evidence
        .as_ref()
        .ok_or(AgentAuthRejection::PolicyUnavailable)?
        .authenticated_signer_evidence;
    let controller_account_id = current_event
        .executed_by
        .as_ref()
        .and_then(arkret_wire::ActorId::as_account_id)
        .ok_or(AgentAuthRejection::ProofInvalid)?;
    if view.agent_account_id.principal_id.as_str() != authorization.agent_id
        || &view.controller_account_id != controller_account_id
        || current_event.scope_ref
            != arkret_wire::ScopeRef::realm(view.principal_control_realm_id.clone())
        || controller_account_id.principal_id.as_str()
            != authorization.accountable_principal_id.as_str()
        || current_event.event_id.as_str() != authorization.authorized_event_id
    {
        return Err(AgentAuthRejection::ProofInvalid);
    }

    let authorized_key =
        arkret_models_identity::agent_signer_evidence::AgentAuthorizedSigningKey::from_event(
            current_event,
        )
        .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    let commit = view
        .current_key_authorization
        .as_deref()
        .ok_or(AgentAuthRejection::PolicyUnavailable)?
        .commit();
    if !arkret_wire::ProtocolTimeToleranceScenario::AgentSigned
        .accepts_at(commit.signature.created_at, now)
        || !arkret_wire::ProtocolTimeToleranceScenario::AgentCommitted
            .accepts_at(commit.committed_at, now)
    {
        return Err(AgentAuthRejection::ProofInvalid);
    }
    let jwk = evidence.public_key_jwk.as_map();
    if evidence.signer_kind != arkret_models_identity::authenticated_signer_resolution_evidence::AuthenticatedSignerKind::Agent
        || evidence.subject_id.as_str() != authorization.agent_id
        || evidence.verification_method.as_str() != authorization.verification_method
        || !arkret_wire::ProtocolTimeToleranceScenario::AgentResolved.accepts_at(evidence.resolved_at, now)
        || jwk.get("kty").and_then(Value::as_str) != Some("OKP")
        || jwk.get("crv").and_then(Value::as_str) != Some("Ed25519")
        || jwk.get("x").and_then(Value::as_str) != Some(authorized_key.public_key.key.as_str())
    {
        return Err(AgentAuthRejection::ProofInvalid);
    }
    let scope = current_payload.agent_key_scope;
    let scope_json = serde_json::to_string(&scope).map_err(|_| AgentAuthRejection::ProofInvalid)?;
    let key_actions = parse_agent_key_scope_actions(&scope_json)?
        .into_iter()
        .collect::<Vec<_>>();
    validate_agent_runtime_session_scope_layers(&key_actions, session_scope)?;
    Ok(scope_json)
}

fn validate_registered_agent_scope_actions(
    actions: &[String],
    layer: arkret_schema::agent_runtime_scope::AgentRuntimeScopeLayer,
) -> Result<(), AgentAuthRejection> {
    if actions.iter().any(|action| {
        arkret_wire::ServiceOperationId::from_wire(action).is_none()
            && arkret_schema::capability_action(action).is_none()
    }) {
        return Err(super::error_matrix::agent_runtime_scope_rejection(layer));
    }
    Ok(())
}

pub(super) fn validate_agent_runtime_key_scope_layers(
    key_scope: &[String],
) -> Result<(), AgentAuthRejection> {
    use arkret_schema::agent_runtime_scope::AgentRuntimeScopeLayer;

    validate_registered_agent_scope_actions(key_scope, AgentRuntimeScopeLayer::KeyAuthorization)?;
    let deficiency = arkret_schema::agent_runtime_scope::assess_agent_runtime_key_scope(key_scope)
        .map_err(|_| AgentAuthRejection::AgentKeyScopeReauthorizationRequired)?;
    deficiency.map_or(Ok(()), |value| {
        Err(super::error_matrix::agent_runtime_scope_rejection(
            value.layer,
        ))
    })
}

fn validate_agent_runtime_session_scope_layers(
    key_scope: &[String],
    session_scope: &[String],
) -> Result<(), AgentAuthRejection> {
    use arkret_schema::agent_runtime_scope::AgentRuntimeScopeLayer;

    validate_agent_runtime_key_scope_layers(key_scope)?;
    validate_registered_agent_scope_actions(session_scope, AgentRuntimeScopeLayer::Session)?;
    let deficiency =
        arkret_schema::agent_runtime_scope::assess_agent_runtime_scopes(key_scope, session_scope)
            .map_err(|_| AgentAuthRejection::AgentKeyScopeReauthorizationRequired)?;
    deficiency.map_or(Ok(()), |value| {
        Err(super::error_matrix::agent_runtime_scope_rejection(
            value.layer,
        ))
    })
}

mod scope;
pub(crate) use scope::revalidate_content_session_scope;
use scope::*;

/// Resolve the current reducer-stamped agent lifecycle state from a configured
/// Station. Missing or unreachable authority fails closed.
pub(crate) async fn fetch_authoritative_agent_view(
    http_client: &reqwest::Client,
    arkret_config: &ArkretConfig,
    agent_id: &str,
    authorization: &arkret_identifiers::EventId,
) -> Result<
    arkret_deployment_contracts::agent_runtime_key::AgentRuntimeKeySnapshot,
    AgentAuthRejection,
> {
    let agent_id = arkret_identifiers::DidCoreId::new(agent_id.to_owned())
        .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    use arkret_deployment_contracts::agent_runtime_key::{
        AGENT_RUNTIME_KEY_PATH, AgentRuntimeKeyRequest, AgentRuntimeKeySnapshot,
    };
    let station = arkret_config
        .owning_station()
        .ok_or(AgentAuthRejection::PolicyUnavailable)?;
    let station_id = crate::services::station_trust::effective_audience_shared(station)
        .ok_or(AgentAuthRejection::PolicyUnavailable)?;
    let authority = arkret_config
        .runtime_owning_station_identity
        .get()
        .filter(|identity| identity.station_id == station_id)
        .ok_or(AgentAuthRejection::PolicyUnavailable)?;
    let channel = crate::services::peer_protocol_client::InternalAuthorityChannel::new(
        &station.endpoint,
        http_client,
        station.internal_authority_shared_secret(),
        station_id.clone(),
    )
    .map_err(|_| AgentAuthRejection::PolicyUnavailable)?;
    let request = AgentRuntimeKeyRequest {
        agent_account_id: arkret_wire::AccountId::new(agent_id, station_id),
        account_authority_id: authority.station_id,
        authorization_event_id: Some(authorization.clone()),
    };
    let view: AgentRuntimeKeySnapshot = channel
        .post_private_json(
            "private_agent_runtime_key",
            AGENT_RUNTIME_KEY_PATH,
            &request,
            None,
        )
        .await
        .map_err(|error| match error {
            crate::services::peer_protocol_client::PeerProtocolClientError::Status {
                status: 429,
                ..
            } => AgentAuthRejection::AuthorityRateLimited,
            crate::services::peer_protocol_client::PeerProtocolClientError::Status {
                status: 404,
                ..
            } => AgentAuthRejection::ProofInvalid,
            crate::services::peer_protocol_client::PeerProtocolClientError::Status {
                status: 403,
                problem: Some(problem),
            } if problem.code() == arkret_wire::ErrorCode::CAPABILITY_DENIED
                && problem
                    .extensions
                    .get("reason_code")
                    .and_then(Value::as_str)
                    == Some(arkret_wire::ReasonCode::ACCOUNTABILITY_GRANT_MISSING) =>
            {
                AgentAuthRejection::AccountabilityGrantMissing
            }
            _ => AgentAuthRejection::PolicyUnavailable,
        })?;
    view.validate_for_request(Some(authorization))
        .map_err(|_| AgentAuthRejection::PolicyUnavailable)?;
    if view.agent_account_id != request.agent_account_id
        || view.controller_account_id == view.agent_account_id
        || view.verified_birth.provision_event_ref == view.verified_birth.genesis_event_ref
        || view.principal_control_realm_id
            != arkret_wire::RealmId::from_event_id(&view.verified_birth.genesis_event_ref)
        || view.controller_account_id.station_id != view.agent_account_id.station_id
    {
        return Err(AgentAuthRejection::PolicyUnavailable);
    }
    Ok(view)
}

#[cfg(test)]
pub(crate) fn test_runtime_key_snapshot(status: &str, station: &str) -> serde_json::Value {
    use arkret_deployment_contracts::agent_runtime_key::{
        AgentBirthAnchors, AgentRuntimeKeySnapshot, RuntimeKeyEvaluation, RuntimeKeyStatus,
    };
    use arkret_models_collaboration::agent_operations::AgentLifecycleState;
    let agent_id = arkret_identifiers::DidCoreId::new("ak:did_core:web:agent.example").unwrap();
    let controller_id =
        arkret_identifiers::DidCoreId::new("ak:did_core:web:controller.example").unwrap();
    let station_id = arkret_identifiers::DidCoreId::new(station).unwrap();
    let genesis_event_ref =
        arkret_identifiers::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [12; 32]);
    let realm_id = arkret_wire::RealmId::from_event_id(&genesis_event_ref);
    let control_commit_id = arkret_identifiers::StreamCommitId::from_digest([42; 32]);
    let auth_event_ref =
        arkret_identifiers::EventId::new("ak:event:AQilOsNi6WF7kBMfOVLw4LjFp75pXSq5WJ0WMmJw3kgK")
            .unwrap();
    let sample_hash = |seed: u8| {
        arkret_wire::Hash::new(arkret_canonical::canonical_sha256(&seed).unwrap()).unwrap()
    };
    let lifecycle: AgentLifecycleState = serde_json::from_value(serde_json::json!(status)).unwrap();
    serde_json::to_value(AgentRuntimeKeySnapshot {
        agent_account_id: arkret_wire::AccountId::new(agent_id, station_id.clone()),
        controller_account_id: arkret_wire::AccountId::new(controller_id, station_id),
        principal_control_realm_id: realm_id,
        control_commit_id,
        lifecycle,
        current_key_authorization: None,
        current_signer_evidence: None,
        current_effective_expires_at: None,
        evaluated_authorization: Some(RuntimeKeyEvaluation {
            authorization_event_id: auth_event_ref,
            status: RuntimeKeyStatus::Unknown,
            verification_method: None,
            public_key: None,
            accepted_at: None,
            effective_expires_at: None,
        }),
        verified_birth: AgentBirthAnchors {
            provision_event_ref: arkret_identifiers::EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [11; 32],
            ),
            genesis_event_ref,
            requested_scope_digest: sample_hash(13),
        },
    })
    .unwrap()
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod participation_overlay_tests;
