//! AKP-0008 §4.6 agent runtime authentication (`agent_key_proof` branch of
//! `ak.gate.account.command.issue_session_grant.v1`).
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

/// Replay grace window appended to the proof `expires_at` (AKP-0008 §4.6:
/// "at least covers the proof expiry plus a replay grace window"). A consumed
/// challenge stays in the replay table until `proof.expires_at + this` so a
/// replay landing right after expiry is still rejected.
const AGENT_PROOF_REPLAY_GRACE: chrono::Duration = chrono::Duration::minutes(5);
const AGENT_REFRESH_PROOF_MAX_WINDOW: chrono::Duration = chrono::Duration::minutes(5);
/// Rebuild the SDK refresh-intent digest from already-typed coordinates.
///
/// The inputs stay in their protocol types the whole way: the SDK signature is
/// `(&DidCoreId, &EventId, &DidCoreId, &DidUrl)`, so a caller that hands over a
/// DID URL where a `did_core_id` belongs is a compile error rather than a
/// runtime `ProofInvalid`.
fn agent_session_refresh_request_digest(
    prior_session_grant: &arkret_identifiers::SessionGrantSecret,
    principal_id: &DidCoreId,
    authorization_ref: &arkret_identifiers::EventId,
    audience: &DidCoreId,
    verification_method: &arkret_wire::DidUrl,
) -> Result<arkret_identifiers::Hash, AgentAuthRejection> {
    arkret_models_collaboration::session_grant_bodies::agent_session_refresh_request_digest(
        prior_session_grant,
        principal_id,
        authorization_ref,
        audience,
        verification_method,
    )
    .map_err(|_| AgentAuthRejection::ProofInvalid)
}

/// Spec ceiling on the default agent session TTL (AKP-0008 §4.6 / key-management
/// §3.6.1: default SHOULD be ≤ 15 minutes). coauth caps the agent branch to
/// this regardless of the (human-oriented) `arkret.session_grant_ttl`.
pub const AGENT_SESSION_MAX_TTL: chrono::Duration = chrono::Duration::minutes(15);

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
    let outcome: arkret_models_collaboration::governance::agent_participation::AgentParticipationResponseBody = channel
        .post_private_json("private_agent_participation_read", "/_coland/account-authority/agent-participation/read", &accounts, None)
        .await.map_err(|_| AgentAuthRejection::PolicyUnavailable)?;
    let mut scopes = BTreeSet::new();
    if &outcome.agent_id != agent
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
        arkret_models_collaboration::governance::agent_participation::AgentParticipationView,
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
    pub ttl: chrono::Duration,
}

/// Validate the runtime-key proof used to rotate an existing Agent session.
/// Unlike initial issuance, refresh preserves the already-materialized scope
/// and therefore authenticates the current authorization rather than accepting
/// a new scope request.
pub async fn validate_agent_session_refresh_proof<R>(
    repo: &mut R,
    rng: &mut (dyn rand_core::RngCore + Send),
    clock: &dyn coauth_data::Clock,
    authoritative_agent: &arkret_models_collaboration::agent_operations::AgentView,
    encrypter: &coauth_keyring::Encrypter,
    arkret_config: &ArkretConfig,
    prior_claims: &arkret_models_identity::SessionGrantMetadata,
    prior_session_grant: &arkret_identifiers::SessionGrantSecret,
    request: &arkret_models_collaboration::session_grant_bodies::AgentSessionGrantRefreshRequestBody,
    proof: &arkret_models_collaboration::session_grant_bodies::AgentSessionRefreshProof,
) -> Result<coauth_data::agent_key::AgentKeyAuthorization, AgentSessionProofError>
where
    R: RepositoryAccess + ?Sized,
{
    use arkret_signatures::proof::{PublicKeyMaterial, verify_detached_ed25519_signature};

    let request_digest = &proof.request_canonical_digest;
    let proof_audience = &proof.audience_id;
    let issued_at = proof.issued_at;
    let expires_at = proof.expires_at;
    let signature = Some(proof.signature.trim())
        .filter(|value| !value.is_empty())
        .ok_or(AgentAuthRejection::ProofInvalid)?;
    let verification_method = &proof.verification_method;
    let now = clock.now();
    if expires_at <= issued_at
        || expires_at - issued_at > AGENT_REFRESH_PROOF_MAX_WINDOW
        || issued_at > now + chrono::Duration::seconds(30)
        || now >= expires_at
    {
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
        } if &request.principal_id == agent_id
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
    let authorization = resolve_retained_agent_pairing(
        repo,
        authoritative_agent,
        authorization_ref,
        prior_claims.account_id.principal_id.as_str(),
        verification_method.as_str(),
    )
    .await?;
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

    let expected_digest = agent_session_refresh_request_digest(
        prior_session_grant,
        &request.principal_id,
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
    let public_key = runtime_public_key_material_from_spec(
        &authorization.public_key,
        verification_method.as_str(),
    )?;
    if !verify_detached_ed25519_signature(
        &PublicKeyMaterial::Ed25519Multibase { value: public_key },
        &message,
        signature,
    ) {
        return Err(AgentAuthRejection::ProofInvalid.into());
    }

    let won = repo
        .agent_key_authorization()
        .consume_proof_challenge(
            rng,
            clock,
            NewAgentSessionProofReplay {
                agent_id: prior_claims.account_id.principal_id.to_string(),
                authorization_ref: authorization_ref.to_owned(),
                verification_method: verification_method.to_string(),
                challenge: request_digest.to_string(),
                request_canonical_digest: request_digest.to_string(),
                audience_id: proof_audience.to_string(),
                proof_expires_at: expires_at,
                prune_after: expires_at + AGENT_PROOF_REPLAY_GRACE,
            },
        )
        .await
        .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    if !won {
        return Err(AgentAuthRejection::ProofInvalid.into());
    }
    Ok(authorization)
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
        Vec<arkret_models_collaboration::governance::agent_participation::AgentParticipationView>,
}

/// Validate an `agent_key_proof` session-grant request. On success returns the
/// resolved scope material the caller mints the session from.
///
/// `repo` is borrowed for the active-key lookup + replay consumption;
/// `controller_status` reports whether the accountable controller is
/// deactivated/suspended (resolved by the caller from the local user record or
/// coland introspection) so a deactivated controller fails closed.
pub(super) fn reject_additional_session_disclosure(
    disclosure: Option<&arkret_models_collaboration::agent_scope::AgentRequestedScopeDisclosure>,
) -> Result<(), AgentAuthRejection> {
    if disclosure.is_some() {
        // This issuance consumes a qualified delegated Station fact. A new
        // verifier-bound presentation would need its own once-only controller
        // challenge/verification flow; it is never silently ignored/reused.
        return Err(AgentAuthRejection::AgentRequestedScopeCommitmentInvalid);
    }
    Ok(())
}

pub(crate) async fn authenticate_agent_issue_proof(
    repo: &mut coauth_data::BoxRepository,
    clock: &dyn coauth_data::Clock,
    url_builder: &coauth_data::UrlBuilder,
    arkret_config: &ArkretConfig,
    encrypter: &coauth_keyring::Encrypter,
    authoritative_agent: &arkret_models_collaboration::agent_operations::AgentView,
    body: &arkret_models_collaboration::session_grants::AgentSessionGrantRequestBody,
) -> Result<(coauth_data::agent_key::AgentKeyAuthorization, String), AgentAuthRejection> {
    reject_additional_session_disclosure(body.requested_scope_disclosure.as_ref())?;
    let now = clock.now();
    let proof = &body.proof;

    let agent_id = body.principal_id.as_str();

    // `proof.verification_method` MUST be present and its DID part MUST equal
    // the agent principal (AUTH-1, fail closed before crypto).
    let verification_method = proof.verification_method.as_str();
    if let Err(error) = enforce_verification_method_binding(verification_method, agent_id) {
        tracing::warn!(
            agent_id,
            verification_method,
            "agent_key_proof rejected: verification method principal mismatch"
        );
        return Err(error);
    }
    // expiry / audience.
    let expires_at = proof.expires_at;
    if proof.validate_at(now).is_err() {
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

    // The key MUST be authorized by an accepted, unrevoked (and unexpired,
    // when it declares an `expires_at`)
    // `ak.agent.key.authorize`. Resolve it by the request's
    // `agent_key_authorization_ref` (the content-bound authorize Event id).
    let authorization_ref = body.agent_key_authorization_ref.as_str();
    let authorization = resolve_retained_agent_pairing(
        repo,
        authoritative_agent,
        authorization_ref,
        agent_id,
        verification_method,
    )
    .await?;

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
    // Verify the SDK-owned closed proof transcript directly. Reconstructing a
    // parallel shape here previously omitted `proof_kind`, so conforming
    // clients and this verifier signed different canonical bytes.
    let signed_bytes = proof
        .canonical_signing_bytes()
        .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    let verification_public_key =
        runtime_public_key_material_from_spec(&authorization.public_key, verification_method)?;
    if let Err(error) =
        verify_proof_signature_bytes(&verification_public_key, &signed_bytes, &proof.signature)
    {
        tracing::warn!(
            agent_id,
            verification_method,
            authorization_ref,
            request_canonical_digest = %proof.request_canonical_digest,
            "agent_key_proof rejected: detached runtime signature mismatch"
        );
        return Err(error);
    }
    tracing::debug!(
        agent_id,
        verification_method,
        authorization_ref,
        "agent_key_proof debug: detached runtime signature accepted"
    );

    Ok((authorization, agent_key_scope))
}

pub async fn validate_agent_session_proof(
    repo: &mut coauth_data::BoxRepository,
    rng: &mut (dyn rand_core::RngCore + Send),
    clock: &dyn coauth_data::Clock,
    url_builder: &coauth_data::UrlBuilder,
    arkret_config: &ArkretConfig,
    encrypter: &coauth_keyring::Encrypter,
    authoritative_agent: &arkret_models_collaboration::agent_operations::AgentView,
    body: &arkret_models_collaboration::session_grants::AgentSessionGrantRequestBody,
    reservation: &coauth_data::SessionGrantOperation,
    http_client: &reqwest::Client,
) -> Result<AgentSessionAuthorization, AgentSessionProofError> {
    let (authorization, agent_key_scope) = authenticate_agent_issue_proof(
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
    let expires_at = proof.expires_at;
    let agent_id = body.principal_id.as_str();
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
            .agent_key_authorization()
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
        agent_id: body.principal_id.clone(),
        controller_principal_id,
        granted_scope: effective_scope.granted_scope,
        scope_details,
        ttl,
    })
}

fn canonical_session_grant_request_digest_without_signature(
    body: &arkret_models_collaboration::session_grants::AgentSessionGrantRequestBody,
) -> Result<String, AgentAuthRejection> {
    body.canonical_request_digest()
        .map(|digest| digest.to_string())
        .map_err(|_| AgentAuthRejection::ProofInvalid)
}

/// Classify the original pairing's delivery before using its private custody.
fn require_retained_pairing_delivery(
    state: &coauth_data::accountability::AccountabilityGrantFanoutState,
    revoked: bool,
    quarantined: bool,
) -> Result<(), AgentAuthRejection> {
    if revoked || quarantined {
        return Err(AgentAuthRejection::ProofInvalid);
    }
    if *state != coauth_data::accountability::AccountabilityGrantFanoutState::Delivered {
        // Station activation can precede the issuer's durable reconciliation.
        // This known original intent remains unavailable until delivery; it is
        // neither a bad holder signature nor usable authorization custody.
        return Err(AgentAuthRejection::PolicyUnavailable);
    }
    Ok(())
}

/// Resolve immutable qualified pairing custody for the exact current source.
/// A replacement remains an accepted Station Event, never a fabricated row or
/// a second pairing request in this issuer ledger.
pub(crate) async fn resolve_retained_agent_pairing<R>(
    repo: &mut R,
    view: &arkret_models_collaboration::agent_operations::AgentView,
    authorization_ref: &str,
    agent_id: &str,
    method: &str,
) -> Result<coauth_data::agent_key::AgentKeyAuthorization, AgentAuthRejection>
where
    R: RepositoryAccess + ?Sized,
{
    let state = view
        .key_state
        .as_ref()
        .ok_or(AgentAuthRejection::ProofInvalid)?;
    state
        .validate_signer_evidence_delivery()
        .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    let event = state
        .current_key_authorization
        .as_ref()
        .and_then(|source| source.reducer_input())
        .ok_or(AgentAuthRejection::ProofInvalid)?;
    let payload =
        arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload::try_from(
            event,
        )
        .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    if event.event_id.as_str() != authorization_ref
        || payload.agent_id.as_str() != agent_id
        || payload.verification_method.as_str() != method
    {
        return Err(AgentAuthRejection::ProofInvalid);
    }
    if let Some(row) = repo
        .agent_key_authorization()
        .lookup_by_event_id(authorization_ref)
        .await
        .map_err(|_| AgentAuthRejection::ProofInvalid)?
    {
        require_retained_pairing_delivery(
            &row.coland_fanout_state,
            row.revoked_at.is_some(),
            row.quarantined_at.is_some(),
        )?;
        return Ok(row);
    }
    let public_key =
        serde_json::to_value(&payload.public_key).map_err(|_| AgentAuthRejection::ProofInvalid)?;
    let candidates = repo
        .agent_key_authorization()
        .list_active_for_agent(agent_id)
        .await
        .map_err(|_| AgentAuthRejection::ProofInvalid)?
        .into_iter()
        .filter(|row| {
            row.verification_method == method
                && row.key_id == payload.key_id.as_str()
                && row.public_key == public_key
                && row.accountable_principal_id == payload.accountable_principal_id
                && row.quarantined_at.is_none()
        })
        .collect::<Vec<_>>();
    let awaiting_delivery = candidates.iter().any(|row| {
        row.coland_fanout_state
            != coauth_data::accountability::AccountabilityGrantFanoutState::Delivered
    });
    let mut delivered = candidates.into_iter().filter(|row| {
        row.coland_fanout_state
            == coauth_data::accountability::AccountabilityGrantFanoutState::Delivered
    });
    let row = delivered.next().ok_or(if awaiting_delivery {
        AgentAuthRejection::PolicyUnavailable
    } else {
        AgentAuthRejection::ProofInvalid
    })?;
    if delivered.next().is_some() {
        return Err(AgentAuthRejection::ProofInvalid);
    }
    Ok(row)
}

fn validate_current_agent_key_binding(
    retained: &coauth_data::agent_key::AgentKeyAuthorization,
    view: &arkret_models_collaboration::agent_operations::AgentView,
    now: chrono::DateTime<chrono::Utc>,
    agent_id: &str,
    method: &str,
    audience: &str,
) -> Result<(), AgentAuthRejection> {
    if retained.quarantined_at.is_some()
        || retained.revoked_at.is_some()
        || retained.coland_fanout_state
            != coauth_data::accountability::AccountabilityGrantFanoutState::Delivered
    {
        return Err(AgentAuthRejection::ProofInvalid);
    }
    let state = view
        .key_state
        .as_ref()
        .ok_or(AgentAuthRejection::ProofInvalid)?;
    state
        .validate_signer_evidence_delivery()
        .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    let event = state
        .current_key_authorization
        .as_ref()
        .and_then(|source| source.reducer_input())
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
    if payload.agent_id.as_str() != agent_id || payload.verification_method.as_str() != method {
        return Err(AgentAuthRejection::VerificationMethodPrincipalMismatch);
    }
    if payload.issued_at > now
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
    authorization: &coauth_data::agent_key::AgentKeyAuthorization,
    now: chrono::DateTime<chrono::Utc>,
    agent_id: &str,
    verification_method: &str,
    audience: &str,
) -> Result<(), AgentAuthRejection> {
    if authorization.quarantined_at.is_some() {
        return Err(AgentAuthRejection::ProofInvalid);
    }
    if authorization.coland_fanout_state
        != coauth_data::accountability::AccountabilityGrantFanoutState::Delivered
    {
        return Err(AgentAuthRejection::ProofInvalid);
    }
    if authorization.revoked_at.is_some() {
        return Err(AgentAuthRejection::AgentDeactivated);
    }
    // `expires_at` is optional: absent means the authorization never expires
    // by time and stays valid until revoked (key-management §3.6.1). An
    // elapsed declared expiry is a dedicated rejection so the runtime can
    // tell "prompt the controller to re-authorize" apart from a proof
    // construction failure (`proof_invalid`).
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
    authorization: &coauth_data::agent_key::AgentKeyAuthorization,
    view: &arkret_models_collaboration::agent_operations::AgentView,
    session_scope: &[String],
    encrypter: &coauth_keyring::Encrypter,
    arkret_config: &ArkretConfig,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<String, AgentAuthRejection> {
    let key_state = view
        .key_state
        .as_ref()
        .ok_or(AgentAuthRejection::PolicyUnavailable)?;
    key_state
        .validate_signer_evidence_delivery()
        .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    let current_event = key_state
        .current_key_authorization
        .as_ref()
        .and_then(|source| source.reducer_input())
        .ok_or(AgentAuthRejection::ProofInvalid)?;
    let current_payload =
        arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload::try_from(
            current_event,
        )
        .map_err(|_| AgentAuthRejection::ProofInvalid)?;

    // The original verifier presentation stays inside the authenticated
    // delegate's intent. AEAD retains the exact request and its actual Station
    // result; it never becomes a new issuer-verifier presentation.
    let custody = coauth_data::agent_key::AgentKeyPairCustody::open(
        &authorization.coland_fanout_payload,
        encrypter,
    )
    .map_err(|_| AgentAuthRejection::AgentRequestedScopeCommitmentInvalid)?;
    let station = arkret_config
        .owning_station()
        .ok_or(AgentAuthRejection::PolicyUnavailable)?;
    custody
        .validate_for(
            authorization,
            &crate::services::station_trust::owning_station_id_for(arkret_config),
            &station.name,
        )
        .map_err(|_| AgentAuthRejection::AgentRequestedScopeCommitmentInvalid)?;
    if custody.station_outcome.as_ref().is_none_or(|outcome|
        outcome.activation_state != arkret_models_collaboration::agent_operations::AgentKeyPairActivationState::Active) {
        return Err(AgentAuthRejection::ProofInvalid);
    }
    // This whole KeyState is fetched over the configured authenticated Station
    // operation. Its current signer evidence carries that Station's current
    // authority_commit_id; KeyState exposes no independent current Commit id.
    // Coauth binds the original intent/PCR/controller and exact delivered
    // evidence, rather than claiming to re-verify a Commit or making resolved_at
    // into acceptance qualification. A later current cut need not equal the
    // original pairing Commit.
    key_state
        .validate_signer_evidence_delivery()
        .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    let evidence = &key_state
        .current_signer_evidence
        .as_ref()
        .ok_or(AgentAuthRejection::ProofInvalid)?
        .authenticated_signer_evidence;
    let paired_request = &custody.request;
    let controller_account_id = paired_request
        .authorize_event
        .event
        .executed_by
        .as_ref()
        .and_then(arkret_wire::ActorId::as_account_id)
        .ok_or(AgentAuthRejection::AgentRequestedScopeCommitmentInvalid)?;
    if view.agent.agent_id.as_str() != authorization.agent_id
        || key_state.agent_id.as_str() != authorization.agent_id
        || &key_state.controller_account_id != controller_account_id
        || paired_request.authorize_event.event.realm_id != key_state.principal_control_realm_id
        || paired_request
            .authorize_event
            .event
            .authorization_ref
            .as_deref()
            != Some(key_state.controller_authorization_ref.as_str())
        || controller_account_id.principal_id.as_str()
            != authorization.accountable_principal_id.as_str()
        || !key_state.active_authorizations.iter().any(|active| {
            active.authorized_event_ref == current_event.event_id
                && active.verification_method.as_str() == authorization.verification_method
        })
    {
        return Err(AgentAuthRejection::ProofInvalid);
    }

    let disclosure = &paired_request.requested_scope_disclosure;
    disclosure
        .validate()
        .map_err(|_| AgentAuthRejection::AgentRequestedScopeCommitmentInvalid)?;
    let authorized_key =
        arkret_models_identity::agent_signer_evidence::AgentAuthorizedSigningKey::from_event(
            current_event,
        )
        .map_err(|_| AgentAuthRejection::AgentRequestedScopeCommitmentInvalid)?;
    if authorized_key.agent_id.as_str() != authorization.agent_id
        || authorized_key.verification_method.as_str() != authorization.verification_method
        || paired_request.authorize_event.event.event_id.as_str()
            != authorization.authorized_event_id
        || disclosure.agent_id.as_str() != authorization.agent_id
        || disclosure.controller_principal_id.as_str()
            != authorization.accountable_principal_id.as_str()
        || disclosure.requested_scope != key_state.requested_scope
    {
        return Err(AgentAuthRejection::AgentRequestedScopeCommitmentInvalid);
    }

    let retained_scope_digest =
        arkret_models_collaboration::agent_scope::agent_requested_scope_digest(
            &disclosure.agent_id,
            &disclosure.controller_principal_id,
            &disclosure.requested_scope,
        )
        .map_err(|_| AgentAuthRejection::AgentRequestedScopeCommitmentInvalid)?;
    let current_scope_digest =
        arkret_models_collaboration::agent_scope::agent_requested_scope_digest(
            &key_state.agent_id,
            &key_state.controller_account_id.principal_id,
            &key_state.requested_scope,
        )
        .map_err(|_| AgentAuthRejection::AgentRequestedScopeCommitmentInvalid)?;
    if retained_scope_digest != current_scope_digest {
        return Err(AgentAuthRejection::AgentRequestedScopeCommitmentInvalid);
    }
    let jwk = evidence.public_key_jwk.as_map();
    if evidence.signer_kind != arkret_models_identity::authenticated_signer_resolution_evidence::AuthenticatedSignerKind::Agent
        || evidence.subject_id.as_str() != authorization.agent_id
        || evidence.verification_method.as_str() != authorization.verification_method
        || evidence.resolved_at > now
        || jwk.get("kty").and_then(Value::as_str) != Some("OKP")
        || jwk.get("crv").and_then(Value::as_str) != Some("Ed25519")
        || jwk.get("x").and_then(Value::as_str) != Some(authorized_key.public_key.key.as_str())
        || key_state.authorized_event_ref.as_ref() != Some(&current_event.event_id)
        || key_state.authorized_verification_method.as_ref().is_none_or(|r| r.as_str() != authorization.verification_method)
        || key_state.authorized_public_key_digest.as_ref() != Some(&authorized_key.public_key_digest)
    { return Err(AgentAuthRejection::ProofInvalid); }
    let scope_bytes = encrypter
        .decrypt_string(&authorization.agent_key_scope)
        .map_err(|_| AgentAuthRejection::AgentRequestedScopeCommitmentInvalid)?;
    let scope: arkret_models_collaboration::events_payloads::agent::AgentKeyScope =
        serde_json::from_slice(&scope_bytes)
            .map_err(|_| AgentAuthRejection::AgentRequestedScopeCommitmentInvalid)?;
    let payload =
        arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload::try_from(
            &paired_request.authorize_event.event,
        )
        .map_err(|_| AgentAuthRejection::AgentRequestedScopeCommitmentInvalid)?;
    if scope != payload.agent_key_scope {
        return Err(AgentAuthRejection::ProofInvalid);
    }
    // The original disclosure remains qualified private custody, while the
    // current accepted Event alone determines this key's renewed ceiling.
    let scope = current_payload.agent_key_scope;
    if !arkret_models_collaboration::agent_scope::agent_key_scope_within_provision(
        &key_state.requested_scope,
        &scope,
    ) {
        return Err(AgentAuthRejection::AgentRequestedScopeCommitmentInvalid);
    }
    let scope_json = serde_json::to_string(&scope).map_err(|_| AgentAuthRejection::ProofInvalid)?;
    let key_actions = parse_agent_key_scope_actions(&scope_json)?
        .into_iter()
        .collect::<Vec<_>>();
    validate_agent_runtime_session_scope_layers(
        &key_state.requested_scope.actions,
        &key_actions,
        session_scope,
    )?;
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
    provision_scope: &[String],
    key_scope: &[String],
) -> Result<(), AgentAuthRejection> {
    use arkret_schema::agent_runtime_scope::AgentRuntimeScopeLayer;

    validate_registered_agent_scope_actions(provision_scope, AgentRuntimeScopeLayer::Provision)?;
    let provision_deficiency =
        arkret_schema::agent_runtime_scope::assess_agent_runtime_provision_scope(provision_scope)
            .map_err(|_| AgentAuthRejection::AgentProvisionScopeMigrationRequired)?;
    if let Some(value) = provision_deficiency {
        return Err(super::error_matrix::agent_runtime_scope_rejection(
            value.layer,
        ));
    }
    validate_registered_agent_scope_actions(key_scope, AgentRuntimeScopeLayer::KeyAuthorization)?;
    let deficiency = arkret_schema::agent_runtime_scope::assess_agent_runtime_key_scopes(
        provision_scope,
        key_scope,
    )
    .map_err(|_| AgentAuthRejection::AgentProvisionScopeMigrationRequired)?;
    deficiency.map_or(Ok(()), |value| {
        Err(super::error_matrix::agent_runtime_scope_rejection(
            value.layer,
        ))
    })
}

fn validate_agent_runtime_session_scope_layers(
    provision_scope: &[String],
    key_scope: &[String],
    session_scope: &[String],
) -> Result<(), AgentAuthRejection> {
    use arkret_schema::agent_runtime_scope::AgentRuntimeScopeLayer;

    validate_agent_runtime_key_scope_layers(provision_scope, key_scope)?;
    validate_registered_agent_scope_actions(session_scope, AgentRuntimeScopeLayer::Session)?;
    let deficiency = arkret_schema::agent_runtime_scope::assess_agent_runtime_scopes(
        provision_scope,
        key_scope,
        session_scope,
    )
    .map_err(|_| AgentAuthRejection::AgentProvisionScopeMigrationRequired)?;
    deficiency.map_or(Ok(()), |value| {
        Err(super::error_matrix::agent_runtime_scope_rejection(
            value.layer,
        ))
    })
}

#[derive(Debug, Clone, Default)]
struct AgentSessionCapabilityScope {
    actions: BTreeSet<String>,
    realm_ids: Option<BTreeSet<String>>,
    strand_ids: Option<BTreeSet<String>>,
    allowed_tracks: Option<BTreeSet<String>>,
    allowed_data_labels: Option<BTreeSet<String>>,
    allowed_endpoints: Option<BTreeSet<String>>,
    grant_refs: BTreeSet<String>,
}

#[derive(Debug, Clone, Default)]
struct AgentSessionRealmPolicy {
    actions: Option<BTreeSet<String>>,
    realm_ids: Option<BTreeSet<String>>,
    strand_ids: Option<BTreeSet<String>>,
    allowed_tracks: Option<BTreeSet<String>>,
    allowed_data_labels: Option<BTreeSet<String>>,
    allowed_endpoints: Option<BTreeSet<String>>,
    policy_refs: BTreeSet<String>,
}

impl AgentSessionRealmPolicy {
    fn from_policy_data(data: &Value) -> Option<Self> {
        let mut policy = Self::default();
        let mut found_projection = false;
        visit_agent_scope_projection_objects(data, &mut |projection| {
            if merge_policy_projection(projection, &mut policy) {
                found_projection = true;
            }
        });
        if found_projection { Some(policy) } else { None }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EffectiveAgentSessionScope {
    granted_scope: Vec<String>,
    realm_ids: Vec<String>,
    strand_ids: Vec<String>,
    allowed_tracks: Vec<String>,
    allowed_data_labels: Vec<String>,
    allowed_endpoints: Vec<String>,
    capability_grant_refs: Vec<String>,
    policy_refs: Vec<String>,
}

fn materialize_agent_session_constraints(
    scope: &EffectiveAgentSessionScope,
) -> Result<Value, AgentAuthRejection> {
    let mut constraints = serde_json::json!({
        "allowed_tracks": scope.allowed_tracks,
        "allowed_data_labels": scope.allowed_data_labels,
        "allowed_endpoints": scope.allowed_endpoints,
    });
    if !scope.strand_ids.is_empty() {
        constraints["allowed_strand_ids"] = serde_json::to_value(&scope.strand_ids)
            .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    }
    Ok(constraints)
}

fn materialize_agent_scope_details(
    controller_principal_id: &str,
    authorization_ref: &str,
    effective_scope: &EffectiveAgentSessionScope,
    participations: &[arkret_models_collaboration::governance::agent_participation::AgentParticipationView],
) -> Result<serde_json::Map<String, Value>, AgentAuthRejection> {
    let constraints = materialize_agent_session_constraints(effective_scope)?;

    let mut scope_details = serde_json::Map::from_iter([
        (
            "controller_principal_id".to_owned(),
            serde_json::json!(controller_principal_id),
        ),
        // Issuing key authorization, retained so introspection can fail the
        // grant closed at use time once the key is revoked (pause /
        // deactivate / superseded_by_repairing) instead of letting the token
        // live out its natural TTL (key-management §3.6.1).
        (
            "agent_key_authorization_ref".to_owned(),
            serde_json::json!(authorization_ref),
        ),
        (
            "realm_ids".to_owned(),
            serde_json::json!(&effective_scope.realm_ids),
        ),
        (
            "strand_ids".to_owned(),
            serde_json::json!(&effective_scope.strand_ids),
        ),
        (
            "resources".to_owned(),
            serde_json::json!({
                "realm_ids": &effective_scope.realm_ids,
                "strand_ids": &effective_scope.strand_ids,
            }),
        ),
        ("constraints".to_owned(), constraints),
        (
            "capability_grant_refs".to_owned(),
            serde_json::json!(&effective_scope.capability_grant_refs),
        ),
        (
            "policy_refs".to_owned(),
            serde_json::json!(&effective_scope.policy_refs),
        ),
    ]);
    if !participations.is_empty() {
        scope_details.insert(
            "participations".to_owned(),
            serde_json::to_value(participations).map_err(|_| AgentAuthRejection::ProofInvalid)?,
        );
    }

    Ok(scope_details)
}

/// The owning Station supplies source qualification; local provider policy
/// storage is never a replica of Realm membership, grants or governance.
async fn station_content_authority(
    http: &reqwest::Client,
    config: &ArkretConfig,
    view: &arkret_models_collaboration::agent_operations::AgentView,
    requested_scope: &[String],
    resource_scope: arkret_models_collaboration::session_grants::RequestedAgentSessionGrantScope,
    intent_digest: arkret_identifiers::Hash,
    approval_evidence_refs: &[arkret_identifiers::EventId],
    issuance_budget: Option<AgentIssuanceBudget>,
) -> Result<
    (
        arkret_deployment_contracts::agent_session_authority::AgentSessionAuthorityRequest,
        arkret_deployment_contracts::agent_session_authority::AgentSessionAuthorityView,
    ),
    AgentAuthRejection,
> {
    use arkret_deployment_contracts::agent_session_authority::{
        AGENT_SESSION_AUTHORITY_PATH, AgentSessionAuthorityRequest, AgentSessionAuthorityView,
    };

    use crate::services::peer_protocol_client::InternalAuthorityChannel;
    let source = view
        .key_state
        .as_ref()
        .and_then(|state| state.current_key_authorization.as_ref())
        .and_then(|source| source.reducer_input())
        .ok_or(AgentAuthRejection::ProofInvalid)?;
    let payload =
        arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload::try_from(
            source,
        )
        .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    let agent = source
        .actor_id
        .as_account_id()
        .ok_or(AgentAuthRejection::ProofInvalid)?;
    let controller = source
        .executed_by
        .as_ref()
        .and_then(arkret_wire::ActorId::as_account_id)
        .ok_or(AgentAuthRejection::ProofInvalid)?;
    let request = AgentSessionAuthorityRequest {
        agent_account_id: agent.clone(),
        controller_account_id: controller.clone(),
        agent_key_authorization_ref: source.event_id.clone(),
        verification_method: payload.verification_method,
        intent_digest,
        issuance_budget,
        requested_scope: requested_scope.to_vec(),
        resource_scope,
        approval_evidence_refs: approval_evidence_refs.to_vec(),
    };
    let station = config
        .owning_station()
        .ok_or(AgentAuthRejection::PolicyUnavailable)?;
    let station_id = crate::services::station_trust::effective_audience_shared(station)
        .ok_or(AgentAuthRejection::PolicyUnavailable)?;
    if station_id != agent.station_id || station_id != controller.station_id {
        return Err(AgentAuthRejection::PolicyUnavailable);
    }
    let channel = InternalAuthorityChannel::new(
        &station.endpoint,
        http,
        station.internal_authority_shared_secret(),
        station_id,
    )
    .map_err(|_| AgentAuthRejection::PolicyUnavailable)?;
    let outcome: AgentSessionAuthorityView = channel
        .post_private_json(
            "private_agent_session_authority",
            AGENT_SESSION_AUTHORITY_PATH,
            &request,
            None,
        )
        .await
        .map_err(|error| {
            tracing::warn!(%error,"owning Station Agent content source read failed");
            AgentAuthRejection::PolicyUnavailable
        })?;
    Ok((request, outcome))
}

async fn station_content_scope(
    http: &reqwest::Client,
    config: &ArkretConfig,
    view: &arkret_models_collaboration::agent_operations::AgentView,
    requested_scope: &[String],
    resource_scope: arkret_models_collaboration::session_grants::RequestedAgentSessionGrantScope,
    intent_digest: arkret_identifiers::Hash,
    issuance_budget: Option<AgentIssuanceBudget>,
) -> Result<EffectiveAgentSessionScope, AgentAuthRejection> {
    let (request, outcome) = station_content_authority(
        http,
        config,
        view,
        requested_scope,
        resource_scope,
        intent_digest,
        &[],
        issuance_budget,
    )
    .await?;
    qualify_station_content_scope(outcome, &request)
}

fn qualify_station_content_scope(
    outcome: arkret_deployment_contracts::agent_session_authority::AgentSessionAuthorityView,
    request: &arkret_deployment_contracts::agent_session_authority::AgentSessionAuthorityRequest,
) -> Result<EffectiveAgentSessionScope, AgentAuthRejection> {
    let requested_scope = &request.requested_scope;
    if outcome.approval_required
        || !outcome.matches_request(request)
        || outcome
            .granted_scope
            .iter()
            .any(|action| !requested_scope.contains(action))
    {
        return Err(AgentAuthRejection::PolicyUnavailable);
    }
    if outcome.granted_scope.is_empty() {
        return Err(AgentAuthRejection::CapabilityDenied);
    }
    if outcome.granted_scope.iter().collect::<BTreeSet<_>>().len() != outcome.granted_scope.len() {
        return Err(AgentAuthRejection::PolicyUnavailable);
    }
    if outcome.strand_ids != request.resource_scope.strand_ids
        || outcome.realm_ids != request.resource_scope.realm_ids
        || outcome.allowed_tracks
            != request
                .resource_scope
                .track_names
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        || !outcome.allowed_data_labels.is_empty()
        || !outcome.allowed_endpoints.is_empty()
    {
        return Err(AgentAuthRejection::PolicyUnavailable);
    }
    Ok(EffectiveAgentSessionScope {
        granted_scope: outcome.granted_scope,
        realm_ids: outcome.realm_ids.iter().map(ToString::to_string).collect(),
        strand_ids: outcome.strand_ids.iter().map(ToString::to_string).collect(),
        allowed_tracks: outcome.allowed_tracks,
        allowed_data_labels: outcome.allowed_data_labels,
        allowed_endpoints: outcome.allowed_endpoints,
        capability_grant_refs: outcome
            .capability_grant_refs
            .iter()
            .map(ToString::to_string)
            .collect(),
        policy_refs: outcome.policy_refs,
    })
}

pub(crate) async fn revalidate_content_session_scope(
    http: &reqwest::Client,
    config: &ArkretConfig,
    view: &arkret_models_collaboration::agent_operations::AgentView,
    scopes: &[String],
    details: &serde_json::Map<String, Value>,
    intent_digest: arkret_identifiers::Hash,
    issuance_budget: Option<AgentIssuanceBudget>,
) -> Result<(), AgentAuthRejection> {
    let resources:arkret_models_collaboration::session_grants::RequestedAgentSessionGrantScope=
        serde_json::from_value(serde_json::json!({
            "realm_ids":details.get("realm_ids").ok_or(AgentAuthRejection::ProofInvalid)?,
            "strand_ids":details.get("strand_ids").ok_or(AgentAuthRejection::ProofInvalid)?,
            "track_names":details.get("constraints").and_then(|value|value.get("allowed_tracks")).ok_or(AgentAuthRejection::ProofInvalid)?,
        })).map_err(|_|AgentAuthRejection::ProofInvalid)?;
    if resources.realm_ids.is_empty() && resources.strand_ids.is_empty() {
        return if scopes
            .iter()
            .all(|scope| service_surface_scope_token(scope))
        {
            Ok(())
        } else {
            Err(AgentAuthRejection::CapabilityDenied)
        };
    }
    let current = station_content_scope(
        http,
        config,
        view,
        scopes,
        resources,
        intent_digest,
        issuance_budget,
    )
    .await?;
    if current.granted_scope.iter().collect::<BTreeSet<_>>()
        != scopes.iter().collect::<BTreeSet<_>>()
    {
        return Err(AgentAuthRejection::CapabilityDenied);
    }
    // Retain the predecessor's exact claims; current supply is only a gate.
    Ok(())
}

fn intersect_agent_session_scope(
    agent_key_scope: &str,
    requested_scope: &[String],
    scope_request: &AgentScopeRequestInput,
    capability_scope: &AgentSessionCapabilityScope,
    realm_policy: Option<&AgentSessionRealmPolicy>,
    policy_data: Option<&Value>,
    agent_id: &str,
) -> Result<EffectiveAgentSessionScope, AgentAuthRejection> {
    let key_scope =
        intersect_requested_scope_with_agent_key_scope(agent_key_scope, requested_scope)?;
    let mut denied_content_scope = false;
    let mut granted_scope = Vec::new();
    for token in key_scope {
        if service_surface_scope_token(&token) {
            granted_scope.push(token);
        } else if content_capability_scope_token(&token)? {
            if capability_scope.actions.contains(&token) {
                granted_scope.push(token);
            } else {
                denied_content_scope = true;
            }
        } else {
            return Err(AgentAuthRejection::ProofInvalid);
        }
    }
    if granted_scope.is_empty() {
        return if denied_content_scope {
            Err(AgentAuthRejection::CapabilityDenied)
        } else {
            Err(AgentAuthRejection::ProofInvalid)
        };
    }

    if let Some(policy) = realm_policy
        && let Some(policy_actions) = policy.actions.as_ref()
    {
        granted_scope.retain(|token| policy_actions.contains(token));
        if granted_scope.is_empty() {
            return Err(AgentAuthRejection::PolicyViolation);
        }
    }

    let content_resource_scoped = granted_scope
        .iter()
        .any(|token| !service_surface_scope_token(token) && realm_resource_scope_token(token));
    // Account-global agent service endpoints (for example the self event
    // stream) do not become Realm-scoped merely because their operation name
    // contains `events`. Content actions and explicit resource selectors must
    // still fail closed through the Realm capability/policy intersection.
    let resource_scoped =
        content_resource_scoped || scope_request_has_resource_selectors(scope_request);

    let (
        realm_ids,
        strand_ids,
        allowed_tracks,
        allowed_data_labels,
        allowed_endpoints,
        policy_refs,
    ) = if resource_scoped {
        let policy = realm_policy.ok_or(AgentAuthRejection::PolicyUnavailable)?;
        let (realm_ids, strand_ids, allowed_tracks, allowed_data_labels, allowed_endpoints) =
            if content_resource_scoped {
                let realm_ids = materialize_optional_selector(
                    &scope_request.realm_ids,
                    capability_scope.realm_ids.as_ref(),
                    policy.realm_ids.as_ref(),
                )?;
                let strand_ids = materialize_optional_selector(
                    &scope_request.strand_ids,
                    capability_scope.strand_ids.as_ref(),
                    policy.strand_ids.as_ref(),
                )?;
                if realm_ids.is_empty() && strand_ids.is_empty() {
                    return Err(missing_resource_selector_rejection(
                        capability_scope,
                        policy,
                    ));
                }
                (
                    realm_ids,
                    strand_ids,
                    materialize_optional_selector(
                        &scope_request.track_names,
                        capability_scope.allowed_tracks.as_ref(),
                        policy.allowed_tracks.as_ref(),
                    )?,
                    materialize_optional_constraint(
                        capability_scope.allowed_data_labels.as_ref(),
                        policy.allowed_data_labels.as_ref(),
                    )?,
                    materialize_optional_constraint(
                        capability_scope.allowed_endpoints.as_ref(),
                        policy.allowed_endpoints.as_ref(),
                    )?,
                )
            } else {
                (
                    materialize_service_selector(
                        &scope_request.realm_ids,
                        policy.realm_ids.as_ref(),
                    )?,
                    materialize_service_selector(
                        &scope_request.strand_ids,
                        policy.strand_ids.as_ref(),
                    )?,
                    materialize_service_selector(
                        &scope_request.track_names,
                        policy.allowed_tracks.as_ref(),
                    )?,
                    policy
                        .allowed_data_labels
                        .as_ref()
                        .map_or_default(|values| values.iter().cloned().collect()),
                    policy
                        .allowed_endpoints
                        .as_ref()
                        .map_or_default(|values| values.iter().cloned().collect()),
                )
            };

        let policy_data = policy_data.ok_or(AgentAuthRejection::PolicyUnavailable)?;
        granted_scope.retain(|token| {
            realm_policy_allows_session_scope(policy_data, agent_id, token, &realm_ids)
        });
        if granted_scope.is_empty() {
            return Err(AgentAuthRejection::PolicyViolation);
        }

        (
            realm_ids,
            strand_ids,
            allowed_tracks,
            allowed_data_labels,
            allowed_endpoints,
            policy.policy_refs.iter().cloned().collect(),
        )
    } else {
        if let Some(policy_data) = policy_data {
            granted_scope.retain(|token| {
                realm_policy_allows_session_scope(policy_data, agent_id, token, &[])
            });
            if granted_scope.is_empty() {
                return Err(AgentAuthRejection::PolicyViolation);
            }
        }
        (
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            realm_policy.map_or_default(|policy| policy.policy_refs.iter().cloned().collect()),
        )
    };

    Ok(EffectiveAgentSessionScope {
        granted_scope,
        realm_ids,
        strand_ids,
        allowed_tracks,
        allowed_data_labels,
        allowed_endpoints,
        capability_grant_refs: capability_scope.grant_refs.iter().cloned().collect(),
        policy_refs,
    })
}

fn intersect_requested_scope_with_agent_key_scope(
    agent_key_scope: &str,
    requested_scope: &[String],
) -> Result<Vec<String>, AgentAuthRejection> {
    let normalized = normalize_requested_scope(requested_scope);
    if normalized.is_empty() {
        return Err(AgentAuthRejection::ProofInvalid);
    }

    let authorized_actions = parse_agent_key_scope_actions(agent_key_scope)?;
    for token in &normalized {
        if !registered_agent_session_scope_token(token)? {
            return Err(AgentAuthRejection::ProofInvalid);
        }
        if !authorized_actions.contains(token) {
            return Err(AgentAuthRejection::CapabilityDenied);
        }
    }

    Ok(normalized)
}

fn parse_agent_key_scope_actions(
    agent_key_scope: &str,
) -> Result<BTreeSet<String>, AgentAuthRejection> {
    let scope: arkret_models_collaboration::events_payloads::agent::AgentKeyScope =
        serde_json::from_str(agent_key_scope.trim())
            .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    if scope.actions.is_empty() {
        return Err(AgentAuthRejection::ProofInvalid);
    }
    let mut normalized = BTreeSet::new();
    for action in scope.actions {
        let action = action.trim();
        if action.is_empty() {
            return Err(AgentAuthRejection::ProofInvalid);
        }
        normalized.insert(action.to_owned());
    }
    Ok(normalized)
}

fn registered_agent_session_scope_token(token: &str) -> Result<bool, AgentAuthRejection> {
    Ok(arkret_wire::ServiceOperationId::from_wire(token).is_some()
        || arkret_schema::capability_action(token).is_some())
}

fn normalize_requested_scope(scope: &[String]) -> Vec<String> {
    scope
        .iter()
        .map(|token| token.trim())
        .filter(|token| !token.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(str::to_owned)
        .collect()
}

fn normalize_string_set(values: &[String]) -> BTreeSet<String> {
    values
        .iter()
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect()
}

fn service_surface_scope_token(token: &str) -> bool {
    arkret_wire::ServiceOperationId::from_wire(token).is_some()
        || arkret_schema::capability_action(token)
            .is_some_and(|descriptor| descriptor.category == "service")
}

fn content_capability_scope_token(token: &str) -> Result<bool, AgentAuthRejection> {
    Ok(arkret_schema::capability_action(token)
        .is_some_and(|descriptor| descriptor.category != "service"))
}

fn realm_resource_scope_token(token: &str) -> bool {
    arkret_schema::capability_action(token)
        .is_some_and(|descriptor| descriptor.event_mapping_kind != "non_event_surface")
}

fn scope_request_has_resource_selectors(scope_request: &AgentScopeRequestInput) -> bool {
    !scope_request.realm_ids.is_empty()
        || !scope_request.strand_ids.is_empty()
        || !scope_request.track_names.is_empty()
}

fn materialize_optional_selector(
    requested: &[String],
    capability_values: Option<&BTreeSet<String>>,
    policy_values: Option<&BTreeSet<String>>,
) -> Result<Vec<String>, AgentAuthRejection> {
    let requested = normalize_string_set(requested);
    if requested.is_empty() && capability_values.is_none() && policy_values.is_none() {
        return Ok(Vec::new());
    }

    let capability_values = capability_values.ok_or(AgentAuthRejection::CapabilityDenied)?;
    let policy_values = policy_values.ok_or(AgentAuthRejection::PolicyUnavailable)?;

    let capability_intersection = if requested.is_empty() {
        capability_values.clone()
    } else {
        requested
            .intersection(capability_values)
            .cloned()
            .collect::<BTreeSet<_>>()
    };
    if capability_intersection.is_empty() {
        return Err(AgentAuthRejection::CapabilityDenied);
    }

    let policy_intersection = capability_intersection
        .intersection(policy_values)
        .cloned()
        .collect::<BTreeSet<_>>();
    if policy_intersection.is_empty() {
        return Err(AgentAuthRejection::PolicyViolation);
    }

    Ok(policy_intersection.into_iter().collect())
}

fn materialize_service_selector(
    requested: &[String],
    policy: Option<&BTreeSet<String>>,
) -> Result<Vec<String>, AgentAuthRejection> {
    let requested = normalize_string_set(requested);
    if requested.is_empty() {
        return Ok(Vec::new());
    }
    let Some(policy) = policy else {
        return Err(AgentAuthRejection::PolicyUnavailable);
    };
    let selected = requested.intersection(policy).cloned().collect::<Vec<_>>();
    if selected.is_empty() {
        return Err(AgentAuthRejection::PolicyViolation);
    }
    Ok(selected)
}

fn materialize_optional_constraint(
    capability_values: Option<&BTreeSet<String>>,
    policy_values: Option<&BTreeSet<String>>,
) -> Result<Vec<String>, AgentAuthRejection> {
    match (capability_values, policy_values) {
        (Some(capability_values), Some(policy_values)) => {
            let intersection = capability_values
                .intersection(policy_values)
                .cloned()
                .collect::<BTreeSet<_>>();
            if intersection.is_empty() {
                return Err(AgentAuthRejection::PolicyViolation);
            }
            Ok(intersection.into_iter().collect())
        }
        (Some(_), None) => Err(AgentAuthRejection::PolicyUnavailable),
        (None, Some(_)) => Err(AgentAuthRejection::CapabilityDenied),
        (None, None) => Ok(Vec::new()),
    }
}

fn missing_resource_selector_rejection(
    capability_scope: &AgentSessionCapabilityScope,
    policy: &AgentSessionRealmPolicy,
) -> AgentAuthRejection {
    let capability_has_selector = capability_scope
        .realm_ids
        .as_ref()
        .is_some_and(|values| !values.is_empty())
        || capability_scope
            .strand_ids
            .as_ref()
            .is_some_and(|values| !values.is_empty());
    let policy_has_selector = policy
        .realm_ids
        .as_ref()
        .is_some_and(|values| !values.is_empty())
        || policy
            .strand_ids
            .as_ref()
            .is_some_and(|values| !values.is_empty());

    if !capability_has_selector {
        AgentAuthRejection::CapabilityDenied
    } else if !policy_has_selector {
        AgentAuthRejection::PolicyUnavailable
    } else {
        AgentAuthRejection::PolicyViolation
    }
}

fn realm_policy_allows_session_scope(
    policy_data: &Value,
    agent_id: &str,
    action: &str,
    realm_ids: &[String],
) -> bool {
    if policy_scope_rejects_session_scope(policy_data, agent_id, action) {
        return false;
    }

    if let Some(default_scope) = policy_data
        .get("realms")
        .and_then(|realms| realms.get("default"))
        && policy_scope_rejects_session_scope(default_scope, agent_id, action)
    {
        return false;
    }

    for realm_id in realm_ids {
        if let Some(realm_scope) = policy_data
            .get("realms")
            .and_then(|realms| realms.get(realm_id.as_str()))
            && policy_scope_rejects_session_scope(realm_scope, agent_id, action)
        {
            return false;
        }
    }

    true
}

fn policy_scope_rejects_session_scope(scope: &Value, agent_id: &str, action: &str) -> bool {
    value_contains_str(scope.get("deny_actors"), agent_id)
        || value_contains_str(scope.get("deny_actions"), action)
        || value_contains_str(scope.get("require_review_actions"), action)
}

fn value_contains_str(value: Option<&Value>, needle: &str) -> bool {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .any(|item| item.as_str().is_some_and(|value| value == needle)),
        Some(Value::String(value)) => value == needle,
        _ => false,
    }
}

fn merge_policy_projection(projection: &Value, policy: &mut AgentSessionRealmPolicy) -> bool {
    let mut found = false;
    found |= merge_optional_set(
        &mut policy.actions,
        read_string_set(
            projection,
            &["allowed_actions", "actions", "granted_scope", "scope"],
        ),
    );
    found |= merge_optional_set(
        &mut policy.realm_ids,
        read_string_set(projection, &["allowed_realm_ids", "realm_ids"]),
    );
    found |= merge_optional_set(
        &mut policy.strand_ids,
        read_string_set(projection, &["allowed_strand_ids", "strand_ids"]),
    );
    found |= merge_optional_set(
        &mut policy.allowed_tracks,
        read_string_set(projection, &["allowed_tracks"]),
    );
    found |= merge_optional_set(
        &mut policy.allowed_data_labels,
        read_string_set(projection, &["allowed_data_labels"]),
    );
    found |= merge_optional_set(
        &mut policy.allowed_endpoints,
        read_string_set(projection, &["allowed_endpoints"]),
    );
    if let Some(constraints) = projection.get("constraints") {
        found |= merge_optional_set(
            &mut policy.strand_ids,
            read_string_set(constraints, &["allowed_strand_ids", "strand_ids"]),
        );
        found |= merge_optional_set(
            &mut policy.allowed_tracks,
            read_string_set(constraints, &["allowed_tracks"]),
        );
        found |= merge_optional_set(
            &mut policy.allowed_data_labels,
            read_string_set(constraints, &["allowed_data_labels"]),
        );
        found |= merge_optional_set(
            &mut policy.allowed_endpoints,
            read_string_set(constraints, &["allowed_endpoints"]),
        );
    }
    if let Some(refs) = read_string_set(projection, &["policy_refs", "policy_versions"]) {
        policy.policy_refs.extend(refs);
        found = true;
    }
    found
}

fn merge_optional_set(
    target: &mut Option<BTreeSet<String>>,
    values: Option<BTreeSet<String>>,
) -> bool {
    if let Some(values) = values {
        target.get_or_insert_with(BTreeSet::new).extend(values);
        true
    } else {
        false
    }
}

fn read_string_set(value: &Value, keys: &[&str]) -> Option<BTreeSet<String>> {
    let mut found = false;
    let mut values = BTreeSet::new();
    for key in keys {
        if let Some(raw_value) = value.get(*key) {
            found = true;
            values.extend(value_as_string_set(raw_value));
        }
    }
    found.then_some(values)
}

fn value_as_string_set(value: &Value) -> BTreeSet<String> {
    match value {
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .collect(),
        Value::String(value) => {
            let value = value.trim();
            if value.is_empty() {
                BTreeSet::new()
            } else {
                BTreeSet::from([value.to_owned()])
            }
        }
        _ => BTreeSet::new(),
    }
}

fn visit_agent_scope_projection_objects<F>(value: &Value, visit: &mut F)
where
    F: FnMut(&Value),
{
    match value {
        Value::Object(object) => {
            visit(value);
            for key in [
                "agent_session_scope",
                "agent_session_policy",
                "agent_runtime",
                "session_scope",
                "scope",
                "grant",
                "capability_grant",
                "capability_grants",
            ] {
                if let Some(child) = object.get(key) {
                    visit_agent_scope_projection_objects(child, visit);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                visit_agent_scope_projection_objects(item, visit);
            }
        }
        _ => {}
    }
}

/// Resolve the current reducer-stamped agent lifecycle state from a configured
/// Station. Missing or unreachable authority fails closed.
pub(super) async fn fetch_authoritative_agent_view(
    http_client: &reqwest::Client,
    arkret_config: &ArkretConfig,
    keyring: &coauth_keyring::Keyring,
    agent_id: &str,
) -> Result<
    (
        arkret_models_collaboration::agent_operations::AgentView,
        coauth_config::StationConfig,
    ),
    AgentAuthRejection,
> {
    let server = arkret_config
        .owning_station()
        .ok_or(AgentAuthRejection::PolicyUnavailable)?;
    let agent_id = arkret_identifiers::DidCoreId::new(agent_id.to_owned())
        .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    let client = crate::services::peer_protocol_client::PeerProtocolClient::new_for_owning_station(
        arkret_config,
        http_client,
        keyring,
    )
    .map_err(|_| AgentAuthRejection::PolicyUnavailable)?;
    let view = client
        .get_agent_projection(&agent_id)
        .await
        .map_err(|error| match error {
            crate::services::peer_protocol_client::PeerProtocolClientError::Status {
                status: 404,
                ..
            } => AgentAuthRejection::ProofInvalid,
            crate::services::peer_protocol_client::PeerProtocolClientError::Status {
                status: 409 | 412,
                problem: Some(problem),
            } if problem.code() == arkret_wire::ErrorCode::FAILED_PRECONDITION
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
    Ok((view, server.clone()))
}

pub async fn enforce_authoritative_agent_lifecycle(
    http_client: &reqwest::Client,
    arkret_config: &ArkretConfig,
    keyring: &coauth_keyring::Keyring,
    agent_id: &str,
) -> Result<arkret_models_collaboration::agent_operations::AgentView, AgentAuthRejection> {
    let (view, _) =
        fetch_authoritative_agent_view(http_client, arkret_config, keyring, agent_id).await?;
    // Session issuance is governed only by the controller lifecycle intent axis
    // (key-management.md §3.6.1). The orthogonal runtime_state readiness axis is
    // never a session gate; an agent that holds no active key simply cannot
    // produce a valid agent_key_proof.
    match view.agent.lifecycle {
        arkret_models_collaboration::agent_operations::AgentLifecycleState::Active => Ok(view),
        arkret_models_collaboration::agent_operations::AgentLifecycleState::Paused => {
            Err(AgentAuthRejection::AgentPaused)
        }
        arkret_models_collaboration::agent_operations::AgentLifecycleState::Deactivated => {
            Err(AgentAuthRejection::AgentDeactivated)
        }
    }
}

pub async fn enforce_authoritative_pairing_handle(
    http_client: &reqwest::Client,
    arkret_config: &ArkretConfig,
    keyring: &coauth_keyring::Keyring,
    agent_id: &str,
    pairing_request_id: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<
    (
        arkret_models_collaboration::agent_operations::AgentView,
        coauth_config::StationConfig,
    ),
    AgentAuthRejection,
> {
    let (view, server) =
        fetch_authoritative_agent_view(http_client, arkret_config, keyring, agent_id).await?;
    // Only the terminal lifecycle intent forbids pairing. Both active and
    // paused agents may complete a (bootstrap or replacement) pairing handle
    // (key-management.md §3.6.1); handle open/expiry is enforced below via the
    // authoritative key_state rather than the lifecycle axis.
    match view.agent.lifecycle {
        arkret_models_collaboration::agent_operations::AgentLifecycleState::Active
        | arkret_models_collaboration::agent_operations::AgentLifecycleState::Paused => {}
        arkret_models_collaboration::agent_operations::AgentLifecycleState::Deactivated => {
            return Err(AgentAuthRejection::AgentDeactivated);
        }
    }
    let key_state = view
        .key_state
        .as_ref()
        .ok_or(AgentAuthRejection::PolicyUnavailable)?;
    if key_state.pairing_request_id.as_deref() != Some(pairing_request_id) {
        return Err(AgentAuthRejection::PairingRequestExpired);
    }
    let expires_at = key_state
        .pairing_expires_at
        .ok_or(AgentAuthRejection::PolicyUnavailable)?;
    if expires_at <= now {
        return Err(AgentAuthRejection::PairingRequestExpired);
    }
    Ok((view, server))
}

#[cfg(test)]
mod tests {
    use coauth_keyring::{ACCOUNT_AUTHORITY_KEY_ID, JsonWebKey, JsonWebKeySet, PrivateKey};
    use rand_chacha::rand_core::SeedableRng as _;
    use wiremock::matchers::{header, header_exists, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    #[test]
    fn pending_pairing_is_a_registered_dependency_refusal_not_a_bad_signature() {
        use coauth_data::accountability::AccountabilityGrantFanoutState as Delivery;
        for state in [Delivery::Queued, Delivery::DeadLettered] {
            let error = require_retained_pairing_delivery(&state, false, false)
                .expect_err("undelivered custody never authorizes a session");
            assert_eq!(error.http_status(), http::StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(error.code(), arkret_wire::ErrorCode::SERVICE_UNAVAILABLE);
        }
        for state in [
            Delivery::Queued,
            Delivery::Delivered,
            Delivery::DeadLettered,
        ] {
            for (revoked, quarantined) in [(true, false), (false, true), (true, true)] {
                let error = require_retained_pairing_delivery(&state, revoked, quarantined)
                    .expect_err("terminal custody is never a retryable authorization source");
                assert_eq!(error.http_status(), http::StatusCode::UNAUTHORIZED);
                assert_eq!(error.code(), arkret_wire::ErrorCode::SIGNATURE_INVALID);
            }
        }
        assert!(require_retained_pairing_delivery(&Delivery::Delivered, false, false).is_ok());
    }

    #[test]
    fn authenticated_content_source_keeps_empty_grant_refs_and_exact_intent_binding() {
        use arkret_deployment_contracts::agent_session_authority::{
            AgentSessionAuthorityRequest, AgentSessionAuthorityView,
        };
        let request: AgentSessionAuthorityRequest = serde_json::from_value(serde_json::json!({
            "agent_account_id":{"principal_id":"ak:did_core:web:agent.example","station_id":"ak:did_core:web:station.example"},
            "controller_account_id":{"principal_id":"ak:did_core:web:controller.example","station_id":"ak:did_core:web:station.example"},
            "agent_key_authorization_ref":"ak:event:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "verification_method":"did:web:agent.example#runtime-1",
            "intent_digest":format!("sha256:{}", "a".repeat(64)),
            "requested_scope":["ak.event.read"],
            "approval_evidence_refs":[],
            "resource_scope":{"realm_ids":["ak:realm:ATH75ame6bMfYpXtcoLOVb7FKmgpWVniZZqVBz1dUdQa"],"strand_ids":[],"track_names":[]}
        })).unwrap();
        let outcome = AgentSessionAuthorityView {
            approval_required: false,
            binding: request.clone(),
            granted_scope: request.requested_scope.clone(),
            realm_ids: request.resource_scope.realm_ids.clone(),
            strand_ids: Vec::new(),
            allowed_tracks: Vec::new(),
            allowed_data_labels: Vec::new(),
            allowed_endpoints: Vec::new(),
            capability_grant_refs: Vec::new(),
            policy_refs: Vec::new(),
        };
        let scope = qualify_station_content_scope(outcome.clone(), &request).unwrap();
        assert_eq!(scope.granted_scope, request.requested_scope);
        assert_eq!(scope.capability_grant_refs.len(), 0);
        assert_eq!(scope.policy_refs.len(), 0);
        let mut wrong = outcome.clone();
        wrong.binding.intent_digest =
            arkret_identifiers::Hash::new(format!("sha256:{}", "b".repeat(64))).unwrap();
        assert!(qualify_station_content_scope(wrong, &request).is_err());
        let mut wrong = outcome.clone();
        wrong.granted_scope.push("ak.message.create".to_owned());
        assert!(qualify_station_content_scope(wrong, &request).is_err());
        let mut wrong = outcome.clone();
        wrong.allowed_tracks.push("discussion".to_owned());
        assert!(qualify_station_content_scope(wrong, &request).is_err());
        let mut wrong = outcome.clone();
        wrong.realm_ids.clear();
        assert!(qualify_station_content_scope(wrong, &request).is_err());
        let mut wrong = outcome;
        wrong.granted_scope.push("ak.event.read".to_owned());
        assert!(qualify_station_content_scope(wrong, &request).is_err());
    }

    #[test]
    fn issued_agent_scope_details_are_consumed_without_losing_ceilings() {
        use arkret_models_collaboration::session_grants::SessionGrantValidationMetadata;
        let authorization_ref = "ak:event:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let scope = EffectiveAgentSessionScope {
            granted_scope: vec!["ak.self.committed_event.read.scan.v1".to_owned()],
            realm_ids: vec!["ak:realm:ATH75ame6bMfYpXtcoLOVb7FKmgpWVniZZqVBz1dUdQa".to_owned()],
            strand_ids: Vec::new(),
            allowed_tracks: vec!["discussion".to_owned()],
            allowed_data_labels: vec!["private".to_owned()],
            allowed_endpoints: vec!["https://service.example/_arkret".to_owned()],
            capability_grant_refs: vec!["capability-grant".to_owned()],
            policy_refs: vec!["policy".to_owned()],
        };
        let details = materialize_agent_scope_details(
            "ak:did_core:web:controller.example",
            authorization_ref,
            &scope,
            &[],
        )
        .unwrap();
        let grant = serde_json::json!({
            "id": "ak:session_grant:0190c6aa-1234-7000-8000-000000000001",
            "issuer_id": "ak:did_core:web:account-authority.example",
            "account_id": {"principal_id":"ak:did_core:web:agent.example", "station_id":"ak:did_core:web:service.example"},
            "audience_id":"ak:did_core:web:service.example",
            "scopes":scope.granted_scope,
            "not_before":"2026-10-12T12:00:00.000Z",
            "expires_at":"2026-10-12T12:04:00.000Z",
            "session_id":"native-agent-scope-test",
            "revocation_ref":"org.arkret.coauth.session_grant:1",
            "session_public_key":r#"{"crv":"Ed25519","kty":"OKP","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
            "cnf_jkt":arkret_models_identity::CanonicalSessionPublicJwk::new(r#"{"crv":"Ed25519","kty":"OKP","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#).unwrap().thumbprint_sha256().unwrap(),
            "credential_class":"standard",
            "holder_binding":{"kind":"agent_runtime","agent_id":"ak:did_core:web:agent.example", "agent_key_authorization_ref":authorization_ref,"verification_method":"did:web:agent.example#runtime"},
            "scope_details":details,
        });
        let consumed: SessionGrantValidationMetadata =
            serde_json::from_value(grant.clone()).unwrap();
        assert_eq!(serde_json::to_value(consumed).unwrap(), grant);
        assert_eq!(
            grant["scope_details"]["resources"]["realm_ids"],
            serde_json::json!(scope.realm_ids)
        );
        assert_eq!(
            grant["scope_details"]["constraints"]["allowed_data_labels"],
            serde_json::json!(scope.allowed_data_labels)
        );
    }

    fn test_account_authority_keyring() -> coauth_keyring::Keyring {
        let mut rng = rand_chacha::ChaChaRng::seed_from_u64(71);
        let key = JsonWebKey::new(PrivateKey::generate_ed25519(&mut rng))
            .with_kid(ACCOUNT_AUTHORITY_KEY_ID);
        coauth_keyring::Keyring::new(JsonWebKeySet::new(vec![key]))
    }

    async fn lifecycle_config(
        status: &str,
        pairing_request_id: &str,
    ) -> (MockServer, ArkretConfig) {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(header(
                "source-service-id",
                "ak:did_core:web:coland.test",
            ))
            .and(header(
                "destination-service-id",
                "ak:did_core:web:coland.test",
            ))
            .and(header(
                "arkret-operation",
                arkret_wire::ServiceOperationId::SELF_AGENT_RESOURCE_GET_V1,
            ))
            .and(header_exists("signature-input"))
            .and(header_exists("signature"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "agent": {
                    "agent_id": "ak:did_core:web:agent.example",
                    "slug": "agent",
                    "lifecycle": status,
                    "readiness": {
                        "state": "not_ready",
                        "blockers": ["runtime_key_missing", "pairing_open"]
                    },
                    "presence": {
                        "state": "unknown",
                        "expires_at": "2099-01-01T00:00:00.000Z",
                        "refresh_at": "2098-12-31T23:59:00.000Z"
                    }
                },
                "key_state": {
                    "agent_id": "ak:did_core:web:agent.example",
                    "controller_account_id": {
                        "principal_id": "ak:did_core:web:controller.example",
                        "station_id": "ak:did_core:web:station.example"
                    },
                    "principal_control_realm_id": "ak:realm:Aa0HGvOq8Bsl1PLw19X-9sJ3Zdu6M7N-HDm-MebQoQcG",
                    "controller_authorization_ref": "did:web:agent.example#managed-controller",
                    "requested_scope": {
                        "actions": ["ak.message.create"],
                        "resources": []
                    },
                    "pairing_request_id": pairing_request_id,
                    "pairing_expires_at": "2099-01-01T00:00:00.000Z",
                    "active_authorizations": []
                }
            })))
            .mount(&server)
            .await;
        let mut config = ArkretConfig {
            runtime_owning_station_identity: coauth_config::RuntimeOwningStationIdentity::fixture(
                "did:web:coland.test",
            ),
            trust_domain: Some("ak:trust_domain:authority.test".to_owned()),
            ..Default::default()
        };
        config.stations.push(coauth_config::StationConfig {
            name: "coland-test".to_owned(),
            endpoint: server.uri().parse().unwrap(),
            internal_authority_shared_secret: None,
            embedded_webvh_registration_bearer: None,
            trust_domain: Some("ak:trust_domain:coland.test".to_owned()),
        });
        (server, config)
    }

    #[tokio::test]
    async fn authoritative_lifecycle_and_pairing_fail_closed() {
        let client = reqwest::Client::new();
        let keyring = test_account_authority_keyring();
        let (_active_server, active) = lifecycle_config("active", "pair-current").await;
        enforce_authoritative_agent_lifecycle(
            &client,
            &active,
            &keyring,
            "ak:did_core:web:agent.example",
        )
        .await
        .expect("active agent accepts");
        enforce_authoritative_pairing_handle(
            &client,
            &active,
            &keyring,
            "ak:did_core:web:agent.example",
            "pair-current",
            chrono::Utc::now(),
        )
        .await
        .expect("current pairing handle accepts");
        assert_eq!(
            enforce_authoritative_pairing_handle(
                &client,
                &active,
                &keyring,
                "ak:did_core:web:agent.example",
                "pair-old",
                chrono::Utc::now(),
            )
            .await
            .expect_err("old pairing handle rejects"),
            AgentAuthRejection::PairingRequestExpired
        );

        let (_paused_server, paused) = lifecycle_config("paused", "pair-paused").await;
        assert_eq!(
            enforce_authoritative_agent_lifecycle(
                &client,
                &paused,
                &keyring,
                "ak:did_core:web:agent.example",
            )
            .await
            .expect_err("paused agent rejects"),
            AgentAuthRejection::AgentPaused
        );
        assert_eq!(
            enforce_authoritative_agent_lifecycle(
                &client,
                &ArkretConfig::default(),
                &keyring,
                "ak:did_core:web:agent.example",
            )
            .await
            .expect_err("missing lifecycle authority rejects"),
            AgentAuthRejection::PolicyUnavailable
        );
    }

    fn set(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn canonical_agent_key_scope() -> String {
        let actions = [
            "ak.event.read",
            "ak.message.create",
            "ak.reaction.add",
            "ak.self.device_messages.command.ack.v1",
            "ak.self.device_messages.read.list.v1",
            "ak.self.events.command.submit.v1",
            "ak.self.committed_event.read.scan.v1",
            "ak.self.committed_event.resource.get.v1",
            "ak.self.committed_event.stream.subscribe.v1",
            "ak.self.keys.keypackages.command.consume.v1",
            "ak.self.keys.keypackages.command.revoke.v1",
            "ak.self.keys.keypackages.upload.create.v1",
            "ak.self.signal.command.send.v1",
        ]
        .into_iter()
        .collect::<BTreeSet<_>>();
        serde_json::json!({"actions": actions, "resources": []}).to_string()
    }

    fn capability_scope(actions: &[&str]) -> AgentSessionCapabilityScope {
        AgentSessionCapabilityScope {
            actions: set(actions),
            grant_refs: set(&["ak:grant:capability"]),
            ..AgentSessionCapabilityScope::default()
        }
    }

    fn policy_scope(actions: Option<&[&str]>) -> AgentSessionRealmPolicy {
        AgentSessionRealmPolicy {
            actions: actions.map(set),
            policy_refs: set(&["policy:2026-06-19"]),
            ..AgentSessionRealmPolicy::default()
        }
    }

    #[test]
    fn canonical_data_labels_materialize_only_the_capability_policy_intersection() {
        let mut capability = capability_scope(&["ak.message.create"]);
        capability.realm_ids = Some(set(&["realm-a"]));
        capability.allowed_data_labels = Some(set(&["public", "confidential"]));
        let data = serde_json::json!({
            "allowed_actions":["ak.message.create"],
            "allowed_realm_ids":["realm-a"],
            "constraints":{"allowed_data_labels":["public", "restricted"]}
        });
        let policy = AgentSessionRealmPolicy::from_policy_data(&data)
            .expect("canonical policy label ceiling");
        let request = AgentScopeRequestInput {
            realm_ids: vec!["realm-a".to_owned()],
            ..AgentScopeRequestInput::default()
        };
        let effective = intersect_agent_session_scope(
            &canonical_agent_key_scope(),
            &["ak.message.create".to_owned()],
            &request,
            &capability,
            Some(&policy),
            Some(&data),
            "did:example:agent",
        )
        .expect("only the common data label is issuable");
        assert_eq!(effective.allowed_data_labels, vec!["public"]);
        let constraints = materialize_agent_session_constraints(&effective).unwrap();
        assert_eq!(
            constraints["allowed_data_labels"],
            serde_json::json!(["public"])
        );
        assert!(constraints.get("allowed_data_classes").is_none());
        assert!(constraints.get("allowed_strand_ids").is_none());
    }

    #[test]
    fn canonical_data_labels_reject_disjoint_or_missing_authority_ceilings() {
        assert_eq!(
            materialize_optional_constraint(Some(&set(&["public"])), Some(&set(&["restricted"])))
                .unwrap_err(),
            AgentAuthRejection::PolicyViolation
        );
        assert_eq!(
            materialize_optional_constraint(Some(&set(&["public"])), None).unwrap_err(),
            AgentAuthRejection::PolicyUnavailable
        );
        assert_eq!(
            materialize_optional_constraint(None, Some(&set(&["public"]))).unwrap_err(),
            AgentAuthRejection::CapabilityDenied
        );
    }

    #[test]
    fn canonical_data_labels_keep_the_exact_strand_constraint_in_the_issuer_materializer() {
        let scope = EffectiveAgentSessionScope {
            granted_scope: vec![],
            realm_ids: vec!["realm-a".to_owned()],
            strand_ids: vec!["strand-a".to_owned()],
            allowed_tracks: vec!["messages".to_owned()],
            allowed_data_labels: vec!["public".to_owned()],
            allowed_endpoints: vec!["ak.self.events.command.submit.v1".to_owned()],
            capability_grant_refs: vec![],
            policy_refs: vec![],
        };
        assert_eq!(
            materialize_agent_session_constraints(&scope).unwrap(),
            serde_json::json!({
                "allowed_tracks":["messages"], "allowed_data_labels":["public"],
                "allowed_endpoints":["ak.self.events.command.submit.v1"],
                "allowed_strand_ids":["strand-a"]
            })
        );
    }

    fn agent_key_authorization(
        now: chrono::DateTime<chrono::Utc>,
    ) -> coauth_data::agent_key::AgentKeyAuthorization {
        coauth_data::agent_key::AgentKeyAuthorization {
            id: coauth_data::Ulid::from_string("01J44Q10GR4AMTFZEEF936DTCM").unwrap(),
            authorized_event_id: "ak:event:AQoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoK".to_owned(),
            agent_id: "ak:did_core:web:agent.example".to_owned(),
            key_id: "runtime-key-1".to_owned(),
            verification_method: "did:web:agent.example#runtime-key-1".to_owned(),
            public_key: serde_json::json!({
                "id": "did:web:agent.example#runtime-key-1",
                "type": "Multikey",
                "controller": "did:web:agent.example",
                "publicKeyMultibase": "z6MksG8zH7ZkUVGqdnqQWUV7s6jVMrptHToH6aQahJ2HWaW1",
            }),
            accountable_principal_id: arkret_identifiers::DidCoreId::new(
                "ak:did_core:web:controller.example",
            )
            .unwrap(),
            agent_key_scope: canonical_agent_key_scope(),
            audience: vec!["https://arkret.example/_arkret".to_owned()],
            issued_at: now,
            expires_at: Some(now + chrono::Duration::minutes(15)),
            pairing_request_id: "pairing_request:01970000-0000-7000-8000-000000000020".to_owned(),
            request_canonical_digest: format!("sha256:{}", "1".repeat(64)),
            revoked_at: None,
            revoked_reason: None,
            quarantined_at: None,
            quarantine_reason: None,
            raw_payload_digest: format!("sha256:{}", "2".repeat(64)),
            coland_fanout_state:
                coauth_data::accountability::AccountabilityGrantFanoutState::Delivered,
            coland_fanout_idempotency_key: "coauth:agent_key_authorize:test".to_owned(),
            coland_fanout_payload: serde_json::json!({}),
            coland_fanout_attempt: 0,
            coland_fanout_next_retry_at: None,
            coland_fanout_dead_letter_reason: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn authorization_binding_accepts_active_matching_key() {
        let now = chrono::Utc::now();
        let authorization = agent_key_authorization(now);

        validate_agent_key_authorization_binding(
            &authorization,
            now,
            "ak:did_core:web:agent.example",
            "did:web:agent.example#runtime-key-1",
            "https://arkret.example/_arkret",
        )
        .expect("active matching authorization should pass");
    }

    #[test]
    fn authorization_binding_rejects_revoked_key() {
        let now = chrono::Utc::now();
        let mut authorization = agent_key_authorization(now);
        authorization.revoked_at = Some(now);

        let err = validate_agent_key_authorization_binding(
            &authorization,
            now,
            "ak:did_core:web:agent.example",
            "did:web:agent.example#runtime-key-1",
            "https://arkret.example/_arkret",
        )
        .expect_err("revoked runtime keys must fail closed");

        assert_eq!(err, AgentAuthRejection::AgentDeactivated);
    }

    #[test]
    fn authorization_binding_rejects_collision_quarantine() {
        let now = chrono::Utc::now();
        let mut authorization = agent_key_authorization(now);
        authorization.quarantined_at = Some(now);
        authorization.quarantine_reason = Some("event_hash_collision".to_owned());

        let error = validate_agent_key_authorization_binding(
            &authorization,
            now,
            "ak:did_core:web:agent.example",
            "did:web:agent.example#runtime-key-1",
            "https://arkret.example/_arkret",
        )
        .expect_err("a quarantined Event cannot authorize sessions");
        assert_eq!(error, AgentAuthRejection::ProofInvalid);
    }

    #[test]
    fn authorization_binding_rejects_key_before_coland_acceptance() {
        let now = chrono::Utc::now();
        let mut authorization = agent_key_authorization(now);
        authorization.coland_fanout_state =
            coauth_data::accountability::AccountabilityGrantFanoutState::Queued;

        let err = validate_agent_key_authorization_binding(
            &authorization,
            now,
            "ak:did_core:web:agent.example",
            "did:web:agent.example#runtime-key-1",
            "https://arkret.example/_arkret",
        )
        .expect_err("queued Agent key authorization must not issue sessions");

        assert_eq!(err, AgentAuthRejection::ProofInvalid);
    }

    #[test]
    fn authorization_binding_rejects_expired_authorization() {
        let now = chrono::Utc::now();
        let mut authorization = agent_key_authorization(now);
        authorization.expires_at = Some(now);

        let err = validate_agent_key_authorization_binding(
            &authorization,
            now,
            "ak:did_core:web:agent.example",
            "did:web:agent.example#runtime-key-1",
            "https://arkret.example/_arkret",
        )
        .expect_err("expired agent key authorization must fail closed");

        assert_eq!(err, AgentAuthRejection::AgentKeyAuthorizationExpired);
    }

    #[test]
    fn authorization_binding_accepts_non_expiring_authorization() {
        let now = chrono::Utc::now();
        let mut authorization = agent_key_authorization(now - chrono::Duration::days(365));
        authorization.expires_at = None;

        validate_agent_key_authorization_binding(
            &authorization,
            now,
            "ak:did_core:web:agent.example",
            "did:web:agent.example#runtime-key-1",
            "https://arkret.example/_arkret",
        )
        .expect("absent expires_at means the authorization never expires by time");
    }

    #[test]
    fn authorization_binding_rejects_revoked_key_before_expiry_check() {
        let now = chrono::Utc::now();
        let mut authorization = agent_key_authorization(now);
        authorization.expires_at = Some(now);
        authorization.revoked_at = Some(now);
        authorization.revoked_reason =
            Some(arkret_wire::ReasonCode::SUPERSEDED_BY_REPAIRING.to_owned());

        let err = validate_agent_key_authorization_binding(
            &authorization,
            now,
            "ak:did_core:web:agent.example",
            "did:web:agent.example#runtime-key-1",
            "https://arkret.example/_arkret",
        )
        .expect_err("revoked authorizations must fail closed regardless of expiry");

        assert_eq!(err, AgentAuthRejection::AgentDeactivated);
    }

    #[test]
    fn authorization_binding_rejects_wrong_audience() {
        let now = chrono::Utc::now();
        let authorization = agent_key_authorization(now);

        let err = validate_agent_key_authorization_binding(
            &authorization,
            now,
            "ak:did_core:web:agent.example",
            "did:web:agent.example#runtime-key-1",
            "https://evil.example/_arkret",
        )
        .expect_err("authorization audience must bind the target service");

        assert_eq!(err, AgentAuthRejection::ProofInvalid);
    }

    #[test]
    fn authorization_binding_rejects_mismatched_verification_method() {
        let now = chrono::Utc::now();
        let authorization = agent_key_authorization(now);

        let err = validate_agent_key_authorization_binding(
            &authorization,
            now,
            "ak:did_core:web:agent.example",
            "did:web:agent.example#other-key",
            "https://arkret.example/_arkret",
        )
        .expect_err("authorization must bind the exact runtime verification method");

        assert_eq!(err, AgentAuthRejection::VerificationMethodPrincipalMismatch);
    }

    #[test]
    fn canonical_agent_key_scope_dedupes_and_allows_runtime_scope() {
        let scope = intersect_requested_scope_with_agent_key_scope(
            &canonical_agent_key_scope(),
            &[
                " ak.self.events.command.submit.v1 ".to_owned(),
                "ak.message.create".to_owned(),
                "ak.self.events.command.submit.v1".to_owned(),
                "ak.self.signal.command.send.v1".to_owned(),
                "ak.reaction.add".to_owned(),
                "ak.self.keys.keypackages.upload.create.v1".to_owned(),
                "ak.self.keys.keypackages.command.consume.v1".to_owned(),
                "ak.self.device_messages.read.list.v1".to_owned(),
                "ak.self.device_messages.command.ack.v1".to_owned(),
            ],
        )
        .expect("canonical runtime scope should be accepted");

        assert_eq!(
            scope,
            vec![
                "ak.message.create".to_owned(),
                "ak.reaction.add".to_owned(),
                "ak.self.device_messages.command.ack.v1".to_owned(),
                "ak.self.device_messages.read.list.v1".to_owned(),
                "ak.self.events.command.submit.v1".to_owned(),
                "ak.self.keys.keypackages.command.consume.v1".to_owned(),
                "ak.self.keys.keypackages.upload.create.v1".to_owned(),
                "ak.self.signal.command.send.v1".to_owned(),
            ]
        );
    }

    #[test]
    fn secure_messaging_service_scope_needs_no_realm_content_grant() {
        let requested_scope = [
            "ak.self.device_messages.command.ack.v1",
            "ak.self.device_messages.read.list.v1",
            "ak.self.keys.keypackages.command.consume.v1",
            "ak.self.keys.keypackages.upload.create.v1",
        ]
        .map(str::to_owned);

        let effective_scope = intersect_agent_session_scope(
            &canonical_agent_key_scope(),
            &requested_scope,
            &AgentScopeRequestInput::default(),
            &AgentSessionCapabilityScope::default(),
            None,
            None,
            "did:example:agent",
        )
        .expect("MLS and to-device operations are service-surface scope");

        assert_eq!(effective_scope.granted_scope, requested_scope);
        assert_eq!(effective_scope.capability_grant_refs.len(), 0);
    }

    #[test]
    fn spec_agent_key_scope_object_limits_requested_actions() {
        let agent_key_scope = serde_json::json!({
            "actions": [
                "ak.self.committed_event.stream.subscribe.v1",
                "ak.event.read"
            ],
            "resources": []
        })
        .to_string();

        let scope = intersect_requested_scope_with_agent_key_scope(
            &agent_key_scope,
            &[
                "ak.self.committed_event.stream.subscribe.v1".to_owned(),
                "ak.event.read".to_owned(),
            ],
        )
        .expect("spec agent_key_scope object should act as the runtime ceiling");
        assert_eq!(
            scope,
            vec![
                "ak.event.read".to_owned(),
                "ak.self.committed_event.stream.subscribe.v1".to_owned(),
            ]
        );

        let err = intersect_requested_scope_with_agent_key_scope(
            &agent_key_scope,
            &["ak.self.events.command.submit.v1".to_owned()],
        )
        .expect_err("actions outside the signed agent_key_scope must reject");
        assert_eq!(err, AgentAuthRejection::CapabilityDenied);
    }

    #[test]
    fn canonical_agent_key_scope_rejects_unlisted_admin_surface() {
        let err = intersect_requested_scope_with_agent_key_scope(
            &canonical_agent_key_scope(),
            &["ak.self.agent.command.deactivate.v1".to_owned()],
        )
        .expect_err("key scope must not mint an unlisted control-plane action");

        assert_eq!(err, AgentAuthRejection::CapabilityDenied);
    }

    #[test]
    fn canonical_agent_key_scope_rejects_unlisted_account_surface() {
        let err = intersect_requested_scope_with_agent_key_scope(
            &canonical_agent_key_scope(),
            &["ak.self.account.read.describe.v1".to_owned()],
        )
        .expect_err("key scope must not mint an unlisted account-surface action");

        assert_eq!(err, AgentAuthRejection::CapabilityDenied);
    }

    #[test]
    fn canonical_agent_key_scope_rejects_unknown_content_action() {
        let err = intersect_requested_scope_with_agent_key_scope(
            &canonical_agent_key_scope(),
            &["ak.message.not_registered".to_owned()],
        )
        .expect_err("unknown content actions must fail closed");

        assert_eq!(err, AgentAuthRejection::ProofInvalid);
    }

    #[test]
    fn unregistered_events_subscribe_scope_rejects_fail_closed() {
        // The registered stream action is `ak.self.committed_event.stream.subscribe.v1`
        // (capabilities.md §5.5). `ak.self.events.subscribe` is not in the
        // closed set, and §5.0 requires verbatim `actions[]` matching with no
        // subsumption, so the canonical key scope must fail closed on it.
        let unregistered_scope = format!("ak.self.events.{}", "subscribe");
        let err = intersect_requested_scope_with_agent_key_scope(
            &canonical_agent_key_scope(),
            std::slice::from_ref(&unregistered_scope),
        )
        .expect_err("an unregistered service token must fail closed");

        assert_eq!(err, AgentAuthRejection::ProofInvalid);
    }

    #[test]
    fn schema_external_agent_key_scope_rejects_fail_closed() {
        let err = intersect_requested_scope_with_agent_key_scope(
            "delegated-root",
            &["ak.self.committed_event.read.scan.v1".to_owned()],
        )
        .expect_err("schema-external key scope must fail closed");

        assert_eq!(err, AgentAuthRejection::ProofInvalid);
    }

    #[test]
    fn empty_requested_scope_rejects_after_normalization() {
        let err = intersect_requested_scope_with_agent_key_scope(
            &canonical_agent_key_scope(),
            &[" ".to_owned(), String::new()],
        )
        .expect_err("empty scope must fail closed");

        assert_eq!(err, AgentAuthRejection::ProofInvalid);
    }

    #[test]
    fn session_scope_is_requested_key_grant_policy_intersection() {
        let mut capability_scope = capability_scope(&["ak.message.create", "ak.reaction.add"]);
        capability_scope.realm_ids = Some(set(&["realm-a", "realm-b"]));
        capability_scope.allowed_tracks = Some(set(&["main", "ops"]));

        let mut policy_scope = policy_scope(Some(&["ak.message.create"]));
        policy_scope.realm_ids = Some(set(&["realm-b", "realm-c"]));
        policy_scope.allowed_tracks = Some(set(&["main"]));

        let scope_request = AgentScopeRequestInput {
            realm_ids: vec!["realm-a".to_owned(), "realm-b".to_owned()],
            track_names: vec!["main".to_owned(), "ops".to_owned()],
            ..AgentScopeRequestInput::default()
        };
        let policy_data = serde_json::json!({});

        let effective_scope = intersect_agent_session_scope(
            &canonical_agent_key_scope(),
            &["ak.message.create".to_owned(), "ak.reaction.add".to_owned()],
            &scope_request,
            &capability_scope,
            Some(&policy_scope),
            Some(&policy_data),
            "did:example:agent",
        )
        .expect("session scope should be narrowed to the four-way intersection");

        assert_eq!(effective_scope.granted_scope, vec!["ak.message.create"]);
        assert_eq!(effective_scope.realm_ids, vec!["realm-b"]);
        assert_eq!(effective_scope.allowed_tracks, vec!["main"]);
        assert_eq!(
            effective_scope.capability_grant_refs,
            vec!["ak:grant:capability"]
        );
        assert_eq!(effective_scope.policy_refs, vec!["policy:2026-06-19"]);
    }

    #[test]
    fn stream_service_scope_is_not_filtered_by_content_grants() {
        let mut capability_scope = capability_scope(&["ak.event.read"]);
        capability_scope.realm_ids = Some(set(&["realm-a"]));

        let mut policy_scope = policy_scope(None);
        policy_scope.realm_ids = Some(set(&["realm-a"]));

        let scope_request = AgentScopeRequestInput {
            realm_ids: vec!["realm-a".to_owned()],
            ..AgentScopeRequestInput::default()
        };
        let policy_data = serde_json::json!({});

        let effective_scope = intersect_agent_session_scope(
            &canonical_agent_key_scope(),
            &[
                "ak.self.committed_event.stream.subscribe.v1".to_owned(),
                "ak.event.read".to_owned(),
            ],
            &scope_request,
            &capability_scope,
            Some(&policy_scope),
            Some(&policy_data),
            "did:example:agent",
        )
        .expect("stream service scope and read content grant should both survive");

        assert_eq!(
            effective_scope.granted_scope,
            vec![
                "ak.event.read".to_owned(),
                "ak.self.committed_event.stream.subscribe.v1".to_owned()
            ]
        );
    }

    #[test]
    fn stream_service_scope_survives_without_read_content_grant() {
        let mut capability_scope = capability_scope(&["ak.reaction.add"]);
        capability_scope.realm_ids = Some(set(&["realm-a"]));

        let mut policy_scope = policy_scope(None);
        policy_scope.realm_ids = Some(set(&["realm-a"]));

        let scope_request = AgentScopeRequestInput {
            realm_ids: vec!["realm-a".to_owned()],
            ..AgentScopeRequestInput::default()
        };
        let policy_data = serde_json::json!({});

        let effective_scope = intersect_agent_session_scope(
            &canonical_agent_key_scope(),
            &[
                "ak.self.committed_event.stream.subscribe.v1".to_owned(),
                "ak.event.read".to_owned(),
            ],
            &scope_request,
            &capability_scope,
            Some(&policy_scope),
            Some(&policy_data),
            "did:example:agent",
        )
        .expect("service-surface access must not depend on content read grants");

        assert_eq!(
            effective_scope.granted_scope,
            vec!["ak.self.committed_event.stream.subscribe.v1"]
        );
    }

    #[test]
    fn submit_service_scope_survives_without_message_create_content_grant() {
        let mut capability_scope = capability_scope(&["ak.event.read"]);
        capability_scope.realm_ids = Some(set(&["realm-a"]));

        let mut policy_scope = policy_scope(None);
        policy_scope.realm_ids = Some(set(&["realm-a"]));

        let scope_request = AgentScopeRequestInput {
            realm_ids: vec!["realm-a".to_owned()],
            ..AgentScopeRequestInput::default()
        };
        let policy_data = serde_json::json!({});

        let effective_scope = intersect_agent_session_scope(
            &canonical_agent_key_scope(),
            &[
                "ak.self.events.command.submit.v1".to_owned(),
                "ak.message.create".to_owned(),
            ],
            &scope_request,
            &capability_scope,
            Some(&policy_scope),
            Some(&policy_data),
            "did:example:agent",
        )
        .expect("submit service scope should survive without message.create content grant");

        assert_eq!(
            effective_scope.granted_scope,
            vec!["ak.self.events.command.submit.v1"]
        );
    }

    #[test]
    fn agent_membership_discovery_requires_its_own_key_scope_without_content_grants() {
        let operation = arkret_wire::ServiceOperationId::SELF_ACCOUNT_STREAM_SUBSCRIBE_V1;
        let requested = vec![operation.to_owned()];
        let key = serde_json::json!({"actions": requested,"resources":[{"kind":"operation","operation":operation}]}).to_string();
        let issue = |key: &str| {
            intersect_agent_session_scope(
                key,
                &requested,
                &AgentScopeRequestInput::default(),
                &AgentSessionCapabilityScope::default(),
                None,
                None,
                "did:example:agent",
            )
        };
        let grant = issue(&key).unwrap();
        assert_eq!(grant.granted_scope, requested);
        assert!(grant.realm_ids.is_empty() && grant.strand_ids.is_empty());
        assert!(issue(&canonical_agent_key_scope()).is_err());
    }

    #[test]
    fn account_global_service_scope_does_not_require_realm_policy() {
        let effective_scope = intersect_agent_session_scope(
            &canonical_agent_key_scope(),
            &[
                "ak.self.committed_event.stream.subscribe.v1".to_owned(),
                "ak.event.read".to_owned(),
            ],
            &AgentScopeRequestInput::default(),
            &AgentSessionCapabilityScope::default(),
            None,
            None,
            "did:example:agent",
        )
        .expect("account-global service access must precede Realm content grants");

        assert_eq!(
            effective_scope.granted_scope,
            vec!["ak.self.committed_event.stream.subscribe.v1"]
        );
        assert_eq!(effective_scope.realm_ids.len(), 0);
        assert_eq!(effective_scope.policy_refs.len(), 0);
    }

    #[test]
    fn content_only_scope_without_capability_grant_rejects_fail_closed() {
        let capability_scope = capability_scope(&["ak.event.read"]);
        let scope_request = AgentScopeRequestInput::default();
        let policy_data = serde_json::json!({});

        let err = intersect_agent_session_scope(
            &canonical_agent_key_scope(),
            &["ak.message.create".to_owned()],
            &scope_request,
            &capability_scope,
            None,
            Some(&policy_data),
            "did:example:agent",
        )
        .expect_err("content action without matching capability grant must fail closed");

        assert_eq!(err, AgentAuthRejection::CapabilityDenied);
    }

    #[test]
    fn resource_scope_without_capability_selector_rejects_fail_closed() {
        let capability_scope = capability_scope(&["ak.message.create"]);
        let mut policy_scope = policy_scope(Some(&["ak.message.create"]));
        policy_scope.realm_ids = Some(set(&["realm-a"]));
        let scope_request = AgentScopeRequestInput {
            realm_ids: vec!["realm-a".to_owned()],
            ..AgentScopeRequestInput::default()
        };
        let policy_data = serde_json::json!({});

        let err = intersect_agent_session_scope(
            &canonical_agent_key_scope(),
            &["ak.message.create".to_owned()],
            &scope_request,
            &capability_scope,
            Some(&policy_scope),
            Some(&policy_data),
            "did:example:agent",
        )
        .expect_err("resource-level grant selectors must be enforced in coauth");

        assert_eq!(err, AgentAuthRejection::CapabilityDenied);
    }

    #[test]
    fn resource_scope_without_realm_policy_rejects_fail_closed() {
        let mut capability_scope = capability_scope(&["ak.message.create"]);
        capability_scope.realm_ids = Some(set(&["realm-a"]));
        let scope_request = AgentScopeRequestInput {
            realm_ids: vec!["realm-a".to_owned()],
            ..AgentScopeRequestInput::default()
        };

        let err = intersect_agent_session_scope(
            &canonical_agent_key_scope(),
            &["ak.message.create".to_owned()],
            &scope_request,
            &capability_scope,
            None,
            None,
            "did:example:agent",
        )
        .expect_err("Realm policy must be present for resource-scoped sessions");

        assert_eq!(err, AgentAuthRejection::PolicyUnavailable);
    }

    #[test]
    fn realm_policy_deny_action_rejects_effective_scope() {
        let mut capability_scope = capability_scope(&["ak.message.create"]);
        capability_scope.realm_ids = Some(set(&["realm-a"]));

        let mut policy_scope = policy_scope(Some(&["ak.message.create"]));
        policy_scope.realm_ids = Some(set(&["realm-a"]));

        let scope_request = AgentScopeRequestInput {
            realm_ids: vec!["realm-a".to_owned()],
            ..AgentScopeRequestInput::default()
        };
        let policy_data = serde_json::json!({
            "realms": {
                "realm-a": {
                    "deny_actions": ["ak.message.create"]
                }
            }
        });

        let err = intersect_agent_session_scope(
            &canonical_agent_key_scope(),
            &["ak.message.create".to_owned()],
            &scope_request,
            &capability_scope,
            Some(&policy_scope),
            Some(&policy_data),
            "did:example:agent",
        )
        .expect_err("Realm policy denial must remove the action fail-closed");

        assert_eq!(err, AgentAuthRejection::PolicyViolation);
    }

    #[test]
    fn requested_track_without_policy_coverage_rejects_fail_closed() {
        let mut capability_scope = capability_scope(&["ak.message.create"]);
        capability_scope.realm_ids = Some(set(&["realm-a"]));
        capability_scope.allowed_tracks = Some(set(&["main"]));

        let mut policy_scope = policy_scope(Some(&["ak.message.create"]));
        policy_scope.realm_ids = Some(set(&["realm-a"]));
        policy_scope.allowed_tracks = Some(set(&["ops"]));

        let scope_request = AgentScopeRequestInput {
            realm_ids: vec!["realm-a".to_owned()],
            track_names: vec!["main".to_owned()],
            ..AgentScopeRequestInput::default()
        };
        let policy_data = serde_json::json!({});

        let err = intersect_agent_session_scope(
            &canonical_agent_key_scope(),
            &["ak.message.create".to_owned()],
            &scope_request,
            &capability_scope,
            Some(&policy_scope),
            Some(&policy_data),
            "did:example:agent",
        )
        .expect_err("requested track must survive grant and policy intersection");

        assert_eq!(err, AgentAuthRejection::PolicyViolation);
    }

    #[test]
    fn session_request_digest_ignores_signature_but_binds_scope() {
        let mut body = arkret_models_collaboration::session_grants::AgentSessionGrantRequestBody {
            principal_id: arkret_identifiers::DidCoreId::new("ak:did_core:web:agent.example")
                .unwrap(),
            requested_scope: vec!["ak.message.create".to_owned()],
            approval_evidence_refs: None,
            requested_scope_disclosure: None,
            agent_key_authorization_ref: arkret_identifiers::EventId::new(
                "ak:event:AQoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoK",
            )
            .unwrap(),
            agent_scope_request:
                arkret_models_collaboration::session_grants::RequestedAgentSessionGrantScope {
                    realm_ids: vec![
                        arkret_identifiers::RealmId::new(
                            "ak:realm:AR5_BcY29XYrMbX0Y8Qiz4KDnt-NvwrXmij2C3-4UD2c",
                        )
                        .unwrap(),
                    ],
                    strand_ids: Vec::new(),
                    track_names: Vec::new(),
                },
            dpop_binding_proof:
                arkret_models_collaboration::session_grants::SessionGrantDpopBindingProof {
                    proof_jwt: "dpop.jwt".to_owned(),
                },
            proof: arkret_models_collaboration::session_grants::AgentSessionGrantProof {
                proof_kind: arkret_models_collaboration::session_grants::AgentSessionGrantProofKind::AgentKeyProof,
                challenge: "AAECAwQFBgcICQoLDA0ODw".to_owned(),
                request_canonical_digest: arkret_identifiers::Hash::new(format!(
                    "sha256:{}",
                    "0".repeat(64)
                ))
                .unwrap(),
                audience_id: arkret_identifiers::DidCoreId::new("ak:did_core:web:coland.example")
                    .unwrap(),
                issued_at: "2026-09-09T00:00:00.000Z".parse().unwrap(),
                expires_at: "2026-09-09T00:05:00.000Z".parse().unwrap(),
                signature: "signature-a".to_owned(),
                verification_method:
                    arkret_wire::DidUrl::new("did:web:agent.example#runtime-key-1").unwrap(),
            },
        };
        let digest = canonical_session_grant_request_digest_without_signature(&body)
            .expect("request digest should compute");
        body.proof.request_canonical_digest =
            arkret_identifiers::Hash::new(digest.clone()).unwrap();

        let mut signature_changed = body.clone();
        signature_changed.proof.signature = "signature-b".to_owned();
        assert_eq!(
            canonical_session_grant_request_digest_without_signature(&signature_changed).unwrap(),
            digest
        );

        let mut scope_changed = body.clone();
        scope_changed
            .requested_scope
            .push("ak.reaction.add".to_owned());
        assert_ne!(
            canonical_session_grant_request_digest_without_signature(&scope_changed).unwrap(),
            digest
        );
    }

    #[test]
    fn agent_refresh_digest_binds_prior_grant_authorization_audience_and_runtime_key() {
        fn digest(
            prior_session_grant: &arkret_identifiers::SessionGrantSecret,
            principal_id: &str,
            authorization_byte: u8,
            audience: &str,
            verification_method: &str,
        ) -> arkret_identifiers::Hash {
            agent_session_refresh_request_digest(
                prior_session_grant,
                &DidCoreId::new(principal_id.to_owned()).unwrap(),
                &arkret_identifiers::EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [authorization_byte; 32],
                ),
                &DidCoreId::new(audience.to_owned()).unwrap(),
                &arkret_wire::DidUrl::new(verification_method.to_owned()).unwrap(),
            )
            .unwrap()
        }

        let base = digest(
            &arkret_identifiers::SessionGrantSecret::from_bytes([11; 32]),
            "ak:did_core:web:agent.example",
            1,
            "ak:did_core:web:service.example",
            "did:web:agent.example#runtime-key-1",
        );
        assert!(base.as_str().starts_with("sha256:"));

        for changed in [
            digest(
                &arkret_identifiers::SessionGrantSecret::from_bytes([12; 32]),
                "ak:did_core:web:agent.example",
                1,
                "ak:did_core:web:service.example",
                "did:web:agent.example#runtime-key-1",
            ),
            digest(
                &arkret_identifiers::SessionGrantSecret::from_bytes([11; 32]),
                "ak:did_core:web:other-agent.example",
                1,
                "ak:did_core:web:service.example",
                "did:web:agent.example#runtime-key-1",
            ),
            digest(
                &arkret_identifiers::SessionGrantSecret::from_bytes([11; 32]),
                "ak:did_core:web:agent.example",
                2,
                "ak:did_core:web:service.example",
                "did:web:agent.example#runtime-key-1",
            ),
            digest(
                &arkret_identifiers::SessionGrantSecret::from_bytes([11; 32]),
                "ak:did_core:web:agent.example",
                1,
                "ak:did_core:web:other-service.example",
                "did:web:agent.example#runtime-key-1",
            ),
            digest(
                &arkret_identifiers::SessionGrantSecret::from_bytes([11; 32]),
                "ak:did_core:web:agent.example",
                1,
                "ak:did_core:web:service.example",
                "did:web:agent.example#runtime-key-2",
            ),
        ] {
            assert_ne!(changed, base);
        }
    }
}

#[cfg(test)]
mod participation_overlay_tests {
    use wiremock::matchers::{body_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    #[tokio::test]
    async fn authenticated_owner_read_replaces_observation_and_rejects_wrong_agent() {
        let server = MockServer::start().await;
        let endpoint = server.uri().parse().unwrap();
        let station = DidCoreId::new("ak:did_core:web:owner.example").unwrap();
        crate::services::station_trust::shared().insert_for_test(&endpoint, station.as_str());
        let config = ArkretConfig {
            stations: vec![coauth_config::StationConfig {
                name: "owner".into(),
                endpoint,
                internal_authority_shared_secret: Some(coauth_config::ClientSecret::Value(
                    "owner-credential".into(),
                )),
                embedded_webvh_registration_bearer: None,
                trust_domain: Some("ak:trust_domain:owner.example".into()),
            }],
            ..ArkretConfig::default()
        };
        let agent = DidCoreId::new("ak:did_core:web:agent.example").unwrap();
        let controller = DidCoreId::new("ak:did_core:web:controller.example").unwrap();
        let accounts = (
            arkret_wire::AccountId::new(agent.clone(), station.clone()),
            arkret_wire::AccountId::new(controller.clone(), station),
        );
        Mock::given(method("POST"))
            .and(path("/_coland/account-authority/agent-participation/read"))
            .and(header("authorization", "Bearer owner-credential"))
            .and(body_json(&accounts))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"agent_id":agent,"participation_entries":[]}),
                ),
            )
            .expect(1)
            .mount(&server)
            .await;
        let client = reqwest::Client::new();
        assert_eq!(
            fetch_agent_participation_overlay(&client, &config, &agent, &controller)
                .await
                .unwrap(),
            serde_json::json!([])
        );
        server.reset().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                serde_json::json!({"agent_id":controller,"participation_entries":[]}),
            ))
            .expect(1)
            .mount(&server)
            .await;
        assert!(
            fetch_agent_participation_overlay(&client, &config, &agent, &controller)
                .await
                .is_err()
        );
        let mut missing = config;
        missing.stations[0].internal_authority_shared_secret = None;
        assert!(
            fetch_agent_participation_overlay(&client, &missing, &agent, &controller)
                .await
                .is_err()
        );
    }
}
