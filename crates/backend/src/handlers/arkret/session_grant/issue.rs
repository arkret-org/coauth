use arkret_identifiers::DidCoreId;
use arkret_models_collaboration::session_grant_bodies::RecoverySessionGrantRequestBody;
use arkret_models_collaboration::session_grants::{
    AgentSessionGrantRequestBody, HumanSessionGrantRequestBody, SessionGrantRequestBody,
    SessionGrantResponseBody,
};
use coauth_data::user::PrincipalDidRepository as _;
use coauth_data::{
    LocalAccountId, NewSessionGrantOperation, RepositoryAccess as _, SessionGrantCommitOutcome,
    SessionGrantOperation, SessionGrantReserveOutcome,
};
use salvo::prelude::*;

use super::*;
use crate::handlers::arkret::canonical_response::ArkretCanonicalJson;
use crate::handlers::arkret::*;
use crate::services::session_grant::{
    AgentGrantIssuance, HumanGrantIssuance, RecoveryGrantIssuance, SessionGrantError,
    SessionGrantIssuanceSeed, commit_session_grant_issuance,
    issue_recovery_session_grant_for_audience, issue_session_grant_for_audience,
    mint_agent_session_grant,
};
use crate::services::station_trust::owning_station_id_for;

fn exact_session_grant_intent(
    body: &SessionGrantRequestBody,
) -> Result<serde_json::Value, ArkretRouteError> {
    // The complete canonical body is frozen. Fresh HTTP DPoP stays outside it.
    Ok(serde_json::to_value(body)?)
}

async fn reserve_issue_operation(
    depot: &Depot,
    body: &SessionGrantRequestBody,
    holder_jkt: &str,
    expires_at_cap: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<Result<SessionGrantOperation, Vec<u8>>, ArkretRouteError> {
    let exact_request = exact_session_grant_intent(body)?;
    let canonical_intent = arkret_canonical::canonical_json_bytes(&serde_json::json!({
        "request": exact_request,
        "holder_jkt": holder_jkt,
    }))
    .map_err(|error| {
        ArkretRouteError::coded(
            StatusCode::UNPROCESSABLE_ENTITY,
            arkret_wire::ErrorCode::SCHEMA_VIOLATION,
            format!("session-grant request canonicalization failed: {error}"),
        )
    })?;
    let canonical_intent_digest: [u8; 32] = arkret_canonical::sha256_bytes(&canonical_intent);
    let (proof_kind, identity_material, ttl_cap) = match body {
        SessionGrantRequestBody::Human(request) => (
            arkret_models_identity::SessionGrantProofKind::AccountHandoff,
            serde_json::json!({
                "proof_kind": "account_handoff",
                "account_id": request.accepted_device_possession_proof.account_id,
                "request_id": request.accepted_device_possession_proof.request_id,
            }),
            None,
        ),
        SessionGrantRequestBody::Recovery(request) => (
            arkret_models_identity::SessionGrantProofKind::AccountHandoff,
            serde_json::json!({
                "proof_kind": "account_handoff_recovery_session",
                "account_id": arkret_wire::AccountId::new(request.principal_id.clone(), request.audience_id.clone()),
                "request_id": request.request_id,
            }),
            Some(chrono::Duration::minutes(15)),
        ),
        SessionGrantRequestBody::Agent(request) => (
            arkret_models_identity::SessionGrantProofKind::AgentKeyProof,
            serde_json::json!({
                "proof_kind": "agent_key_proof",
                "principal_id": request.principal_id,
                "authorization_ref": request.agent_key_authorization_ref,
                "verification_method": request.proof.verification_method,
                "challenge": request.proof.challenge,
            }),
            Some(crate::handlers::account::agents::AGENT_SESSION_MAX_TTL),
        ),
    };
    let identity_bytes = arkret_canonical::canonical_json_bytes(&identity_material)?;
    let request_identity = arkret_canonical::sha256_digest(identity_bytes);
    let clock = crate::handlers::make_clock();
    let now = arkret_canonical::normalize_timestamp_canonical(clock.now());
    let mut grant_ttl = depot.arkret_config()?.session_grant_ttl;
    if let Some(ttl_cap) = ttl_cap {
        grant_ttl = grant_ttl.min(ttl_cap);
    }
    let grant_expires_at = bounded_issue_expiry(now, grant_ttl, expires_at_cap);
    if grant_expires_at <= now {
        return Err(ArkretRouteError::coded(
            StatusCode::UNAUTHORIZED,
            arkret_wire::ErrorCode::FAILED_PRECONDITION,
            "account handoff expires before a recovery session grant can be issued",
        ));
    }
    // Tombstones must outlive both the issued credential and ordinary delayed
    // retry horizons. A committed operation can still retain its canonical
    // outcome longer in storage policy; this is the minimum requested here.
    let retained_until = now + depot.arkret_config()?.session_grant_ttl + chrono::Duration::days(7);
    let issuer_id = owning_station_id_for(&depot.arkret_config()?);
    let mut rng = crate::handlers::make_rng();
    let mut repo = depot.repo().await?;
    let reserved = repo
        .oauth_session_grant()
        .reserve_operation(
            &mut rng,
            &*clock,
            NewSessionGrantOperation {
                issuer_id,
                operation: coauth_data::SessionGrantOperationDescriptor::Issue,
                proof_kind: Some(proof_kind),
                request_identity: &request_identity,
                canonical_intent_digest,
                canonical_intent: &canonical_intent,
                target_session_grant_id: None,
                grant_not_before: Some(now),
                grant_expires_at: Some(grant_expires_at),
                retained_until,
            },
        )
        .await?;

    match reserved {
        SessionGrantReserveOutcome::Reserved(operation) => {
            if let SessionGrantRequestBody::Agent(agent) = body {
                validate_agent_before_reservation(depot, &mut repo, agent, holder_jkt).await?;
            }
            // The reservation must be durable before any OIDC code, handoff or
            // agent proof can be consumed in a later transaction.
            repo.save().await?;
            Ok(Ok(operation))
        }
        SessionGrantReserveOutcome::Replay(operation) => {
            let outcome = retained_issue_outcome(&mut repo, operation, now).await?;
            repo.cancel().await.ok();
            Ok(Err(outcome))
        }
        SessionGrantReserveOutcome::Pending(operation)
            if operation.state == coauth_data::SessionGrantOperationState::Reserved =>
        {
            repo.cancel().await.ok();
            Ok(Ok(operation))
        }
        SessionGrantReserveOutcome::Pending(_) => {
            repo.cancel().await.ok();
            Err(ArkretRouteError::coded(
                StatusCode::SERVICE_UNAVAILABLE,
                arkret_wire::ErrorCode::SESSION_GRANT_REPLAY_INDETERMINATE,
                "session-grant operation outcome is indeterminate; one-shot proof will not be consumed again",
            ))
        }
        SessionGrantReserveOutcome::Indeterminate(_) => {
            // The repository may have just evicted sensitive replay material
            // while retaining the request-identity tombstone. Commit that
            // transition before surfacing the fail-closed result.
            repo.save().await?;
            Err(ArkretRouteError::coded(
                StatusCode::SERVICE_UNAVAILABLE,
                arkret_wire::ErrorCode::SESSION_GRANT_REPLAY_INDETERMINATE,
                "session-grant operation replay material is unavailable",
            ))
        }
        SessionGrantReserveOutcome::Conflict(_) => {
            repo.cancel().await.ok();
            Err(ArkretRouteError::coded(
                StatusCode::CONFLICT,
                arkret_wire::ErrorCode::DUPLICATE_CONFLICT,
                "request identity was already used with a different canonical intent",
            ))
        }
    }
}

async fn retained_issue_outcome(
    repo: &mut coauth_data::BoxRepository,
    operation: SessionGrantOperation,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Vec<u8>, ArkretRouteError> {
    let grant_id = operation.result_grant_id.as_ref().ok_or_else(|| {
        ArkretRouteError::coded(
            StatusCode::SERVICE_UNAVAILABLE,
            arkret_wire::ErrorCode::SESSION_GRANT_REPLAY_INDETERMINATE,
            "committed issue operation has no result grant identity",
        )
    })?;
    let grant = repo
        .oauth_session_grant()
        .lookup_by_grant_id(&operation.issuer_id, grant_id)
        .await?
        .ok_or_else(|| {
            ArkretRouteError::coded(
                StatusCode::SERVICE_UNAVAILABLE,
                arkret_wire::ErrorCode::SESSION_GRANT_REPLAY_INDETERMINATE,
                "committed issue operation result grant is no longer provable",
            )
        })?;
    if grant.expires_at <= now {
        return Err(ArkretRouteError::session_grant_replay_expired(
            grant.grant_id,
        ));
    }
    if grant.lifecycle_state != coauth_data::SessionGrantLifecycleState::Active {
        let state = super::replay_terminal_state(grant.lifecycle_state)
            .expect("lifecycle state checked to be terminal above");
        return Err(ArkretRouteError::session_grant_replay_terminal(
            grant.grant_id,
            state,
        ));
    }
    let outcome = operation.canonical_outcome.ok_or_else(|| {
        ArkretRouteError::coded(
            StatusCode::SERVICE_UNAVAILABLE,
            arkret_wire::ErrorCode::SESSION_GRANT_REPLAY_INDETERMINATE,
            "committed session-grant operation has no retained canonical outcome",
        )
    })?;
    Ok(outcome)
}

// ── Canonical Account Authority session-grant issuance ─────────────
//
// Human issuance consumes a Bound AccountHandoff plus an accepted-device PoP.
// Agent issuance is a separate scoped request variant. OIDC authorization
// codes are consumed only by AccountHandoff creation.

/// `POST /_arkret/gate/account/session-grants` — canonical session-grant
/// issuance. Returns the SDK `SessionGrantResponseBody`.
#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(request_body = crate::salvo_utils::OpenApiObject, responses((status_code = 200, description = "Accepted", body = arkret_models_identity::SessionGrantResponseBody))))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub async fn issue_session_grant_endpoint(
    req: &mut Request,
    depot: &Depot,
) -> Result<ArkretCanonicalJson, ArkretRouteError> {
    let raw_body: serde_json::Value = req
        .parse_json()
        .await
        .map_err(|_| ArkretRouteError::BadRequest("invalid json body".into()))?;
    require_principal_id(&raw_body)?;
    let body: SessionGrantRequestBody =
        serde_json::from_value(raw_body.clone()).map_err(|error| {
            ArkretRouteError::coded(
                StatusCode::UNPROCESSABLE_ENTITY,
                arkret_wire::ErrorCode::SCHEMA_VIOLATION,
                error.to_string(),
            )
        })?;
    body.validate().map_err(|error| {
        ArkretRouteError::coded(
            StatusCode::UNPROCESSABLE_ENTITY,
            arkret_wire::ErrorCode::SCHEMA_VIOLATION,
            error.to_string(),
        )
    })?;
    match body {
        SessionGrantRequestBody::Agent(agent) => {
            let dpop_binding = extract_kickoff_dpop(req, depot).await?;
            let binding = require_agent_key_proof_dpop_binding(dpop_binding)?;
            let request = SessionGrantRequestBody::Agent(agent.clone());
            let operation = match reserve_issue_operation(depot, &request, &binding.jkt, None)
                .await?
            {
                Ok(operation) => operation,
                Err(outcome) => {
                    let replay_deadline =
                        validate_issue_replay_caller(depot, &outcome, &binding.jkt, None).await?;
                    consume_agent_replay_dpop(depot, &binding, replay_deadline).await?;
                    return Ok(ArkretCanonicalJson(outcome));
                }
            };
            Box::pin(issue_agent_key_proof_session_grant(
                req, depot, binding, &agent, operation,
            ))
            .await
        }
        SessionGrantRequestBody::Human(human) => {
            let (handoff_token, dpop) =
                super::super::account_handoff::verify_account_handoff_holder_without_lookup(
                    req, depot,
                )?;
            let request = SessionGrantRequestBody::Human(human.clone());
            let operation = match reserve_issue_operation(depot, &request, &dpop.jkt, None).await? {
                Ok(operation) => operation,
                Err(outcome) => {
                    let replay_deadline = validate_issue_replay_caller(
                        depot,
                        &outcome,
                        &dpop.jkt,
                        Some(&handoff_token),
                    )
                    .await?;
                    consume_recovery_dpop_jti(depot, &dpop, replay_deadline).await?;
                    return Ok(ArkretCanonicalJson(outcome));
                }
            };
            validate_human_issue_proof_before_reservation(&human, &handoff_token, &dpop.jkt)?;
            Box::pin(issue_account_handoff_session_grant(
                depot,
                &human,
                handoff_token,
                dpop,
                operation,
            ))
            .await
        }
        SessionGrantRequestBody::Recovery(recovery) => {
            let (handoff_token, dpop) =
                super::super::account_handoff::verify_account_handoff_holder_without_lookup(
                    req, depot,
                )?;
            let handoff_expires_at = validate_recovery_handoff_request_before_reservation(
                depot,
                &handoff_token,
                &dpop.jkt,
                &recovery,
            )
            .await?;
            let request = SessionGrantRequestBody::Recovery(recovery.clone());
            let operation =
                match reserve_issue_operation(depot, &request, &dpop.jkt, Some(handoff_expires_at))
                    .await?
                {
                    Ok(operation) => operation,
                    Err(outcome) => {
                        let replay_deadline = validate_issue_replay_caller(
                            depot,
                            &outcome,
                            &dpop.jkt,
                            Some(&handoff_token),
                        )
                        .await?;
                        consume_recovery_dpop_jti(depot, &dpop, replay_deadline).await?;
                        return Ok(ArkretCanonicalJson(outcome));
                    }
                };
            Box::pin(issue_recovery_session_grant(
                depot,
                &recovery,
                handoff_token,
                dpop,
                operation,
            ))
            .await
        }
    }
}

async fn validate_issue_replay_caller(
    depot: &Depot,
    outcome: &[u8],
    holder_jkt: &str,
    handoff_token: Option<&str>,
) -> Result<chrono::DateTime<chrono::Utc>, ArkretRouteError> {
    let response: SessionGrantResponseBody = serde_json::from_slice(outcome)?;
    let config = depot.arkret_config()?;
    let issuer = owning_station_id_for(&config);
    let clock = crate::handlers::make_clock();
    let now = clock.now();
    let mut repo = depot.read_repo().await?;
    let grant = repo
        .oauth_session_grant()
        .lookup_by_grant_id(&issuer, &response.session_grant_id)
        .await?
        .ok_or_else(|| {
            ArkretRouteError::Unauthorized("exact replay grant is unavailable".into())
        })?;
    if grant.session_grant != response.session_grant
        || grant.metadata.account_id != response.account_id
    {
        return Err(ArkretRouteError::Internal(
            "retained response does not match its issuer record".into(),
        ));
    }
    let mut replay_deadline = grant.expires_at;
    if let Some(token) = handoff_token {
        let handoff = repo
            .account_handoff()
            .get_by_token(token, now)
            .await?
            .ok_or_else(|| {
                ArkretRouteError::Unauthorized(
                    "exact replay requires current AccountHandoff authentication".into(),
                )
            })?;
        super::super::account_handoff::enforce_handoff_operation(
            &handoff,
            arkret_models_identity::AccountHandoffAllowedOperation::IssueSessionGrant,
        )?;
        replay_deadline = replay_deadline.min(handoff.expires_at);
        if handoff.cnf_jkt != holder_jkt
            || handoff.audience_id != grant.audience_id.as_str()
            || handoff.local_account_id.to_string() != grant.local_account_id.as_str()
        {
            return Err(ArkretRouteError::Unauthorized(
                "exact replay AccountHandoff belongs to another account or holder".into(),
            ));
        }
        let session_id = handoff.browser_session_id.ok_or_else(|| {
            ArkretRouteError::Unauthorized("AccountHandoff has no browser session".into())
        })?;
        let session = repo
            .browser_session()
            .lookup(session_id)
            .await?
            .ok_or_else(|| {
                ArkretRouteError::Unauthorized("AccountHandoff session is unavailable".into())
            })?;
        if session.user.id != handoff.local_account_id || session.finished_at.is_some() {
            return Err(ArkretRouteError::Unauthorized(
                "AccountHandoff session has ended".into(),
            ));
        }
    }
    repo.cancel().await?;
    let intent = arkret_identifiers::Hash::new(arkret_canonical::canonical_sha256(
        &grant.metadata.grant_ref(),
    )?)?;
    Ok(
        acquire_current_replay_authority(depot, &grant, holder_jkt, intent, now)
            .await?
            .min(replay_deadline),
    )
}

fn require_recovery_candidate_policy(
    depot: &Depot,
    status: arkret_models_collaboration::objects::account_status::AccountStatus,
) -> Result<(), ArkretRouteError> {
    let policy = depot.arkret_config()?;
    if !crate::services::account_handoff::recovery_candidate_status_allowed(
        status,
        policy.allow_recovery_reactivation,
        policy.allow_restricted_recovery_candidates,
    ) {
        return Err(ArkretRouteError::coded(StatusCode::FORBIDDEN, if status == arkret_models_collaboration::objects::account_status::AccountStatus::ErasurePending { arkret_wire::ErrorCode::ACCOUNT_ERASED } else { arkret_wire::ErrorCode::FAILED_PRECONDITION }, "current account lifecycle or local policy forbids a restricted recovery candidate"));
    }
    Ok(())
}

async fn validate_recovery_handoff_request_before_reservation(
    depot: &Depot,
    handoff_token: &str,
    holder_jkt: &str,
    body: &RecoverySessionGrantRequestBody,
) -> Result<chrono::DateTime<chrono::Utc>, ArkretRouteError> {
    use coauth_data::storage::user::BrowserSessionRepository as _;
    use coauth_data::user::UserRepository as _;

    let clock = crate::handlers::make_clock();
    let now = arkret_canonical::normalize_timestamp_canonical(clock.now());
    let mut repo = depot.read_repo().await?;
    let handoff = repo
        .account_handoff()
        .get_active_by_token(handoff_token, now)
        .await?
        .ok_or_else(|| {
            ArkretRouteError::coded(
                StatusCode::UNAUTHORIZED,
                arkret_wire::ErrorCode::FAILED_PRECONDITION,
                "account handoff is no longer active for recovery session issuance",
            )
        })?;
    super::super::account_handoff::enforce_handoff_operation(
        &handoff,
        arkret_models_identity::AccountHandoffAllowedOperation::IssueSessionGrant,
    )?;
    if handoff.cnf_jkt != holder_jkt || handoff.audience_id != body.audience_id.as_str() {
        repo.cancel().await.ok();
        return Err(ArkretRouteError::coded(
            StatusCode::UNAUTHORIZED,
            arkret_wire::ErrorCode::SIGNATURE_INVALID,
            "recovery request does not match the AccountHandoff holder or audience_id",
        ));
    }
    let user = repo
        .user()
        .lookup(handoff.local_account_id)
        .await?
        .ok_or(ArkretRouteError::NotFound)?;
    require_recovery_candidate_policy(depot, user.status)?;
    repo.principal_did()
        .get_for_user_and_audience(&user, &handoff.audience_id)
        .await?
        .filter(|binding| binding.principal_id == body.principal_id)
        .ok_or_else(|| {
            ArkretRouteError::coded(
                StatusCode::NOT_FOUND,
                arkret_wire::ErrorCode::PRINCIPAL_UNKNOWN,
                "recovery request principal is not bound to the authenticated account",
            )
        })?;
    let browser_session_id = handoff.browser_session_id.ok_or_else(|| {
        ArkretRouteError::coded(
            StatusCode::UNAUTHORIZED,
            arkret_wire::ErrorCode::FAILED_PRECONDITION,
            "account handoff has no authenticated browser session",
        )
    })?;
    repo.browser_session()
        .lookup(browser_session_id)
        .await?
        .filter(|session| session.user.id == user.id && session.finished_at.is_none())
        .ok_or_else(|| {
            ArkretRouteError::coded(
                StatusCode::UNAUTHORIZED,
                arkret_wire::ErrorCode::FAILED_PRECONDITION,
                "account handoff browser session is no longer active",
            )
        })?;
    let expires_at = handoff.expires_at;
    repo.cancel().await.ok();
    Ok(expires_at)
}

async fn consume_recovery_dpop_jti(
    depot: &Depot,
    dpop: &arkret_signatures::dpop::VerifiedDpopProof,
    replay_deadline: chrono::DateTime<chrono::Utc>,
) -> Result<(), ArkretRouteError> {
    let clock = crate::handlers::make_clock();
    let now = arkret_canonical::normalize_timestamp_canonical(clock.now());
    let mut repo = depot.repo().await?;
    if !repo
        .dpop_replay()
        .consume_jti(crate::services::dpop::dpop_replay_record(
            &dpop.claims.jti,
            now,
        ))
        .await?
    {
        repo.cancel().await.ok();
        return Err(ArkretRouteError::coded(
            StatusCode::UNAUTHORIZED,
            arkret_wire::ErrorCode::SIGNATURE_INVALID,
            "reason_code=proof_invalid; handoff DPoP JTI was already consumed",
        ));
    }
    let valid_through = crate::services::dpop::verified_proof_valid_through(dpop)
        .map_err(|error| grant_proof_invalid(error.to_string()))?;
    let checked_at = clock.now();
    let final_window = (|| {
        require_current_authority_fresh(replay_deadline, checked_at)?;
        require_outer_dpop_fresh(valid_through, checked_at)?;
        Ok::<(), ArkretRouteError>(())
    })();
    if let Err(error) = final_window {
        repo.cancel().await.ok();
        return Err(error);
    }
    repo.save().await?;
    Ok(())
}

/// Exchange a server-authoritative Bound account handoff for a Standard
/// session on an already-authorized device.
///
/// OIDC is consumed when the handoff is created. This branch deliberately
/// does not perform another OIDC exchange: the handoff identifies the account,
/// its holder key signs this request, and the Station independently
/// gates the requested durable device against revocation.
fn validate_human_issue_proof_before_reservation(
    body: &HumanSessionGrantRequestBody,
    handoff_token: &str,
    holder_jkt: &str,
) -> Result<(), ArkretRouteError> {
    let proof = &body.accepted_device_possession_proof;
    let now = arkret_canonical::normalize_timestamp_canonical(chrono::Utc::now());
    if proof.issued_at > now + chrono::Duration::minutes(5) || proof.expires_at <= now {
        return Err(ArkretRouteError::coded(
            StatusCode::UNAUTHORIZED,
            arkret_wire::ReasonCode::PROOF_INVALID,
            "reason_code=proof_invalid; accepted-device issue proof is outside its validity window",
        ));
    }
    if proof.holder_jkt != holder_jkt {
        return Err(ArkretRouteError::coded(
            StatusCode::UNAUTHORIZED,
            arkret_wire::ReasonCode::PROOF_INVALID,
            "reason_code=proof_invalid; accepted-device proof holder key does not match DPoP",
        ));
    }
    let handoff_digest =
        arkret_identifiers::Hash::new(arkret_canonical::sha256_digest(handoff_token.as_bytes()))?;
    if proof.account_handoff_grant_digest != handoff_digest {
        return Err(ArkretRouteError::coded(
            StatusCode::UNAUTHORIZED,
            arkret_wire::ReasonCode::PROOF_INVALID,
            "reason_code=proof_invalid; accepted-device proof does not bind the presented AccountHandoff",
        ));
    }
    Ok(())
}

async fn issue_account_handoff_session_grant(
    depot: &Depot,
    body: &HumanSessionGrantRequestBody,
    handoff_token: String,
    dpop: arkret_signatures::dpop::VerifiedDpopProof,
    operation: SessionGrantOperation,
) -> Result<ArkretCanonicalJson, ArkretRouteError> {
    use arkret_models_identity::{AccountHandoffAllowedOperation, SessionGrantProofKind};
    use coauth_data::storage::user::BrowserSessionRepository as _;
    use coauth_data::user::{PrincipalDidRepository as _, UserRepository as _};

    let proof_invalid = |message: &str| {
        ArkretRouteError::coded(
            StatusCode::UNAUTHORIZED,
            arkret_wire::ErrorCode::SIGNATURE_INVALID,
            format!("reason_code=proof_invalid; {message}"),
        )
    };
    let proof = &body.accepted_device_possession_proof;
    let clock = crate::handlers::make_clock();
    let now = arkret_canonical::normalize_timestamp_canonical(clock.now());
    let proof_expires_at = proof.expires_at;

    // Read and validate prerequisites, then release the transaction before the
    // cross-service device revocation check.
    let mut repo = depot.repo().await?;
    let handoff = repo
        .account_handoff()
        .get_active_by_token(&handoff_token, now)
        .await?
        .ok_or_else(|| {
            ArkretRouteError::coded(
                StatusCode::UNAUTHORIZED,
                arkret_wire::ErrorCode::FAILED_PRECONDITION,
                "account handoff is no longer active for session issuance",
            )
        })?;
    super::super::account_handoff::enforce_handoff_operation(
        &handoff,
        AccountHandoffAllowedOperation::IssueSessionGrant,
    )?;
    if dpop.jkt != handoff.cnf_jkt || proof.audience_id.as_str() != handoff.audience_id {
        repo.cancel().await.ok();
        return Err(proof_invalid(
            "AccountHandoff holder key or audience_id does not match",
        ));
    }
    let user = repo
        .user()
        .lookup(handoff.local_account_id)
        .await?
        .ok_or(ArkretRouteError::NotFound)?;
    let expected_account_subject = super::super::account_handoff::account_subject(
        &owning_station_id_for(&depot.arkret_config()?),
        user.id,
    )?;
    if proof.account_subject != expected_account_subject {
        repo.cancel().await.ok();
        return Err(proof_invalid(
            "accepted-device proof account subject_id does not match AccountHandoff",
        ));
    }
    let binding = repo
        .principal_did()
        .get_for_user_and_audience(&user, &handoff.audience_id)
        .await?
        .filter(|binding| binding.principal_id == proof.account_id.principal_id)
        .ok_or_else(|| {
            ArkretRouteError::coded(
                StatusCode::NOT_FOUND,
                arkret_wire::ErrorCode::PRINCIPAL_UNKNOWN,
                "principal binding is missing",
            )
        })?;
    if proof.account_id != binding.account_id {
        repo.cancel().await.ok();
        return Err(proof_invalid(
            "accepted-device proof account_id does not match the accepted AccountHandoff binding",
        ));
    }
    let browser_session_id = handoff.browser_session_id.ok_or_else(|| {
        ArkretRouteError::coded(
            StatusCode::UNAUTHORIZED,
            arkret_wire::ErrorCode::FAILED_PRECONDITION,
            "account handoff has no authenticated browser session",
        )
    })?;
    let browser_session = repo
        .browser_session()
        .lookup(browser_session_id)
        .await?
        .filter(|session| session.user.id == user.id && session.active())
        .ok_or_else(|| {
            ArkretRouteError::coded(
                StatusCode::UNAUTHORIZED,
                arkret_wire::ErrorCode::FAILED_PRECONDITION,
                "account handoff browser session is no longer active",
            )
        })?;
    let handoff_id = handoff.id;
    let handoff_local_account_id = handoff.local_account_id;
    let handoff_audience = handoff.audience_id.clone();
    let handoff_cnf_jkt = handoff.cnf_jkt.clone();
    let handoff_expires_at = handoff.expires_at;
    repo.cancel().await.ok();

    let device_id = proof.device_id.clone();
    let device_admission = acquire_private_current_device_admission(
        depot,
        &binding.account_id,
        device_id.clone(),
        arkret_wire::DeviceRevocationDeniedAction::SessionGrantIssueOrRefresh,
        None,
        Some(arkret_wire::AcceptedDevicePossessionProof::Issue(
            proof.clone(),
        )),
        proof.session_intent_digest.clone(),
        now,
    )
    .await?;
    let admission_deadline = proof_expires_at
        .min(handoff_expires_at)
        .min(device_admission.expires_at());
    let dpop_valid_through = crate::services::dpop::verified_proof_valid_through(&dpop)
        .map_err(|error| proof_invalid(&error.to_string()))?;
    let device_binding = device_admission.binding;
    let issuance_seed = SessionGrantIssuanceSeed::from_operation(&operation)?;
    let granted_scope = arkret_models_identity::STANDARD_INITIAL_SESSION_GRANT_OPERATIONS
        .map(|operation| operation.as_str().to_owned())
        .to_vec();
    let material = issue_session_grant_for_audience(
        &issuance_seed,
        &depot.arkret_config()?,
        HumanGrantIssuance {
            browser_session: &browser_session,
            session_public_key: crate::services::dpop::session_public_jwk(&dpop.public_jwk)?,
            audience_id: DidCoreId::new(handoff_audience.clone())?,
            device_id: device_id.clone(),
            scopes: granted_scope,
            subject_override: Some(&binding.principal_id),
            account_id: &binding.account_id,
            dpop_jkt: dpop.jkt.clone(),
            device_binding,
            proof_kind: SessionGrantProofKind::AccountHandoff,
        },
    )
    .map_err(map_session_grant_material_error)?;
    let wire_outcome = SessionGrantResponseBody {
        issuer_id: material.issuer_id.clone(),
        account_id: material.account_id.clone(),
        device_id: Some(device_id),
        session_grant: material.session_grant.clone(),
        expires_at: material.expires_at_timestamp,
        session_grant_id: material.grant_id.clone(),
        session_public_key: arkret_models_identity::CanonicalSessionPublicJwk::new(
            &material.session_public_key,
        )?,
        audience_id: proof.audience_id.clone(),
        granted_scope: material.scopes.clone(),
        previous_session_grant_id: None,
    };
    let canonical_outcome = arkret_canonical::canonical_json_bytes(&wire_outcome)?;

    // Commit the issuer_id-ledger operation, handoff consumption and HTTP DPoP
    // JTI in one transaction so response loss can replay the exact canonical
    // outcome. Do not consume either one-time credential before the ledger
    // tells us this transaction owns the commit: a final-ledger race or an
    // indeterminate result must roll this transaction back intact.
    let mut rng = crate::handlers::make_rng();
    let mut repo = depot.repo().await?;
    let current_handoff = repo
        .account_handoff()
        .get_active_by_token(&handoff_token, now)
        .await?
        .filter(|current| {
            current.id == handoff_id
                && current.local_account_id == handoff_local_account_id
                && current.audience_id == handoff_audience
                && current.cnf_jkt == handoff_cnf_jkt
        })
        .ok_or_else(|| {
            ArkretRouteError::coded(
                StatusCode::UNAUTHORIZED,
                arkret_wire::ErrorCode::FAILED_PRECONDITION,
                "account handoff changed or was consumed before session commit",
            )
        })?;
    let checkpoint = serde_json::json!({
        "kind": "account_handoff",
        "handoff_grant_id": handoff_id.to_string(),
        "dpop_jti_digest": crate::services::dpop::dpop_jti_digest(&dpop.claims.jti),
    });
    let committed = commit_session_grant_issuance(
        &mut repo,
        &mut rng,
        &*clock,
        crate::services::session_grant::IssuanceCommit {
            operation_id: operation.id,
            proof: coauth_data::SessionGrantProofAuthorization {
                authorization_ref: &format!("account-handoff:{handoff_id}"),
                checkpoint: &checkpoint,
                proof_expires_at: admission_deadline,
            },
            canonical_outcome: &canonical_outcome,
            browser_session_id: Some(browser_session_id),
            material: &material,
        },
    )
    .await?;
    match committed {
        SessionGrantCommitOutcome::Committed(_) => {
            if !repo
                .account_handoff()
                .consume_grant(&current_handoff, now)
                .await?
            {
                repo.cancel().await.ok();
                return Err(ArkretRouteError::coded(
                    StatusCode::UNAUTHORIZED,
                    arkret_wire::ErrorCode::FAILED_PRECONDITION,
                    "account handoff was already consumed",
                ));
            }
            if !repo
                .dpop_replay()
                .consume_jti(crate::services::dpop::dpop_replay_record(
                    &dpop.claims.jti,
                    now,
                ))
                .await?
            {
                repo.cancel().await.ok();
                return Err(proof_invalid("handoff DPoP JTI was already consumed"));
            }
            let checked_at = clock.now();
            let final_window = (|| {
                require_current_authority_fresh(admission_deadline, checked_at)?;
                require_outer_dpop_fresh(dpop_valid_through, checked_at)?;
                Ok::<(), ArkretRouteError>(())
            })();
            if let Err(error) = final_window {
                repo.cancel().await.ok();
                return Err(error);
            }
            repo.save().await?;
            Ok(ArkretCanonicalJson(canonical_outcome))
        }
        SessionGrantCommitOutcome::Replay(operation) => {
            repo.cancel().await?;
            let bytes = operation.canonical_outcome.ok_or_else(|| {
                ArkretRouteError::coded(
                    StatusCode::SERVICE_UNAVAILABLE,
                    arkret_wire::ErrorCode::SESSION_GRANT_REPLAY_INDETERMINATE,
                    "replayed handoff issuance has no canonical outcome",
                )
            })?;
            let replay_deadline =
                validate_issue_replay_caller(depot, &bytes, &dpop.jkt, Some(&handoff_token))
                    .await?;
            consume_recovery_dpop_jti(depot, &dpop, replay_deadline).await?;
            Ok(ArkretCanonicalJson(bytes))
        }
        SessionGrantCommitOutcome::AuthorizationExpired(_) => {
            repo.cancel().await?;
            Err(ArkretRouteError::coded(
                StatusCode::UNAUTHORIZED,
                arkret_wire::ErrorCode::UNAUTHENTICATED,
                "issuer authorization expired before first acceptance",
            ))
        }
        SessionGrantCommitOutcome::Indeterminate(_) => {
            repo.cancel().await.ok();
            Err(ArkretRouteError::coded(
                StatusCode::SERVICE_UNAVAILABLE,
                arkret_wire::ErrorCode::SESSION_GRANT_REPLAY_INDETERMINATE,
                "handoff session issuance outcome is indeterminate",
            ))
        }
    }
}

async fn issue_recovery_session_grant(
    depot: &Depot,
    body: &RecoverySessionGrantRequestBody,
    handoff_token: String,
    dpop: arkret_signatures::dpop::VerifiedDpopProof,
    operation: SessionGrantOperation,
) -> Result<ArkretCanonicalJson, ArkretRouteError> {
    use coauth_data::storage::user::BrowserSessionRepository as _;
    use coauth_data::user::UserRepository as _;

    let proof_invalid = |message: &str| {
        ArkretRouteError::coded(
            StatusCode::UNAUTHORIZED,
            arkret_wire::ErrorCode::SIGNATURE_INVALID,
            format!("reason_code=proof_invalid; {message}"),
        )
    };
    let clock = crate::handlers::make_clock();
    let now = arkret_canonical::normalize_timestamp_canonical(clock.now());
    let mut repo = depot.repo().await?;
    let handoff = repo
        .account_handoff()
        .get_active_by_token(&handoff_token, now)
        .await?
        .ok_or_else(|| {
            ArkretRouteError::coded(
                StatusCode::UNAUTHORIZED,
                arkret_wire::ErrorCode::FAILED_PRECONDITION,
                "account handoff is no longer active for recovery session issuance",
            )
        })?;
    super::super::account_handoff::enforce_handoff_operation(
        &handoff,
        arkret_models_identity::AccountHandoffAllowedOperation::IssueSessionGrant,
    )?;
    if dpop.jkt != handoff.cnf_jkt || body.audience_id.as_str() != handoff.audience_id {
        repo.cancel().await.ok();
        return Err(proof_invalid(
            "AccountHandoff holder key or audience_id does not match recovery request",
        ));
    }
    let user = repo
        .user()
        .lookup(handoff.local_account_id)
        .await?
        .ok_or(ArkretRouteError::NotFound)?;
    require_recovery_candidate_policy(depot, user.status)?;
    let binding = repo
        .principal_did()
        .get_for_user_and_audience(&user, &handoff.audience_id)
        .await?
        .filter(|binding| binding.principal_id == body.principal_id)
        .ok_or_else(|| {
            ArkretRouteError::coded(
                StatusCode::NOT_FOUND,
                arkret_wire::ErrorCode::PRINCIPAL_UNKNOWN,
                "principal binding is missing",
            )
        })?;
    let browser_session_id = handoff.browser_session_id.ok_or_else(|| {
        ArkretRouteError::coded(
            StatusCode::UNAUTHORIZED,
            arkret_wire::ErrorCode::FAILED_PRECONDITION,
            "account handoff has no authenticated browser session",
        )
    })?;
    let browser_session = repo
        .browser_session()
        .lookup(browser_session_id)
        .await?
        .filter(|session| session.user.id == user.id && session.finished_at.is_none())
        .ok_or_else(|| {
            ArkretRouteError::coded(
                StatusCode::UNAUTHORIZED,
                arkret_wire::ErrorCode::FAILED_PRECONDITION,
                "account handoff browser session is no longer active",
            )
        })?;
    let handoff_id = handoff.id;
    let handoff_local_account_id = handoff.local_account_id;
    let handoff_audience = handoff.audience_id.clone();
    let handoff_cnf_jkt = handoff.cnf_jkt.clone();
    let handoff_expires_at = handoff.expires_at;
    repo.cancel().await.ok();

    let issuance_seed = SessionGrantIssuanceSeed::from_operation(&operation)?;
    let dpop_valid_through = crate::services::dpop::verified_proof_valid_through(&dpop)
        .map_err(|error| proof_invalid(&error.to_string()))?;
    if issuance_seed.expires_at > handoff_expires_at {
        return Err(ArkretRouteError::coded(
            StatusCode::UNAUTHORIZED,
            arkret_wire::ErrorCode::FAILED_PRECONDITION,
            "recovery session grant would outlive its AccountHandoff",
        ));
    }
    let granted_scope = arkret_models_identity::RECOVERY_SESSION_GRANT_OPERATIONS
        .map(str::to_owned)
        .to_vec();
    let material = issue_recovery_session_grant_for_audience(
        &issuance_seed,
        &depot.arkret_config()?,
        RecoveryGrantIssuance {
            session_public_key: crate::services::dpop::session_public_jwk(&dpop.public_jwk)?,
            audience_id: DidCoreId::new(handoff_audience.clone())?,
            device_id: body.device_id.clone(),
            scopes: granted_scope,
            subject_id: &binding.principal_id,
            local_account_id: LocalAccountId::new(handoff_local_account_id.to_string())?,
            account_id: &binding.account_id,
            dpop_jkt: dpop.jkt.clone(),
        },
    )
    .map_err(map_session_grant_material_error)?;
    let wire_outcome = SessionGrantResponseBody {
        issuer_id: material.issuer_id.clone(),
        account_id: material.account_id.clone(),
        device_id: Some(body.device_id.clone()),
        session_grant: material.session_grant.clone(),
        expires_at: material.expires_at_timestamp,
        session_grant_id: material.grant_id.clone(),
        session_public_key: arkret_models_identity::CanonicalSessionPublicJwk::new(
            &material.session_public_key,
        )?,
        audience_id: body.audience_id.clone(),
        granted_scope: material.scopes.clone(),
        previous_session_grant_id: None,
    };
    let canonical_outcome = arkret_canonical::canonical_json_bytes(&wire_outcome)?;

    let mut rng = crate::handlers::make_rng();
    let commit_now = arkret_canonical::normalize_timestamp_canonical(clock.now());
    let mut repo = depot.repo().await?;
    let current_user = repo
        .user()
        .lookup_for_gate(handoff_local_account_id)
        .await?
        .ok_or(ArkretRouteError::NotFound)?;
    require_recovery_candidate_policy(depot, current_user.status)?;
    let current_handoff = repo
        .account_handoff()
        .get_active_by_token(&handoff_token, commit_now)
        .await?
        .filter(|current| {
            current.id == handoff_id
                && current.local_account_id == handoff_local_account_id
                && current.audience_id == handoff_audience
                && current.cnf_jkt == handoff_cnf_jkt
        })
        .ok_or_else(|| {
            ArkretRouteError::coded(
                StatusCode::UNAUTHORIZED,
                arkret_wire::ErrorCode::FAILED_PRECONDITION,
                "account handoff changed or was consumed before recovery grant commit",
            )
        })?;
    let checkpoint = serde_json::json!({
        "kind": "account_handoff_recovery_session",
        "handoff_grant_id": current_handoff.id.to_string(),
        "dpop_jti_digest": crate::services::dpop::dpop_jti_digest(&dpop.claims.jti),
    });
    let committed = commit_session_grant_issuance(
        &mut repo,
        &mut rng,
        &*clock,
        crate::services::session_grant::IssuanceCommit {
            operation_id: operation.id,
            proof: coauth_data::SessionGrantProofAuthorization {
                authorization_ref: &format!("account-handoff-recovery:{handoff_id}"),
                checkpoint: &checkpoint,
                proof_expires_at: handoff_expires_at,
            },
            canonical_outcome: &canonical_outcome,
            browser_session_id: Some(browser_session.id),
            material: &material,
        },
    )
    .await?;
    match committed {
        SessionGrantCommitOutcome::Committed(_) => {
            if !repo
                .dpop_replay()
                .consume_jti(crate::services::dpop::dpop_replay_record(
                    &dpop.claims.jti,
                    commit_now,
                ))
                .await?
            {
                repo.cancel().await.ok();
                return Err(proof_invalid("handoff DPoP JTI was already consumed"));
            }
            let checked_at = clock.now();
            let final_window = (|| {
                require_current_authority_fresh(handoff_expires_at, checked_at)?;
                require_outer_dpop_fresh(dpop_valid_through, checked_at)?;
                Ok::<(), ArkretRouteError>(())
            })();
            if let Err(error) = final_window {
                repo.cancel().await.ok();
                return Err(error);
            }
            repo.save().await?;
            Ok(ArkretCanonicalJson(canonical_outcome))
        }
        SessionGrantCommitOutcome::Replay(operation) => {
            repo.cancel().await?;
            let bytes = operation.canonical_outcome.ok_or_else(|| {
                ArkretRouteError::coded(
                    StatusCode::SERVICE_UNAVAILABLE,
                    arkret_wire::ErrorCode::SESSION_GRANT_REPLAY_INDETERMINATE,
                    "replayed recovery issuance has no canonical outcome",
                )
            })?;
            let replay_deadline =
                validate_issue_replay_caller(depot, &bytes, &dpop.jkt, Some(&handoff_token))
                    .await?;
            consume_recovery_dpop_jti(depot, &dpop, replay_deadline).await?;
            Ok(ArkretCanonicalJson(bytes))
        }
        SessionGrantCommitOutcome::AuthorizationExpired(_) => {
            repo.cancel().await?;
            Err(ArkretRouteError::coded(
                StatusCode::UNAUTHORIZED,
                arkret_wire::ErrorCode::UNAUTHENTICATED,
                "issuer authorization expired before first acceptance",
            ))
        }
        SessionGrantCommitOutcome::Indeterminate(_) => {
            repo.cancel().await.ok();
            Err(ArkretRouteError::coded(
                StatusCode::SERVICE_UNAVAILABLE,
                arkret_wire::ErrorCode::SESSION_GRANT_REPLAY_INDETERMINATE,
                "recovery grant issuance outcome is indeterminate",
            ))
        }
    }
}

async fn extract_kickoff_dpop(
    req: &Request,
    depot: &Depot,
) -> Result<Option<crate::handlers::account::auth::DpopSessionBinding>, ArkretRouteError> {
    let url_builder = depot.url_builder()?;
    crate::handlers::account::auth::extract_dpop_binding_for_kickoff_without_replay(
        req,
        depot,
        &url_builder,
    )
    .map_err(|error| grant_proof_invalid(format!("invalid grant-binding DPoP proof: {error}")))
}

fn require_agent_key_proof_dpop_binding(
    binding: Option<crate::handlers::account::auth::DpopSessionBinding>,
) -> Result<crate::handlers::account::auth::DpopSessionBinding, ArkretRouteError> {
    let binding = binding.ok_or_else(|| {
        ArkretRouteError::coded(
            StatusCode::UNAUTHORIZED,
            arkret_wire::ErrorCode::DID_PROOF_REQUIRED,
            "agent_key_proof session grant requires a grant-binding DPoP proof",
        )
    })?;
    Ok(binding)
}

fn grant_proof_invalid(message: impl Into<String>) -> ArkretRouteError {
    ArkretRouteError::CodedDetailed {
        status: StatusCode::UNAUTHORIZED,
        code: arkret_wire::ErrorCode::SIGNATURE_INVALID,
        message: message.into(),
        details: vec![(
            "reason_code",
            serde_json::Value::String(arkret_wire::ReasonCode::PROOF_INVALID.to_owned()),
        )],
    }
}

fn agent_session_rejection(
    rejection: crate::handlers::account::agents::AgentAuthRejection,
) -> ArkretRouteError {
    match rejection.reason_code() {
        Some(reason) => ArkretRouteError::CodedDetailed {
            status: rejection.http_status(),
            code: rejection.code(),
            message: rejection.code().to_owned(),
            details: vec![("reason_code", serde_json::Value::String(reason.to_owned()))],
        },
        None => {
            ArkretRouteError::coded(rejection.http_status(), rejection.code(), rejection.code())
        }
    }
}

fn verify_agent_body_dpop(
    holder_jkt: &str,
    body: &arkret_models_collaboration::session_grants::SessionGrantDpopBindingProof,
    method: &str,
    target: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<arkret_signatures::dpop::VerifiedDpopProof, ArkretRouteError> {
    let verified = crate::services::dpop::DpopVerifier::verify_without_replay(
        &body.proof_jwt,
        method,
        target,
        now,
        None,
    )
    .map_err(|error| grant_proof_invalid(format!("invalid initial holder proof: {error}")))?;
    if verified.jkt != holder_jkt {
        return Err(grant_proof_invalid(
            "initial and current holder keys differ",
        ));
    }
    Ok(verified)
}

async fn consume_agent_replay_dpop(
    depot: &Depot,
    binding: &crate::handlers::account::auth::DpopSessionBinding,
    replay_deadline: chrono::DateTime<chrono::Utc>,
) -> Result<(), ArkretRouteError> {
    let mut repo = depot.repo().await?;
    if !repo
        .dpop_replay()
        .consume_jti(crate::services::dpop::dpop_replay_record(
            &binding.jti,
            crate::handlers::make_clock().now(),
        ))
        .await?
    {
        repo.cancel().await.ok();
        return Err(grant_proof_invalid(
            "agent HTTP DPoP JTI was already consumed",
        ));
    }
    let checked_at = crate::handlers::make_clock().now();
    let final_window = (|| {
        require_current_authority_fresh(replay_deadline, checked_at)?;
        require_outer_dpop_fresh(binding.valid_through, checked_at)?;
        Ok::<(), ArkretRouteError>(())
    })();
    if let Err(error) = final_window {
        repo.cancel().await.ok();
        return Err(error);
    }
    repo.save().await?;
    Ok(())
}

async fn validate_agent_before_reservation(
    depot: &Depot,
    repo: &mut coauth_data::BoxRepository,
    body: &AgentSessionGrantRequestBody,
    holder_jkt: &str,
) -> Result<(), ArkretRouteError> {
    use crate::handlers::account::agents::{
        authenticate_agent_issue_proof, enforce_authoritative_agent_lifecycle,
    };
    let config = depot.arkret_config()?;
    let keyring = depot.keyring()?;
    let urls = depot.url_builder()?;
    let clock = crate::handlers::make_clock();
    let target = urls
        .http_base()
        .join("_arkret/gate/account/session-grants")
        .map_err(|error| ArkretRouteError::BadRequest(error.to_string()))?;
    verify_agent_body_dpop(
        holder_jkt,
        &body.dpop_binding_proof,
        "POST",
        target.as_str(),
        clock.now(),
    )?;
    let reject = agent_session_rejection;
    let view = enforce_authoritative_agent_lifecycle(
        &depot.http_client()?,
        &config,
        &keyring,
        body.principal_id.as_str(),
    )
    .await
    .map_err(reject)?;
    authenticate_agent_issue_proof(
        repo,
        &*clock,
        &urls,
        &config,
        &depot.encrypter()?,
        &view,
        body,
    )
    .await
    .map(|_| ())
    .map_err(reject)
}

/// AKP-0008 §4.6 agent runtime authentication branch. Validates the
/// `agent_key_proof`, intersects scope, and mints a ≤ 15-minute device-bound
/// session grant. Returns the SDK `SessionGrantResponseBody` with the
/// `scope_details` overlay. Human-approval and fail-closed rejections surface
/// as structured errors.
async fn issue_agent_key_proof_session_grant(
    req: &mut Request,
    depot: &Depot,
    dpop_binding: crate::handlers::account::auth::DpopSessionBinding,
    body: &AgentSessionGrantRequestBody,
    operation: SessionGrantOperation,
) -> Result<ArkretCanonicalJson, ArkretRouteError> {
    use crate::handlers::account::agents::{
        AgentSessionProofError, enforce_authoritative_agent_lifecycle, validate_agent_session_proof,
    };

    let url_builder = depot.url_builder()?;
    let arkret_config = depot.arkret_config()?;
    let keyring = depot.keyring()?;
    let http_client = depot.http_client()?;
    let clock = crate::handlers::make_clock();
    let mut rng = crate::handlers::make_rng();

    // Serialize proof consumption with completion: a concurrent exact retry
    // observes the committed outcome before rechecking the original body proof.
    let mut repo = depot.repo().await?;
    let operation = repo
        .oauth_session_grant()
        .lock_operation(operation.id)
        .await?;
    if operation.state == coauth_data::SessionGrantOperationState::Committed {
        let bytes = retained_issue_outcome(&mut repo, operation, clock.now()).await?;
        repo.cancel().await.ok();
        let replay_deadline =
            validate_issue_replay_caller(depot, &bytes, &dpop_binding.jkt, None).await?;
        consume_agent_replay_dpop(depot, &dpop_binding, replay_deadline).await?;
        return Ok(ArkretCanonicalJson(bytes));
    }
    if operation.state != coauth_data::SessionGrantOperationState::Reserved {
        return Err(ArkretRouteError::coded(
            StatusCode::SERVICE_UNAVAILABLE,
            arkret_wire::ErrorCode::SESSION_GRANT_REPLAY_INDETERMINATE,
            "agent operation is no longer available for issuance",
        ));
    }

    let header_dpop_raw = crate::services::dpop::dpop_header_from_request(req)
        .ok_or_else(|| grant_proof_invalid("agent DPoP header missing"))?;
    let reuse_header_dpop =
        header_dpop_raw.as_bytes() == body.dpop_binding_proof.proof_jwt.as_bytes();
    let (body_dpop_jti, body_dpop_valid_through) = if reuse_header_dpop {
        (dpop_binding.jti.clone(), dpop_binding.valid_through)
    } else {
        let body_dpop = verify_agent_body_dpop(
            &dpop_binding.jkt,
            &body.dpop_binding_proof,
            req.method().as_str(),
            &crate::services::dpop::dpop_htu(&url_builder.http_base(), req),
            clock.now(),
        )?;
        if body_dpop.claims.jti == dpop_binding.jti {
            repo.cancel().await.ok();
            return Err(grant_proof_invalid(
                "distinct Agent DPoP proofs share a JTI",
            ));
        }
        let valid_through = crate::services::dpop::verified_proof_valid_through(&body_dpop)
            .map_err(|error| grant_proof_invalid(error.to_string()))?;
        (body_dpop.claims.jti, valid_through)
    };

    let agent_id = body.principal_id.as_str();
    let authoritative_agent = match enforce_authoritative_agent_lifecycle(
        &http_client,
        &arkret_config,
        &keyring,
        agent_id,
    )
    .await
    {
        Ok(view) => view,
        Err(rejection) => {
            repo.cancel().await.ok();
            return Err(agent_session_rejection(rejection));
        }
    };
    let admission_deadline = current_agent_key_expiry(&authoritative_agent)?
        .map_or(body.proof.expires_at, |expiry| {
            expiry.min(body.proof.expires_at)
        });
    let mut authorization = match validate_agent_session_proof(
        &mut repo,
        &mut rng,
        &*clock,
        &url_builder,
        &arkret_config,
        &depot.encrypter()?,
        &authoritative_agent,
        body,
        &operation,
        &http_client,
    )
    .await
    {
        Ok(authorization) => authorization,
        Err(AgentSessionProofError::Rejection(rejection)) => {
            if matches!(
                rejection,
                crate::handlers::account::agents::AgentAuthRejection::PolicyUnavailable
            ) {
                repo.cancel().await.ok();
            } else {
                repo.oauth_session_grant()
                    .discard_unissued_agent_operation(operation.id)
                    .await?;
                repo.save().await?;
            }
            return Err(agent_session_rejection(rejection));
        }
        Err(AgentSessionProofError::HumanApprovalRequired(approval)) => {
            repo.oauth_session_grant()
                .discard_unissued_agent_operation(operation.id)
                .await?;
            repo.save().await?;
            return Err(ArkretRouteError::HumanApprovalRequired(approval));
        }
    };

    let audience_id = body.proof.audience_id.clone();
    let participation = crate::handlers::account::agents::fetch_agent_participation_overlay(
        &http_client,
        &arkret_config,
        &authorization.agent_id,
        &authorization.controller_principal_id,
    )
    .await
    .map_err(agent_session_rejection)?;
    crate::handlers::account::agents::apply_agent_participation_overlay(
        &mut authorization.scope_details,
        participation,
    )
    .map_err(agent_session_rejection)?;

    // Controller lifecycle gate: a deactivated / suspended controller fails
    // closed (AKP-0008 §4.6). Resolve the controller's local user record when
    // the DID maps to a coauth-hosted account. Bind the lookup to an owned
    // value so the sub-repo borrow is released before `repo.cancel()`.
    let controller_binding = repo
        .principal_did()
        .get_by_principal_id_and_audience(
            authorization.controller_principal_id.as_str(),
            audience_id.as_str(),
        )
        .await?
        .ok_or_else(|| {
            ArkretRouteError::coded(
                StatusCode::UNAUTHORIZED,
                arkret_wire::ErrorCode::FAILED_PRECONDITION,
                "accountable controller has no local service account binding",
            )
        })?;
    let controller_user_id = controller_binding.user_id;
    let user = repo.user().lookup(controller_user_id).await?;
    let controller_blocked =
        user.is_none_or(|user| user.locked_at.is_some() || user.deactivated_at.is_some());
    if controller_blocked {
        repo.cancel().await.ok();
        return Err(ArkretRouteError::coded(
            StatusCode::FORBIDDEN,
            arkret_wire::ErrorCode::FAILED_PRECONDITION,
            "accountable controller is deactivated or suspended",
        ));
    }

    // The runtime uses its verified key and current scope without a human
    // browser anchor. Only the committed issuer record authorizes opaque U.
    let session_public_key = serde_json::to_string(&dpop_binding.public_jwk).map_err(|error| {
        ArkretRouteError::Internal(Box::<dyn std::error::Error + Send + Sync>::from(error))
    })?;
    let issuance_seed = SessionGrantIssuanceSeed::from_operation(&operation)?;
    let material = mint_agent_session_grant(
        &issuance_seed,
        &arkret_config,
        AgentGrantIssuance {
            agent_id: &authorization.agent_id,
            local_account_id: LocalAccountId::new(controller_user_id.to_string())?,
            audience_id,
            scopes: authorization.granted_scope.clone(),
            dpop_jkt: dpop_binding.jkt.clone(),
            session_public_key,
            scope_details: authorization.scope_details.clone(),
            agent_key_authorization_ref: body.agent_key_authorization_ref.clone(),
            verification_method: body.proof.verification_method.clone(),
        },
    )
    .map_err(map_session_grant_material_error)?;

    // Grant identity, session key and audience are typed SessionGrantResponseBody
    // fields. Scope details remain only in immutable issuer metadata.
    let grant_id = material.grant_id.clone();
    let wire_audience = material.audience_id.clone();

    let wire_outcome = SessionGrantResponseBody {
        issuer_id: material.issuer_id.clone(),
        account_id: material.account_id.clone(),
        device_id: None,
        session_grant: material.session_grant.clone(),
        expires_at: material.expires_at_timestamp,
        session_grant_id: grant_id,
        session_public_key: arkret_models_identity::CanonicalSessionPublicJwk::new(
            &material.session_public_key,
        )?,
        audience_id: wire_audience,
        granted_scope: material.scopes.clone(),
        previous_session_grant_id: None,
    };
    let canonical_outcome = arkret_canonical::canonical_json_bytes(&wire_outcome)?;
    let checkpoint = serde_json::json!({
        "kind": "agent_key_proof",
        "agent_key_authorization_ref": body.agent_key_authorization_ref,
        "verification_method": body.proof.verification_method,
        "dpop_jti_digest": crate::services::dpop::dpop_jti_digest(&dpop_binding.jti),
    });
    let authorization_ref = format!("agent:{}", body.agent_key_authorization_ref);
    let committed = commit_session_grant_issuance(
        &mut repo,
        &mut rng,
        &*clock,
        crate::services::session_grant::IssuanceCommit {
            operation_id: operation.id,
            proof: coauth_data::SessionGrantProofAuthorization {
                authorization_ref: &authorization_ref,
                checkpoint: &checkpoint,
                proof_expires_at: admission_deadline,
            },
            canonical_outcome: &canonical_outcome,
            browser_session_id: None,
            material: &material,
        },
    )
    .await?;
    match committed {
        SessionGrantCommitOutcome::Committed(_) => {
            let inserted = repo
                .dpop_replay()
                .consume_jti(crate::services::dpop::dpop_replay_record(
                    &dpop_binding.jti,
                    clock.now(),
                ))
                .await?;
            if !inserted {
                repo.cancel().await.ok();
                return Err(grant_proof_invalid("agent DPoP JTI was already consumed"));
            }
            if !reuse_header_dpop
                && !repo
                    .dpop_replay()
                    .consume_jti(crate::services::dpop::dpop_replay_record(
                        &body_dpop_jti,
                        clock.now(),
                    ))
                    .await?
            {
                repo.cancel().await.ok();
                return Err(grant_proof_invalid(
                    "initial holder DPoP was already consumed",
                ));
            }
            let checked_at = clock.now();
            let final_window = (|| {
                require_current_authority_fresh(admission_deadline, checked_at)?;
                require_outer_dpop_fresh(dpop_binding.valid_through, checked_at)?;
                require_outer_dpop_fresh(body_dpop_valid_through, checked_at)?;
                Ok::<(), ArkretRouteError>(())
            })();
            if let Err(error) = final_window {
                repo.cancel().await.ok();
                return Err(error);
            }
            repo.save().await?;
            super::super::test_chaos::maybe_delay_post_commit(
                "session_grant_issue_post_commit_pre_response",
                &operation.request_identity,
            )
            .await;
            Ok(ArkretCanonicalJson(canonical_outcome))
        }
        SessionGrantCommitOutcome::Replay(operation) => {
            repo.cancel().await.ok();
            let bytes = operation.canonical_outcome.ok_or_else(|| {
                ArkretRouteError::coded(
                    StatusCode::SERVICE_UNAVAILABLE,
                    arkret_wire::ErrorCode::SESSION_GRANT_REPLAY_INDETERMINATE,
                    "replayed agent operation has no canonical outcome",
                )
            })?;
            let replay_deadline =
                validate_issue_replay_caller(depot, &bytes, &dpop_binding.jkt, None).await?;
            consume_agent_replay_dpop(depot, &dpop_binding, replay_deadline).await?;
            Ok(ArkretCanonicalJson(bytes))
        }
        SessionGrantCommitOutcome::AuthorizationExpired(_) => {
            repo.cancel().await?;
            Err(ArkretRouteError::coded(
                StatusCode::UNAUTHORIZED,
                arkret_wire::ErrorCode::UNAUTHENTICATED,
                "issuer authorization expired before first acceptance",
            ))
        }
        SessionGrantCommitOutcome::Indeterminate(_) => {
            repo.cancel().await.ok();
            Err(ArkretRouteError::coded(
                StatusCode::SERVICE_UNAVAILABLE,
                arkret_wire::ErrorCode::SESSION_GRANT_REPLAY_INDETERMINATE,
                "agent issuance outcome is indeterminate",
            ))
        }
    }
}

fn require_principal_id(raw_body: &serde_json::Value) -> Result<(), ArkretRouteError> {
    let top_level = raw_body
        .get("principal_id")
        .and_then(serde_json::Value::as_str);
    let human_proof = raw_body
        .get("accepted_device_possession_proof")
        .and_then(|proof| proof.get("account_id"))
        .and_then(|account| account.get("principal_id"))
        .and_then(serde_json::Value::as_str);
    if top_level
        .or(human_proof)
        .is_none_or(|principal_id| principal_id.trim().is_empty())
    {
        return Err(ArkretRouteError::coded(
            StatusCode::NOT_FOUND,
            arkret_wire::ErrorCode::PRINCIPAL_UNKNOWN,
            "principal_unknown",
        ));
    }
    Ok(())
}

fn map_session_grant_material_error(error: SessionGrantError) -> ArkretRouteError {
    match error {
        SessionGrantError::PrincipalUnknown => ArkretRouteError::coded(
            StatusCode::NOT_FOUND,
            arkret_wire::ErrorCode::PRINCIPAL_UNKNOWN,
            "principal_unknown",
        ),
        other => ArkretRouteError::Internal(Box::new(other)),
    }
}

pub(crate) fn map_oidc_exchange_error(
    error: crate::handlers::account::auth::oidc_bridge::OidcExchangeError,
) -> ArkretRouteError {
    if error.code == arkret_wire::ErrorCode::INTERNAL_ERROR {
        return ArkretRouteError::Internal(Box::<dyn std::error::Error + Send + Sync>::from(
            error.message,
        ));
    }
    let (status, code) = match error.code {
        arkret_wire::ReasonCode::PROOF_INVALID
        | "invalid_authorization_code"
        | "invalid_client" => (
            StatusCode::UNAUTHORIZED,
            arkret_wire::ReasonCode::PROOF_INVALID,
        ),
        "invalid_audience" => (
            StatusCode::BAD_REQUEST,
            arkret_wire::ErrorCode::AUDIENCE_MISMATCH,
        ),
        "invalid_request" => (
            StatusCode::UNPROCESSABLE_ENTITY,
            arkret_wire::ErrorCode::SCHEMA_VIOLATION,
        ),
        "invalid_discovery_binding" => (
            StatusCode::CONFLICT,
            arkret_wire::ErrorCode::FAILED_PRECONDITION,
        ),
        "upstream_link_required" => (
            StatusCode::FORBIDDEN,
            arkret_wire::ErrorCode::CLAIM_REQUIRED,
        ),
        "principal_unknown" => (
            StatusCode::NOT_FOUND,
            arkret_wire::ErrorCode::PRINCIPAL_UNKNOWN,
        ),
        code @ (arkret_wire::ErrorCode::DEVICE_REVOCATION_PENDING
        | arkret_wire::ErrorCode::DEVICE_REVOKED) => (StatusCode::CONFLICT, code),
        // Account lifecycle statuses are context-dependent: the Spec registry
        // splits them per entry point, and issuance is the
        // `session_issuance_or_refresh` context. Read the split from the
        // generated table rather than restating it here.
        "account_locked" | "account_suspended" | "account_deactivated" | "account_erased" => {
            let code = arkret_wire::ErrorCode::from_wire(error.code)
                .expect("account lifecycle codes are registered");
            (
                super::account_lifecycle_status(
                    code,
                    arkret_wire::ErrorStatusContext::SessionIssuanceOrRefresh,
                ),
                code.as_str(),
            )
        }
        "account_unavailable" | "principal_account_registration_failed" => (
            StatusCode::SERVICE_UNAVAILABLE,
            arkret_wire::ErrorCode::SERVICE_UNAVAILABLE,
        ),
        "session_grant_denied" => (StatusCode::FORBIDDEN, arkret_wire::ErrorCode::POLICY_DENIED),
        _ => (
            StatusCode::UNPROCESSABLE_ENTITY,
            arkret_wire::ErrorCode::SCHEMA_VIOLATION,
        ),
    };
    let message = if error.code == code {
        error.message
    } else {
        format!("reason_code={}; {}", error.code, error.message)
    };
    ArkretRouteError::coded(status, code, message)
}

fn bounded_issue_expiry(
    now: chrono::DateTime<chrono::Utc>,
    ttl: chrono::Duration,
    cap: Option<chrono::DateTime<chrono::Utc>>,
) -> chrono::DateTime<chrono::Utc> {
    // Freeze the same canonical precision before both reservation and signing.
    // PostgreSQL handoff timestamps may contain microseconds; rounding down
    // preserves the authority's expiry bound without changing frozen material.
    arkret_canonical::normalize_timestamp_canonical(
        cap.map_or(now + ttl, |cap| (now + ttl).min(cap)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arkret_key_bridge::sdk_signing_key_from_seed_bytes;
    use crate::handlers::account::auth::DpopSessionBinding;
    use crate::handlers::account::auth::oidc_bridge::OidcExchangeError;

    #[test]
    fn recovery_handoff_expiry_is_frozen_at_signed_precision() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-09-08T01:00:00.123Z")
            .unwrap()
            .to_utc();
        let cap = chrono::DateTime::parse_from_rfc3339("2026-09-08T01:05:00.456789Z")
            .unwrap()
            .to_utc();
        let reserved = bounded_issue_expiry(now, chrono::Duration::minutes(15), Some(cap));
        assert!(reserved <= cap);
        assert_eq!(reserved.timestamp_subsec_nanos(), 456_000_000);
        let seed = SessionGrantIssuanceSeed::new(
            arkret_identifiers::SessionGrantId::new_v7_at(1_794_657_600_000),
            arkret_identifiers::SessionGrantSecret::from_bytes([0x23; 32]),
            "expiry-regression-session",
            now,
            reserved,
        )
        .unwrap();
        assert_eq!(
            seed.expires_at, reserved,
            "reservation and metadata expiry must be identical"
        );
    }

    fn assert_coded(error: ArkretRouteError, expected_status: StatusCode, expected_code: &str) {
        match error {
            ArkretRouteError::Coded { status, code, .. }
            | ArkretRouteError::CodedDetailed { status, code, .. } => {
                assert_eq!(status, expected_status);
                assert_eq!(code, expected_code);
            }
            other => panic!("expected coded error, got {other:?}"),
        }
    }

    fn unwrap_binding_error(
        result: Result<DpopSessionBinding, ArkretRouteError>,
    ) -> ArkretRouteError {
        match result {
            Ok(_) => panic!("expected DPoP binding rejection"),
            Err(error) => error,
        }
    }

    #[test]
    fn oidc_exchange_binding_errors_surface_as_proof_invalid() {
        let err = map_oidc_exchange_error(OidcExchangeError {
            code: "invalid_authorization_code",
            message: "authorization code was already exchanged".to_owned(),
        });

        match err {
            ArkretRouteError::Coded {
                status,
                code,
                message,
            } => {
                assert_eq!(status, StatusCode::UNAUTHORIZED);
                assert_eq!(code, arkret_wire::ReasonCode::PROOF_INVALID);
                assert!(message.contains("reason_code=invalid_authorization_code"));
            }
            other => panic!("expected coded error, got {other:?}"),
        }
    }

    #[test]
    fn oidc_internal_errors_use_the_environment_aware_internal_renderer() {
        let error = map_oidc_exchange_error(OidcExchangeError {
            code: arkret_wire::ErrorCode::INTERNAL_ERROR,
            message: "upstream database detail".to_owned(),
        });

        match error {
            ArkretRouteError::Internal(source) => {
                assert_eq!(source.to_string(), "upstream database detail");
            }
            other => panic!("expected internal error, got {other:?}"),
        }
    }

    #[test]
    fn missing_principal_binding_is_exact_principal_unknown_not_found() {
        for error in [
            require_principal_id(&serde_json::json!({}))
                .expect_err("missing principal_id must fail"),
            map_session_grant_material_error(SessionGrantError::PrincipalUnknown),
            map_oidc_exchange_error(OidcExchangeError {
                code: "principal_unknown",
                message: "principal_unknown".to_owned(),
            }),
        ] {
            match error {
                ArkretRouteError::Coded {
                    status,
                    code,
                    message,
                } => {
                    assert_eq!(status, StatusCode::NOT_FOUND);
                    assert_eq!(code, arkret_wire::ErrorCode::PRINCIPAL_UNKNOWN);
                    assert_eq!(message, "principal_unknown");
                }
                other => panic!("expected coded principal_unknown error, got {other:?}"),
            }
        }
    }

    #[test]
    fn issuance_lifecycle_errors_use_context_specific_statuses() {
        for (code, expected_status, expected_wire_code) in [
            (
                "account_locked",
                StatusCode::FORBIDDEN,
                arkret_wire::ErrorCode::ACCOUNT_LOCKED,
            ),
            (
                "account_suspended",
                StatusCode::FORBIDDEN,
                arkret_wire::ErrorCode::ACCOUNT_SUSPENDED,
            ),
            (
                "account_deactivated",
                StatusCode::FORBIDDEN,
                arkret_wire::ErrorCode::ACCOUNT_DEACTIVATED,
            ),
            (
                "account_erased",
                StatusCode::UNAUTHORIZED,
                arkret_wire::ErrorCode::ACCOUNT_ERASED,
            ),
        ] {
            let error = map_oidc_exchange_error(OidcExchangeError {
                code,
                message: code.to_owned(),
            });
            assert_coded(error, expected_status, expected_wire_code);
        }
    }

    #[test]
    fn agent_key_proof_session_grant_requires_dpop_header_binding() {
        let err = unwrap_binding_error(require_agent_key_proof_dpop_binding(None));

        assert_coded(
            err,
            StatusCode::UNAUTHORIZED,
            arkret_wire::ErrorCode::DID_PROOF_REQUIRED,
        );
    }

    #[test]
    fn agent_key_proof_session_grant_rejects_mismatched_body_dpop_binding() {
        let err = match verify_agent_body_dpop(
            "test-jkt",
            &arkret_models_collaboration::session_grants::SessionGrantDpopBindingProof {
                proof_jwt: "body.proof.jwt".to_owned(),
            },
            "POST",
            "https://auth.example/_arkret/gate/account/session-grants",
            chrono::Utc::now(),
        ) {
            Err(error) => error,
            Ok(_) => panic!("invalid body proof accepted"),
        };

        assert_coded(
            err,
            StatusCode::UNAUTHORIZED,
            arkret_wire::ErrorCode::SIGNATURE_INVALID,
        );
    }
    #[test]
    fn agent_body_dpop_accepts_fresh_header_from_same_holder_and_rejects_other_holder() {
        use arkret_models_collaboration::session_grants::SessionGrantDpopBindingProof;
        use arkret_signatures::dpop::{DpopProofRequest, build_dpop_proof};
        let key = sdk_signing_key_from_seed_bytes(&[0x73; 32]);
        let other_key = sdk_signing_key_from_seed_bytes(&[0x74; 32]);
        let now = chrono::Utc::now();
        let target = "https://auth.example/_arkret/gate/account/session-grants";
        let original = build_dpop_proof(
            &DpopProofRequest::new("POST", target)
                .issued_at(now)
                .jti("original"),
            &key,
        )
        .unwrap();
        let fresh = build_dpop_proof(
            &DpopProofRequest::new("POST", target)
                .issued_at(now)
                .jti("fresh"),
            &key,
        )
        .unwrap();
        assert_ne!(original.proof_jwt, fresh.proof_jwt);
        let header = crate::services::dpop::DpopVerifier::verify_without_replay(
            &fresh.proof_jwt,
            "POST",
            target,
            now,
            None,
        )
        .unwrap();
        let body = SessionGrantDpopBindingProof {
            proof_jwt: original.proof_jwt,
        };
        let verified = verify_agent_body_dpop(&header.jkt, &body, "POST", target, now).unwrap();
        assert_eq!(verified.claims.jti, "original");
        assert_eq!(header.claims.jti, "fresh");
        let other = build_dpop_proof(
            &DpopProofRequest::new("POST", target)
                .issued_at(now)
                .jti("other"),
            &other_key,
        )
        .unwrap();
        let error = match verify_agent_body_dpop(&other.jkt, &body, "POST", target, now) {
            Err(error) => error,
            Ok(_) => panic!("different holder accepted"),
        };
        assert_coded(
            error,
            StatusCode::UNAUTHORIZED,
            arkret_wire::ErrorCode::SIGNATURE_INVALID,
        );
    }
}
