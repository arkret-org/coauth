use arkret_canonical::Timestamp;
use arkret_identifiers::DeviceId;
use arkret_models_identity::{
    SessionGrantCredentialClass, SessionGrantHolderBinding, SessionGrantProofKind,
};
use arkret_models_kernel::session_grant_bodies::session_grant_refresh_request_digest;
use arkret_models_kernel::session_grants::{
    HumanSessionGrantRefreshRequestBody, SessionGrantRefreshRequestBody, SessionGrantResponseBody,
};
use coauth_data::{
    LocalAccountId, NewSessionGrantOperation, SessionGrantExactOutcome,
    SessionGrantProofAuthorization, SessionGrantRefreshCommit,
    SessionGrantRefreshOutcome as LedgerRefreshOutcome, SessionGrantReserveOutcome,
};
use salvo::prelude::*;

use super::*;
use crate::handlers::arkret::canonical_response::ArkretCanonicalJson;
use crate::handlers::arkret::*;
use crate::services::session_grant::{
    AgentGrantIssuance, HumanGrantIssuance, SessionGrantIssuanceSeed,
    issue_session_grant_for_audience, mint_agent_session_grant, new_session_grant_record,
};

fn refresh_proof_invalid(message: impl Into<String>) -> ArkretRouteError {
    super::super::account_handoff::proof_invalid(message)
}

fn inactive_predecessor(
    state: coauth_data::SessionGrantLifecycleState,
    before_start: bool,
) -> ArkretRouteError {
    use coauth_data::SessionGrantLifecycleState;
    match state {
        SessionGrantLifecycleState::Superseded => ArkretRouteError::coded(
            StatusCode::BAD_REQUEST,
            arkret_wire::ReasonCode::GRANT_ALREADY_CONSUMED,
            "session grant predecessor was already consumed",
        ),
        SessionGrantLifecycleState::Active if !before_start => {
            ArkretRouteError::RefreshPredecessorExpired
        }
        _ => ArkretRouteError::Unauthorized("session grant predecessor is inactive".to_owned()),
    }
}

fn require_bound_device_id<'a>(
    presented_device_id: Option<&'a str>,
    persisted_device_id: Option<&'a str>,
) -> Result<&'a str, ArkretRouteError> {
    let presented = presented_device_id
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| refresh_proof_invalid("human refresh requires the presented device_id"))?;
    DeviceId::new(presented.to_owned()).map_err(|error| {
        ArkretRouteError::coded(
            StatusCode::BAD_REQUEST,
            arkret_wire::ReasonCode::PARAM_INVALID,
            format!("device_id is not a protocol device identifier: {error}"),
        )
    })?;

    let persisted = persisted_device_id
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            refresh_proof_invalid("session grant has no device_id binding for human refresh")
        })?;
    if presented != persisted {
        return Err(refresh_proof_invalid(
            "presented device_id does not match the persisted session grant binding",
        ));
    }

    Ok(persisted)
}

fn validate_human_refresh_before_reservation(
    body: &HumanSessionGrantRefreshRequestBody,
    session_grant: &arkret_identifiers::SessionGrantSecret,
    prior_grant: &coauth_data::SessionGrant,
    prior_payload: &SessionGrantMetadata,
    holder_jkt: &str,
) -> Result<(), ArkretRouteError> {
    let proof = &body.accepted_device_possession_proof;
    if proof.predecessor_session_grant_ref != prior_grant.metadata.grant_ref()
        || proof.account_id != prior_payload.account_id
        || proof.device_id != body.device_id
        || proof.holder_jkt != holder_jkt
    {
        return Err(refresh_proof_invalid(
            "accepted-device refresh proof does not bind the predecessor, principal, device and holder key",
        ));
    }
    if proof.audience_id != prior_grant.audience_id {
        return Err(ArkretRouteError::coded(
            StatusCode::BAD_REQUEST,
            arkret_wire::ReasonCode::AUDIENCE_MISMATCH,
            "accepted-device refresh proof audience_id must match the session grant audience_id",
        ));
    }
    let audience_id = prior_grant.audience_id.clone();
    let expected_digest = session_grant_refresh_request_digest(
        session_grant,
        &prior_grant.metadata.grant_ref(),
        &prior_payload.account_id.principal_id,
        &body.device_id,
        &audience_id,
        holder_jkt,
    )?;
    if proof.session_intent_digest != expected_digest {
        return Err(refresh_proof_invalid(
            "accepted-device refresh proof session intent digest mismatch",
        ));
    }
    Ok(())
}

fn ensure_refreshable_credential_class(
    credential_class: SessionGrantCredentialClass,
) -> Result<(), ArkretRouteError> {
    if credential_class == SessionGrantCredentialClass::RecoverySession {
        Err(ArkretRouteError::coded(
            StatusCode::CONFLICT,
            arkret_wire::ErrorCode::FAILED_PRECONDITION,
            "recovery_session grants are non-refreshable; recovery completion issues a distinct standard grant",
        ))
    } else {
        Ok(())
    }
}

/// `POST /_arkret/gate/account/session-grants/refresh` — exchange a near-expiry
/// DPoP-bound session grant for a fresh one. The caller MUST present:
///
/// * A `DPoP` header that proves possession of the same key the existing grant is bound to
///   (`cnf.jkt` on the old grant must match the new proof's `jkt`).
/// * The unique Authorization header carries the prior opaque credential. The body binds a fresh
///   human-device DID proof over the soft-logout restore transcript.
#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(request_body = crate::salvo_utils::OpenApiObject, responses((status_code = 200, description = "Accepted", body = arkret_models_identity::SessionGrantResponseBody))))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub async fn refresh_session_grant(
    req: &mut Request,
    depot: &Depot,
) -> Result<ArkretCanonicalJson, ArkretRouteError> {
    use crate::services::dpop::{DpopVerifier, dpop_header_from_request, dpop_htu};

    // 1. DPoP proof must be present — the refresh endpoint is the canonical proof-of-possession
    //    check.
    let dpop_header = dpop_header_from_request(req).ok_or_else(|| {
        // The grant-binding DPoP proof authorizes this operation; its absence is
        // an auth failure, not a malformed body.
        ArkretRouteError::coded(
            StatusCode::UNAUTHORIZED,
            arkret_wire::ReasonCode::DID_PROOF_REQUIRED,
            "session-grant grant-binding DPoP proof required",
        )
    })?;

    let presented_grant =
        crate::services::dpop::dpop_authorization_token(req).ok_or_else(|| {
            ArkretRouteError::Unauthorized(
                "Authorization: DPoP <session_grant> is required".to_owned(),
            )
        })?;
    let session_grant = arkret_identifiers::SessionGrantSecret::new(presented_grant.to_owned())
        .map_err(|error| {
            ArkretRouteError::Unauthorized(format!(
                "Authorization: DPoP <session_grant> is invalid: {error}"
            ))
        })?;

    let body: SessionGrantRefreshRequestBody = req
        .parse_json()
        .await
        .map_err(|_| ArkretRouteError::BadRequest("invalid json body".to_owned()))?;
    let url_builder = depot.url_builder()?;
    let arkret_config = depot.arkret_config()?;
    let keyring = depot.keyring()?;
    let http_client = depot.http_client()?;
    let clock = crate::handlers::make_clock();
    let mut rng = crate::handlers::make_rng();

    let (requested_audience, request_digest) = match &body {
        SessionGrantRefreshRequestBody::Human(request) => (
            request.audience_id.as_ref(),
            &request
                .accepted_device_possession_proof
                .session_intent_digest,
        ),
        SessionGrantRefreshRequestBody::Agent(request) => (
            Some(&request.agent_session_refresh_proof.audience_id),
            &request.agent_session_refresh_proof.request_canonical_digest,
        ),
    };

    // The exact issuer-local record, never token contents, is the metadata authority.
    let issuer_id = crate::services::station_trust::owning_station_id_for(&arkret_config);
    let mut repo = depot.repo().await?;
    let prior_grant = repo
        .oauth_session_grant()
        .lookup_by_secret(&issuer_id, &session_grant)
        .await?
        .ok_or_else(|| {
            ArkretRouteError::coded(
                StatusCode::NOT_FOUND,
                arkret_wire::ReasonCode::SESSION_GRANT_NOT_FOUND,
                "presented opaque session grant was not found",
            )
        })?;
    let prior_payload = prior_grant.metadata.clone();
    prior_payload.validate()?;
    let expected_jkt = prior_payload.cnf_jkt.clone();

    // 3. Verify the DPoP proof against this exact endpoint, with the prior session_grant as the
    //    bound access token (so `ath` MUST match).
    let now = clock.now();
    let htm = req.method().as_str().to_ascii_uppercase();
    let public_base_url = url_builder.http_base();
    let htu = dpop_htu(&public_base_url, req);
    let verification = DpopVerifier::verify_without_replay(
        &dpop_header,
        &htm,
        &htu,
        now,
        Some(session_grant.as_str()),
    )
    .map_err(|error| {
        ArkretRouteError::coded(
            StatusCode::UNAUTHORIZED,
            arkret_wire::ErrorCode::SIGNATURE_INVALID,
            error.to_string(),
        )
    })?;

    DpopVerifier::require_matching_jkt(&verification.jkt, &expected_jkt).map_err(|error| {
        ArkretRouteError::coded(
            StatusCode::UNAUTHORIZED,
            arkret_wire::ErrorCode::SIGNATURE_INVALID,
            error.to_string(),
        )
    })?;
    let dpop_valid_through = crate::services::dpop::verified_proof_valid_through(&verification)
        .map_err(|error| refresh_proof_invalid(error.to_string()))?;

    ensure_refreshable_credential_class(prior_payload.credential_class)?;
    match (&body, prior_payload.proof_kind) {
        (
            SessionGrantRefreshRequestBody::Human(request),
            Some(SessionGrantProofKind::AccountHandoff),
        ) => {
            validate_human_refresh_before_reservation(
                request,
                &session_grant,
                &prior_grant,
                &prior_payload,
                &verification.jkt,
            )?;
        }
        (SessionGrantRefreshRequestBody::Agent(_), Some(SessionGrantProofKind::AgentKeyProof)) => {}
        _ => {
            return Err(ArkretRouteError::coded(
                StatusCode::UNPROCESSABLE_ENTITY,
                arkret_wire::ErrorCode::SCHEMA_VIOLATION,
                "refresh request variant does not match predecessor credential class",
            ));
        }
    }

    if let Some(requested) = requested_audience
        && requested != &prior_grant.audience_id
    {
        return Err(ArkretRouteError::coded(
            StatusCode::BAD_REQUEST,
            arkret_wire::ReasonCode::AUDIENCE_MISMATCH,
            "session-grant rotation MUST NOT change the bound audience_id",
        ));
    }
    let device_id = match (&body, &prior_payload.holder_binding) {
        (
            SessionGrantRefreshRequestBody::Human(request),
            SessionGrantHolderBinding::HumanDevice { .. },
        ) => Some(require_bound_device_id(
            Some(request.device_id.as_str()),
            prior_grant.device_id.as_deref(),
        )?),
        (
            SessionGrantRefreshRequestBody::Agent(request),
            SessionGrantHolderBinding::AgentRuntime {
                agent_id,
                agent_key_authorization_ref,
                verification_method,
            },
        ) if prior_grant.device_id.is_none()
            && request.agent_account_id == prior_payload.account_id
            && &request.agent_key_authorization_ref == agent_key_authorization_ref
            && &request.agent_session_refresh_proof.verification_method == verification_method
            && prior_payload.account_id.principal_id == *agent_id =>
        {
            None
        }
        _ => {
            return Err(refresh_proof_invalid(
                "refresh holder does not match the predecessor grant",
            ));
        }
    };

    body.validate(&session_grant)
        .map_err(|error| refresh_proof_invalid(error.to_string()))?;
    let request_identity = format!(
        "refresh:{}:{}",
        prior_grant.grant_id,
        body.refresh_request_digest()?.as_str()
    );
    let canonical_intent = arkret_canonical::canonical_json_bytes(&body)?;
    let canonical_intent_digest = arkret_canonical::sha256_bytes(&canonical_intent);

    let agent_admission = if let SessionGrantRefreshRequestBody::Agent(agent_request) = &body {
        use arkret_models_collaboration::agent_operations::AgentIssuerAuthorizationStatus;

        use crate::handlers::account::agents::{
            AgentAuthRejection, AgentSessionProofError, fetch_authoritative_agent_view,
            validate_agent_session_refresh_proof, verify_retained_refresh_key,
        };
        let authoritative_agent = match fetch_authoritative_agent_view(
            &http_client,
            &arkret_config,
            &keyring,
            prior_payload.account_id.principal_id.as_str(),
            &agent_request.agent_key_authorization_ref,
        )
        .await
        {
            Ok(view)
                if view
                    .evaluated_authorization
                    .as_ref()
                    .is_some_and(|row| row.status != AgentIssuerAuthorizationStatus::Unknown) =>
            {
                view
            }
            Ok(_) | Err(AgentAuthRejection::ProofInvalid) => {
                let source = repo
                    .oauth_session_grant()
                    .lock_operation(prior_grant.issuance_operation_id)
                    .await?;
                let bound = source.issuer_id == prior_grant.issuer_id
                    && source.result_grant_id.as_ref() == Some(&prior_grant.grant_id)
                    && verify_retained_refresh_key(
                        source.proof_authorization_checkpoint.as_ref(),
                        agent_request,
                    )
                    .is_ok();
                repo.cancel().await.ok();
                return Err(super::issue::agent_session_rejection(if bound {
                    AgentAuthRejection::AgentKeyUnauthorized
                } else {
                    AgentAuthRejection::ProofInvalid
                }));
            }
            Err(rejection) => {
                repo.cancel().await.ok();
                return Err(super::issue::agent_session_rejection(rejection));
            }
        };
        let proof = &agent_request.agent_session_refresh_proof;
        let (authorization, controller_user_id) = match validate_agent_session_refresh_proof(
            &mut repo,
            &*clock,
            &authoritative_agent,
            &depot.encrypter()?,
            &arkret_config,
            &prior_payload,
            &session_grant,
            agent_request,
            proof,
        )
        .await
        {
            Ok(authorization) => authorization,
            Err(AgentSessionProofError::Rejection(rejection)) => {
                repo.cancel().await.ok();
                return Err(super::issue::agent_session_rejection(rejection));
            }
            Err(AgentSessionProofError::HumanApprovalRequired(_)) => {
                repo.cancel().await.ok();
                return Err(refresh_proof_invalid(
                    "Agent session refresh cannot request expanded human-approved scope",
                ));
            }
        };

        if controller_user_id.to_string() != prior_grant.local_account_id.as_str() {
            repo.cancel().await.ok();
            return Err(refresh_proof_invalid(
                "controller account differs from predecessor",
            ));
        }

        Some((
            authoritative_agent,
            authorization,
            controller_user_id,
            proof,
        ))
    } else {
        None
    };

    // Re-read under the same subject lock as commit_refresh. A competing
    // exact request may have received the only successor while we verified
    // the outer proof. Never reserve fresh material on a spent predecessor.
    let locked = repo
        .oauth_session_grant()
        .lock_refresh_predecessor(&prior_grant)
        .await?;
    let existing = repo
        .oauth_session_grant()
        .lookup_operation_by_identity(
            &issuer_id,
            coauth_data::SessionGrantOperationKind::Refresh,
            None,
            &request_identity,
        )
        .await?;
    let retained = existing.as_ref().is_some_and(|operation| {
        matches!(
            operation.state,
            coauth_data::SessionGrantOperationState::Committed
                | coauth_data::SessionGrantOperationState::Evicted
        ) || clock.now() >= operation.retained_until
    });
    // A committed entry already authenticates these exact signed bytes.
    // Replay revalidates the current holder without reapplying proof time.
    let human_admission = if let SessionGrantRefreshRequestBody::Human(human_request) = &body
        && !retained
    {
        let device_id = device_id
            .ok_or_else(|| refresh_proof_invalid("human refresh has no device binding"))?;

        // Resolve the underlying browser session so the new grant lives under the same
        //    authentication context.
        let browser_session_id = prior_grant.browser_session_id.ok_or_else(|| {
            ArkretRouteError::coded(
                StatusCode::UNAUTHORIZED,
                arkret_wire::ReasonCode::SESSION_GRANT_NOT_FOUND,
                "session-grant refresh requires a browser-bound session grant",
            )
        })?;
        let browser_session = repo
            .browser_session()
            .lookup(browser_session_id)
            .await?
            .ok_or_else(|| {
                ArkretRouteError::Internal(Box::<dyn std::error::Error + Send + Sync>::from(
                    "session grant references missing browser session",
                ))
            })?;

        // The browser session is the authentication context the grant chain hangs
        // off. Logout finishes it (sets `finished_at`) but does NOT eagerly revoke
        // outstanding grants — so without this check a logged-out device that still
        // holds the DPoP key could keep rotating its grant and stay signed in
        // forever, defeating logout. Refuse rotation once the session is finished:
        // re-authentication (a fresh browser session) is then required.
        if browser_session.finished_at.is_some() {
            repo.cancel().await?;
            return Err(ArkretRouteError::coded(
                StatusCode::BAD_REQUEST,
                arkret_wire::ReasonCode::SESSION_LOGGED_OUT,
                "underlying browser session is logged out; rotation chain cannot be resumed",
            ));
        }

        // Refresh is the `session_issuance_or_refresh` context, so the per-context
        // status split lives in the Spec registry, not here — this match only picks
        // which code the current account status maps to.
        let lifecycle_code = match browser_session.user.status {
            arkret_models_kernel::objects::account_status::AccountStatus::Locked => {
                Some(arkret_wire::ReasonCode::ACCOUNT_LOCKED)
            }
            arkret_models_kernel::objects::account_status::AccountStatus::Suspended => {
                Some(arkret_wire::ReasonCode::ACCOUNT_SUSPENDED)
            }
            arkret_models_kernel::objects::account_status::AccountStatus::Deactivated => {
                Some(arkret_wire::ReasonCode::ACCOUNT_DEACTIVATED)
            }
            arkret_models_kernel::objects::account_status::AccountStatus::ErasurePending => {
                Some(arkret_wire::ReasonCode::ACCOUNT_ERASED)
            }
            arkret_models_kernel::objects::account_status::AccountStatus::Active => None,
            arkret_models_kernel::objects::account_status::AccountStatus::SoftLoggedOut => {
                repo.cancel().await.ok();
                return Err(ArkretRouteError::coded(
                    StatusCode::BAD_REQUEST,
                    arkret_wire::ReasonCode::SESSION_LOGGED_OUT,
                    "soft-logged-out account must re-authenticate through AccountHandoff issuance",
                ));
            }
        };
        if let Some(code) = lifecycle_code {
            repo.cancel().await?;
            return Err(ArkretRouteError::coded(
                super::account_lifecycle_status(
                    code,
                    arkret_wire::ErrorStatusContext::SessionIssuanceOrRefresh,
                ),
                code,
                "account status forbids session-grant refresh",
            ));
        }

        let principal_binding = repo
            .principal_did()
            .get_by_principal_id_and_audience(
                prior_grant.subject_id.as_str(),
                prior_grant.audience_id.as_str(),
            )
            .await?
            .ok_or_else(|| {
                refresh_proof_invalid("session grant principal authority is unavailable")
            })?;
        principal_binding
            .account_id
            .validate()
            .map_err(|error| refresh_proof_invalid(error.to_string()))?;
        if principal_binding.account_id != prior_payload.account_id
            || principal_binding.user_id != browser_session.user.id
        {
            return Err(refresh_proof_invalid(
                "current session account binding changed",
            ));
        }
        let proof = &human_request.accepted_device_possession_proof;
        let expected_device_binding = prior_payload.device_binding.as_ref().ok_or_else(|| {
            ArkretRouteError::coded(
                StatusCode::CONFLICT,
                arkret_wire::ReasonCode::DEVICE_REVOKED,
                "human session-grant predecessor has no accepted-device binding",
            )
        })?;
        let device_admission = acquire_private_current_device_admission(
            depot,
            &principal_binding.account_id,
            arkret_identifiers::DeviceId::new(device_id.to_owned())?,
            arkret_wire::DeviceRevocationDeniedAction::SessionGrantIssueOrRefresh,
            Some(expected_device_binding),
            Some(arkret_wire::AcceptedDevicePossessionProof::Refresh(
                proof.clone(),
            )),
            proof.session_intent_digest.clone(),
            &*clock,
        )
        .await?;
        let device_deadline = device_admission.expires_at();
        let device_binding = device_admission.binding;
        if &device_binding != expected_device_binding {
            return Err(ArkretRouteError::coded(
                StatusCode::CONFLICT,
                arkret_wire::ReasonCode::DEVICE_REVOKED,
                "device authorization generation changed before refresh",
            ));
        }
        Some((
            browser_session,
            human_request.device_id.clone(),
            proof,
            device_deadline,
            device_binding,
        ))
    } else {
        None
    };
    let now = clock.now();
    require_outer_dpop_fresh(dpop_valid_through, now)?;
    if !retained {
        if locked.lifecycle_state == coauth_data::SessionGrantLifecycleState::Superseded {
            // Only an independently verified, differently signed request can revoke a chain.
            if let Some((_, _, _, deadline, _)) = &human_admission {
                require_current_authority_fresh(*deadline, now)?;
            }
            require_outer_dpop_fresh(dpop_valid_through, clock.now())?;
            if !repo
                .dpop_replay()
                .consume_jti(crate::services::dpop::dpop_replay_record(
                    &verification.claims.jti,
                    clock.now(),
                ))
                .await?
            {
                return Err(refresh_proof_invalid(
                    "refresh DPoP JTI was already consumed",
                ));
            }
            repo.oauth_session_grant()
                .revoke_consumed_chain(&*clock, &locked)
                .await?;
            repo.save().await?;
            return Err(inactive_predecessor(locked.lifecycle_state, false));
        }
        if !locked.is_active(&*clock) {
            repo.cancel().await?;
            return Err(inactive_predecessor(
                locked.lifecycle_state,
                now < locked.metadata.not_before,
            ));
        }
        let valid =
            match &body {
                SessionGrantRefreshRequestBody::Human(request) => {
                    let proof = &request.accepted_device_possession_proof;
                    arkret_wire::ProtocolTimeToleranceScenario::AcceptedDevicePossession
                        .accepts_window(proof.issued_at, proof.expires_at, now)
                }
                SessionGrantRefreshRequestBody::Agent(request) => {
                    request.agent_session_refresh_proof.validate_at(now).is_ok()
                }
            };
        if !valid {
            return Err(refresh_proof_invalid(
                "refresh proof is outside its first-admission validity window",
            ));
        }
    }
    let grant_not_before = arkret_canonical::normalize_timestamp_canonical(now);
    let ttl = if prior_payload.proof_kind == Some(SessionGrantProofKind::AgentKeyProof) {
        arkret_config
            .session_grant_ttl
            .min(crate::handlers::account::agents::AGENT_SESSION_MAX_TTL)
    } else {
        arkret_config.session_grant_ttl
    };
    let mut grant_expires_at = grant_not_before + ttl;
    if let Some((view, ..)) = &agent_admission {
        grant_expires_at = grant_expires_at.min(current_agent_key_expiry(view)?);
        if grant_expires_at <= grant_not_before {
            return Err(super::issue::agent_session_rejection(
                crate::handlers::account::agents::AgentAuthRejection::AgentKeyAuthorizationExpired,
            ));
        }
    }
    let reserved = repo
        .oauth_session_grant()
        .reserve_operation(
            &mut rng,
            &*clock,
            NewSessionGrantOperation {
                issuer_id: prior_payload.issuer_id.clone(),
                operation: coauth_data::SessionGrantOperationDescriptor::Refresh {
                    predecessor_grant_id: prior_grant.grant_id.clone(),
                },
                proof_kind: None,
                request_identity: &request_identity,
                canonical_intent_digest,
                canonical_intent: &canonical_intent,
                target_session_grant_id: Some(&prior_grant.grant_id),
                grant_not_before: Some(grant_not_before),
                grant_expires_at: Some(grant_expires_at),
                retained_until: grant_expires_at + jiff::SignedDuration::from_hours((7) * 24),
            },
        )
        .await?;
    let operation = match reserved {
        SessionGrantReserveOutcome::Reserved(operation) => operation,
        SessionGrantReserveOutcome::Pending(operation)
            if operation.state == coauth_data::SessionGrantOperationState::Reserved =>
        {
            operation
        }
        SessionGrantReserveOutcome::Replay(operation) => {
            repo.cancel().await?;
            return deliver_refresh_replay(depot, operation, &verification, request_digest.clone())
                .await;
        }
        SessionGrantReserveOutcome::Conflict(_) => {
            repo.cancel().await.ok();
            return Err(ArkretRouteError::coded(
                StatusCode::CONFLICT,
                arkret_wire::ErrorCode::DUPLICATE_CONFLICT,
                "refresh request identity conflicts with a different canonical intent",
            ));
        }
        SessionGrantReserveOutcome::Indeterminate(_) => {
            repo.save().await?;
            return Err(ArkretRouteError::coded(
                StatusCode::CONFLICT,
                arkret_wire::ReasonCode::SESSION_GRANT_REPLAY_INDETERMINATE,
                "refresh replay material is unavailable",
            ));
        }
        SessionGrantReserveOutcome::Pending(_) => {
            repo.cancel().await.ok();
            return Err(ArkretRouteError::coded(
                StatusCode::CONFLICT,
                arkret_wire::ReasonCode::SESSION_GRANT_REPLAY_INDETERMINATE,
                "refresh authorization checkpoint is incomplete",
            ));
        }
    };

    // Resolve a concurrent accepted result before checking the original inner
    // proof at a new time. Only this HTTP proof/current qualification is fresh.
    let operation = repo
        .oauth_session_grant()
        .lock_operation(operation.id)
        .await?;
    if operation.state == coauth_data::SessionGrantOperationState::Committed {
        repo.cancel().await?;
        return deliver_refresh_replay(depot, operation, &verification, request_digest.clone())
            .await;
    }
    // Human and Agent commits share the same post-lock time cut and exact
    // replay rules. Roll back the DPoP reservation on every failed admission.
    let finish = async |repo: coauth_data::BoxRepository,
                        result: LedgerRefreshOutcome,
                        bytes: Vec<u8>,
                        proof_deadline: Timestamp,
                        issuer_start: Option<Timestamp>|
           -> Result<ArkretCanonicalJson, ArkretRouteError> {
        let checked_at = clock.now();
        match result {
            LedgerRefreshOutcome::Committed { .. } => {
                if checked_at >= prior_grant.expires_at {
                    repo.cancel().await?;
                    return Err(ArkretRouteError::RefreshPredecessorExpired);
                }
                if checked_at < prior_payload.not_before
                    || issuer_start.is_some_and(|start| checked_at < start)
                {
                    repo.cancel().await?;
                    return Err(refresh_proof_invalid(
                        "issuer clock moved backwards during rotation",
                    ));
                }
                require_current_authority_fresh(proof_deadline, checked_at)?;
                require_outer_dpop_fresh(dpop_valid_through, checked_at)?;
                repo.save().await?;
                super::super::test_chaos::maybe_delay_post_commit(
                    "session_grant_refresh_post_commit_pre_response",
                    &request_identity,
                )
                .await;
                Ok(ArkretCanonicalJson(bytes))
            }
            LedgerRefreshOutcome::Replay(operation) => {
                repo.cancel().await?;
                deliver_refresh_replay(depot, operation, &verification, request_digest.clone())
                    .await
            }
            LedgerRefreshOutcome::PredecessorTerminal(grant) => {
                repo.cancel().await?;
                Err(inactive_predecessor(
                    grant.lifecycle_state,
                    checked_at < grant.metadata.not_before,
                ))
            }
            LedgerRefreshOutcome::AuthorizationExpired(_) => {
                repo.cancel().await?;
                Err(refresh_proof_invalid(
                    "refresh authorization expired before first acceptance",
                ))
            }
            LedgerRefreshOutcome::Indeterminate(_) => {
                repo.cancel().await?;
                Err(ArkretRouteError::coded(
                    StatusCode::CONFLICT,
                    arkret_wire::ReasonCode::SESSION_GRANT_REPLAY_INDETERMINATE,
                    "refresh outcome is indeterminate",
                ))
            }
        }
    };
    if let Some((authoritative_agent, authorization, controller_user_id, proof)) = agent_admission {
        let scopes: Vec<String> = prior_grant
            .scope
            .iter()
            .map(|scope| scope.as_str().to_owned())
            .collect();
        let scope_details = prior_payload.scope_details.as_ref().ok_or_else(|| {
            refresh_proof_invalid("Agent session grant is missing its authorization scope binding")
        })?;
        let mut scope_details = serde_json::to_value(scope_details)?
            .as_object()
            .cloned()
            .ok_or_else(|| refresh_proof_invalid("Agent scope metadata is invalid"))?;
        let issuance_budget = Some(
            arkret_deployment_contracts::agent_session_authority::AgentIssuanceBudget {
                grant_id: prior_grant.grant_id.clone(),
                audience_id: prior_grant.audience_id.clone(),
                started_at: prior_payload.session_anchor_at,
                checked_at: clock.now(),
                expires_at: prior_grant.expires_at,
            },
        );
        let issuer_window = crate::handlers::account::agents::revalidate_content_session_scope(
            &http_client,
            &arkret_config,
            &authoritative_agent,
            &scopes,
            &scope_details,
            request_digest.clone(),
            issuance_budget,
        )
        .await
        .map_err(|rejection| {
            ArkretRouteError::coded(rejection.http_status(), rejection.code(), rejection.code())
        })?;
        let controller = authorization.accountable_principal_id.clone();
        let participation = crate::handlers::account::agents::fetch_agent_participation_overlay(
            &http_client,
            &arkret_config,
            &prior_payload.account_id.principal_id,
            &controller,
        )
        .await
        .map_err(|rejection| {
            ArkretRouteError::coded(rejection.http_status(), rejection.code(), rejection.code())
        })?;
        crate::handlers::account::agents::apply_agent_participation_overlay(
            &mut scope_details,
            participation,
        )
        .map_err(|rejection| {
            ArkretRouteError::coded(rejection.http_status(), rejection.code(), rejection.code())
        })?;
        let session_public_key = serde_json::to_string(&verification.public_jwk)?;
        let issuance_seed = SessionGrantIssuanceSeed::from_operation(&operation)?;
        if issuance_seed.expires_at > current_agent_key_expiry(&authoritative_agent)? {
            repo.cancel().await.ok();
            return Err(super::issue::agent_session_rejection(
                crate::handlers::account::agents::AgentAuthRejection::PolicyUnavailable,
            ));
        }
        let mut new_material = mint_agent_session_grant(
            &issuance_seed,
            &arkret_config,
            AgentGrantIssuance {
                agent_id: &prior_payload.account_id.principal_id,
                local_account_id: LocalAccountId::new(controller_user_id.to_string())?,
                audience_id: prior_grant.audience_id.clone(),
                scopes,
                dpop_jkt: verification.jkt.clone(),
                session_public_key,
                scope_details,
                agent_key_authorization_ref: arkret_identifiers::EventId::new(
                    authorization.authorized_event_id.clone(),
                )?,
                verification_method: arkret_wire::DidUrl::new(
                    authorization.verification_method.clone(),
                )
                .map_err(|error| {
                    ArkretRouteError::Internal(Box::<dyn std::error::Error + Send + Sync>::from(
                        error.to_owned(),
                    ))
                })?,
            },
        )?;
        new_material.metadata.session_anchor_at = prior_payload.session_anchor_at;
        let audience_id = new_material.audience_id.clone();
        let outcome = SessionGrantResponseBody {
            issuer_id: new_material.issuer_id.clone(),
            session_grant_id: new_material.grant_id.clone(),
            account_id: new_material.account_id.clone(),
            device_id: None,
            session_grant: new_material.session_grant.clone(),
            session_public_key: arkret_models_identity::CanonicalSessionPublicJwk::new(
                &new_material.session_public_key,
            )?,
            expires_at: new_material.expires_at_timestamp,
            audience_id,
            granted_scope: new_material.scopes.clone(),
            previous_session_grant_id: Some(prior_grant.grant_id.clone()),
        };
        let canonical_outcome = arkret_canonical::canonical_json_bytes(&outcome)?;
        let inserted = repo
            .dpop_replay()
            .consume_jti(crate::services::dpop::dpop_replay_record(
                &verification.claims.jti,
                now,
            ))
            .await?;
        if !inserted {
            repo.cancel().await.ok();
            return Err(refresh_proof_invalid(
                "refresh DPoP JTI was already consumed",
            ));
        }
        let proof_expires_at = current_agent_key_expiry(&authoritative_agent)?
            .min(proof.expires_at)
            .min(issuer_window.map_or(prior_grant.expires_at, |(_, end)| end));
        let checkpoint = serde_json::json!({
            "kind": "agent_key_refresh",
            "runtime_public_key": authorization.public_key,
            "agent_key_authorization_ref": authorization.authorized_event_id,
            "verification_method": authorization.verification_method,
            "request_canonical_digest": request_digest,
            "dpop_jti_digest": crate::services::dpop::dpop_jti_digest(&verification.claims.jti),
        });
        let authorization_ref = format!("agent-refresh:{}", authorization.authorized_event_id);
        let exact_outcome = SessionGrantExactOutcome {
            canonical_response: &canonical_outcome,
            response_digest: arkret_canonical::sha256_bytes(&canonical_outcome),
        };
        let committed = repo
            .oauth_session_grant()
            .commit_refresh(
                &mut rng,
                &*clock,
                SessionGrantRefreshCommit {
                    operation_id: operation.id,
                    authorization: SessionGrantProofAuthorization {
                        authorization_ref: &authorization_ref,
                        checkpoint: &checkpoint,
                        proof_expires_at,
                    },
                    outcome: exact_outcome,
                    predecessor_grant_id: &prior_grant.grant_id,
                    successor: new_session_grant_record(None, &new_material),
                },
            )
            .await?;
        return finish(
            repo,
            committed,
            canonical_outcome,
            proof_expires_at,
            issuer_window.map(|(start, _)| start),
        )
        .await;
    }

    let (browser_session, device_id, proof, device_deadline, device_binding) =
        human_admission.ok_or_else(|| refresh_proof_invalid("missing human refresh authority"))?;
    let proof_expires_at = proof.expires_at.min(device_deadline);
    // 6. Rebuild the successor solely from the durable reservation seed. The
    // issuance window, opaque credential, record id and chain id therefore remain byte
    // stable across a retry after an ambiguous transport failure.
    let audience_id = prior_grant.audience_id.clone();
    let scopes: Vec<String> = prior_grant
        .scope
        .iter()
        .map(|scope| scope.as_str().to_owned())
        .collect();
    let issuance_seed = SessionGrantIssuanceSeed::from_operation(&operation)?;
    let proof_kind = prior_payload.proof_kind.ok_or_else(|| {
        refresh_proof_invalid("session-grant refresh predecessor is missing proof_kind")
    })?;
    let mut new_material = issue_session_grant_for_audience(
        &issuance_seed,
        &arkret_config,
        HumanGrantIssuance {
            browser_session: &browser_session,
            session_public_key: crate::services::dpop::session_public_jwk(
                &verification.public_jwk,
            )?,
            audience_id,
            device_id: device_id.clone(),
            scopes,
            subject_override: Some(&prior_grant.subject_id),
            account_id: &prior_payload.account_id,
            dpop_jkt: verification.jkt.clone(),
            device_binding,
            proof_kind,
        },
    )?;

    new_material.metadata.session_anchor_at = prior_payload.session_anchor_at;
    let response_audience = new_material.audience_id.clone();

    let outcome = SessionGrantResponseBody {
        issuer_id: new_material.issuer_id.clone(),
        session_grant_id: new_material.grant_id.clone(),
        account_id: new_material.account_id.clone(),
        device_id: Some(device_id),
        session_grant: new_material.session_grant.clone(),
        session_public_key: arkret_models_identity::CanonicalSessionPublicJwk::new(
            &new_material.session_public_key,
        )?,
        expires_at: new_material.expires_at_timestamp,
        audience_id: response_audience,
        granted_scope: new_material.scopes.clone(),
        previous_session_grant_id: Some(prior_grant.grant_id.clone()),
    };
    let canonical_outcome = arkret_canonical::canonical_json_bytes(&outcome)?;
    let inserted = repo
        .dpop_replay()
        .consume_jti(crate::services::dpop::dpop_replay_record(
            &verification.claims.jti,
            now,
        ))
        .await?;
    if !inserted {
        repo.cancel().await.ok();
        return Err(refresh_proof_invalid(
            "refresh DPoP JTI was already consumed",
        ));
    }
    let proof_digest =
        arkret_wire::AcceptedDevicePossessionProof::Refresh(proof.clone()).proof_digest()?;
    let authorization_ref = format!("device-refresh:{proof_digest}");
    let checkpoint = serde_json::json!({
        "kind": "human_device_refresh",
        "verification_method": proof.verification_method,
        "request_canonical_digest": request_digest,
        "dpop_jti_digest": crate::services::dpop::dpop_jti_digest(&verification.claims.jti),
    });
    let committed = repo
        .oauth_session_grant()
        .commit_refresh(
            &mut rng,
            &*clock,
            SessionGrantRefreshCommit {
                operation_id: operation.id,
                authorization: SessionGrantProofAuthorization {
                    authorization_ref: &authorization_ref,
                    checkpoint: &checkpoint,
                    proof_expires_at,
                },
                outcome: SessionGrantExactOutcome {
                    canonical_response: &canonical_outcome,
                    response_digest: arkret_canonical::sha256_bytes(&canonical_outcome),
                },
                predecessor_grant_id: &prior_grant.grant_id,
                successor: new_session_grant_record(Some(browser_session.id), &new_material),
            },
        )
        .await?;
    finish(repo, committed, canonical_outcome, proof_expires_at, None).await
}

async fn deliver_refresh_replay(
    depot: &Depot,
    operation: coauth_data::SessionGrantOperation,
    verification: &arkret_signatures::dpop::VerifiedDpopProof,
    intent_digest: arkret_wire::Hash,
) -> Result<ArkretCanonicalJson, ArkretRouteError> {
    let grant_id = operation.result_grant_id.as_ref().ok_or_else(|| {
        ArkretRouteError::coded(
            StatusCode::CONFLICT,
            arkret_wire::ReasonCode::SESSION_GRANT_REPLAY_INDETERMINATE,
            "refresh replay has no durable successor",
        )
    })?;
    let mut repo = depot.read_repo().await?;
    let successor = repo
        .oauth_session_grant()
        .lookup_by_grant_id(&operation.issuer_id, grant_id)
        .await?
        .ok_or_else(|| {
            ArkretRouteError::coded(
                StatusCode::CONFLICT,
                arkret_wire::ReasonCode::SESSION_GRANT_REPLAY_INDETERMINATE,
                "refresh replay successor is unavailable",
            )
        })?;
    repo.cancel().await?;
    let clock = crate::handlers::make_clock();
    if successor.issuance_operation_id != operation.id {
        return Err(ArkretRouteError::coded(
            StatusCode::CONFLICT,
            arkret_wire::ReasonCode::SESSION_GRANT_REPLAY_INDETERMINATE,
            "refresh replay successor is not bound to this rotation",
        ));
    }
    let deadline = acquire_current_replay_authority(
        depot,
        &successor,
        &verification.jkt,
        intent_digest,
        clock.now(),
    )
    .await?;
    let valid_through = crate::services::dpop::verified_proof_valid_through(verification)
        .map_err(|error| refresh_proof_invalid(error.to_string()))?;
    let bytes = operation.canonical_outcome.ok_or_else(|| {
        ArkretRouteError::coded(
            StatusCode::CONFLICT,
            arkret_wire::ReasonCode::SESSION_GRANT_REPLAY_INDETERMINATE,
            "refresh replay has no canonical outcome",
        )
    })?;
    let mut repo = depot.repo().await?;
    if !repo
        .dpop_replay()
        .consume_jti(crate::services::dpop::dpop_replay_record(
            &verification.claims.jti,
            clock.now(),
        ))
        .await?
    {
        repo.cancel().await.ok();
        return Err(refresh_proof_invalid(
            "refresh replay DPoP JTI was already consumed",
        ));
    }
    let checked_at = clock.now();
    let final_window = (|| {
        require_current_authority_fresh(deadline, checked_at)?;
        require_outer_dpop_fresh(valid_through, checked_at)?;
        Ok::<(), ArkretRouteError>(())
    })();
    if let Err(error) = final_window {
        repo.cancel().await.ok();
        return Err(error);
    }
    repo.save().await?;
    Ok(ArkretCanonicalJson(bytes))
}

#[cfg(test)]
mod tests;
