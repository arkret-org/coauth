//! Approval replay, admission and recorded-commit verification.
use super::*;

pub(super) async fn approve(
    depot: &Depot,
    authenticated: AuthenticatedCurrentDevice,
    body: AccountDevicePairRequestBody,
) -> Result<Vec<u8>, ArkretRouteError> {
    let canonical_request = arkret_canonical::canonical_json_bytes(&body)?;
    let request_digest = Hash::new(arkret_canonical::sha256_digest(&canonical_request))?;
    let now = arkret_canonical::normalize_timestamp_canonical(crate::handlers::make_clock().now());

    // A fenced retry is classified solely by the durable intent and holder.
    // It must not re-run mutable pending/proof checks or the EventWrite gate.
    let existing = {
        let mut repo = depot.repo().await?;
        let record = repo
            .account_handoff()
            .get_device_pairing_stage(&body.device_pairing_request_id)
            .await?;
        repo.cancel().await.ok();
        record
    };
    let Some(record) = existing else {
        return Err(ArkretRouteError::NotFound);
    };
    if let Some(admission) = record.admission.clone() {
        if admission.approving_account_id != authenticated.account_id
            || admission.approving_device_id != authenticated.device_id
            || admission.canonical_request_digest != request_digest
        {
            return Err(pairing_duplicate_conflict());
        }
        require_pairing_credentials_current(&authenticated, crate::handlers::make_clock().now())?;
        if admission.state == DevicePairingAdmissionState::Completed {
            return Ok(admission
                .terminal_outcome_bytes
                .ok_or_else(pairing_temporarily_unavailable)?);
        }
        let outcome = resume_device_pairing_admission(admission, depot, now).await?;
        require_pairing_credentials_current(&authenticated, crate::handlers::make_clock().now())?;
        return Ok(outcome);
    }

    let intent_digest = Hash::new(arkret_canonical::canonical_sha256(
        &PairingAdmissionIntent {
            operation:
                arkret_wire::ServiceOperationId::GATE_ACCOUNT_DEVICE_PAIRING_COMMAND_APPROVE_V1,
            account_id: &authenticated.account_id,
            device_id: &authenticated.device_id,
            request: &body,
        },
    )?)?;
    let current_device = acquire_private_current_device_admission(
        depot,
        &authenticated.account_id,
        authenticated.device_id.clone(),
        arkret_wire::DeviceRevocationDeniedAction::EventWrite,
        Some(&authenticated.device_binding),
        None,
        intent_digest,
        &*crate::handlers::make_clock(),
    )
    .await?;
    if current_device.binding != authenticated.device_binding {
        return Err(ArkretRouteError::coded(
            StatusCode::CONFLICT,
            arkret_wire::ReasonCode::DEVICE_REVOKED,
            "device pairing approver is no longer the current accepted device",
        ));
    }

    let claim_ok = if let Some(claim_request_id) = &body.claim_request_id {
        record.claimed_by_device_id.as_ref() == Some(&authenticated.device_id) && {
            let mut repo = depot.read_repo().await?;
            let ok = repo
                .account_handoff()
                .verify_pairing_claim_binding(
                    &authenticated.account_id,
                    &authenticated.device_id,
                    claim_request_id.as_str(),
                    authenticated.device_binding.authorization_event_id.as_str(),
                    &body.device_pairing_request_id,
                )
                .await?;
            repo.cancel().await.ok();
            ok
        }
    } else {
        // A direct QR approval is only valid before a claim was recorded.
        record.claimed_by_device_id.is_none()
    };
    if !claim_ok {
        let mut repo = depot.repo().await?;
        repo.account_handoff()
            .record_device_pairing_failure(&body.device_pairing_request_id, now)
            .await?;
        repo.save().await?;
        return Err(ArkretRouteError::NotFound);
    }

    let validated =
        match validate_pairing_intent(&record, &body, &authenticated, &current_device, now) {
            Ok(validated) => validated,
            Err(error) => {
                let mut repo = depot.repo().await?;
                repo.account_handoff()
                    .record_device_pairing_failure(&body.device_pairing_request_id, now)
                    .await?;
                repo.save().await?;
                return Err(error);
            }
        };

    let config = depot.arkret_config()?;
    if crate::services::station_trust::owning_station_id_for(&config)
        != authenticated.account_id.station_id
    {
        return Err(pairing_temporarily_unavailable());
    }
    // The owning Station's accepted-device unit locks the actual PCR head and
    // rechecks the approver, generation and exact original before acceptance.
    // An external current-governor/head read adds no authority to this TCB.

    let authorize_event_bytes = arkret_canonical::canonical_json_bytes(&body.authorize_event)?;
    let admission = NewDevicePairingAdmission {
        device_pairing_request_id: body.device_pairing_request_id.clone(),
        pairing_code: body.pairing_code.clone(),
        approving_account_id: authenticated.account_id.clone(),
        approving_device_id: authenticated.device_id.clone(),
        canonical_request_digest: request_digest,
        canonical_request_bytes: canonical_request,
        authorize_event_bytes,
        authorize_event_id: validated.event.event_id.clone(),
    };
    let reserved = {
        let mut repo = depot.repo().await?;
        let result = repo
            .account_handoff()
            .reserve_device_pairing_admission(admission, now)
            .await?;
        if let Err(error) =
            require_pairing_credentials_current(&authenticated, crate::handlers::make_clock().now())
        {
            repo.cancel().await?;
            return Err(error);
        }
        // The account/row locks in reserve may outlive the private observation
        // or the original pending window. Only a newly created fence needs
        // first-use qualification; a concurrently accepted exact intent is
        // immutable recovery work, not another authorization from this read.
        if let Err(error) = require_pairing_first_admission_current(
            &result,
            &current_device,
            record.expires_at,
            crate::handlers::make_clock().now(),
        ) {
            repo.cancel().await?;
            return Err(error);
        }
        match result {
            DevicePairingAdmissionReserve::Started(_)
            | DevicePairingAdmissionReserve::Resume(_) => repo.save().await?,
            _ => {
                repo.cancel().await.ok();
            }
        }
        result
    };
    match reserved {
        DevicePairingAdmissionReserve::Started(admission)
        | DevicePairingAdmissionReserve::Resume(admission) => {
            let outcome = resume_device_pairing_admission(admission, depot, now).await?;
            require_pairing_credentials_current(
                &authenticated,
                crate::handlers::make_clock().now(),
            )?;
            Ok(outcome)
        }
        DevicePairingAdmissionReserve::Replay(bytes) => {
            require_pairing_credentials_current(
                &authenticated,
                crate::handlers::make_clock().now(),
            )?;
            Ok(bytes)
        }
        DevicePairingAdmissionReserve::DuplicateConflict => Err(pairing_duplicate_conflict()),
        DevicePairingAdmissionReserve::NotFound => Err(ArkretRouteError::NotFound),
    }
}

pub(super) fn require_pairing_first_admission_current(
    result: &DevicePairingAdmissionReserve,
    current_device: &CurrentDeviceAdmission,
    pending_expires_at: arkret_canonical::Timestamp,
    now: arkret_canonical::Timestamp,
) -> Result<(), ArkretRouteError> {
    if matches!(result, DevicePairingAdmissionReserve::Started(_)) {
        if now >= pending_expires_at {
            return Err(ArkretRouteError::NotFound);
        }
        require_pairing_current_device_window(current_device, now)?;
    }
    Ok(())
}

struct ValidatedPairingIntent<'a> {
    event: &'a arkret_wire::Event,
}

fn validate_pairing_intent<'a>(
    record: &DevicePairingPendingRecord,
    body: &'a AccountDevicePairRequestBody,
    authenticated: &AuthenticatedCurrentDevice,
    current_device: &CurrentDeviceAdmission,
    now: arkret_canonical::Timestamp,
) -> Result<ValidatedPairingIntent<'a>, ArkretRouteError> {
    if record.state != Some(DevicePairingState::ReadyForClaim)
        || record.expires_at <= now
        || record.pairing_code != body.pairing_code
        || record.account_id.as_ref() != Some(&authenticated.account_id)
    {
        return Err(ArkretRouteError::NotFound);
    }
    body.authorize_event.validate().map_err(|error| {
        proof_invalid(format!("authorize Event submission is invalid: {error}"))
    })?;
    arkret_event_draft::validate_event_for_submit(&body.authorize_event.event)
        .map_err(|error| proof_invalid(format!("authorize Event schema is invalid: {error}")))?;
    let event = &body.authorize_event.event;
    let digest_suite = arkret_canonical::digest_suite(event.event_id.digest_suite_code().as_str())
        .map_err(|error| {
            proof_invalid(format!("authorize Event digest suite is invalid: {error}"))
        })?;
    event
        .verify_event_id_matches_content_with_digest_suite(digest_suite)
        .map_err(|error| proof_invalid(format!("authorize Event id is invalid: {error}")))?;
    if event.actor_id.as_account_id() != Some(&authenticated.account_id)
        || event.scope_ref
            != arkret_wire::ScopeRef::realm(authenticated.principal_control_realm_id.clone())
    {
        return Err(proof_invalid(
            "authorize Event actor or principal-control Realm does not match the approver",
        ));
    }
    let payload = DeviceAuthorizePayload::try_from(event)
        .map_err(|error| proof_invalid(error.to_string()))?;
    if payload.authorization_binding_kind != DeviceAuthorizationBindingKind::AcceptedDevice
        || !matches!(
            &payload.authorized_by,
            DeviceOrPrincipalRef::DeviceId(device_id) if device_id == &authenticated.device_id
        )
    {
        return Err(proof_invalid(
            "authorize Event is not bound to the approving accepted device",
        ));
    }
    let stored_pop = record
        .candidate_pop
        .as_ref()
        .ok_or_else(pairing_failed_precondition)?;
    let signed = payload
        .endpoint_capability_certificate
        .as_ref()
        .ok_or_else(pairing_failed_precondition)?;
    if stored_pop.candidate_pop_signature != signed.candidate_pop_signature
        || signed.account_id != stored_pop.account_id
        || signed.issuer_device_id != authenticated.device_id
        || signed.device_generation != stored_pop.device_generation
        || signed.endpoint_subject != stored_pop.endpoint_subject
        || signed.candidate_issued_at != stored_pop.candidate_issued_at
        || signed.device_generation != authenticated.device_binding.device_generation
    {
        return Err(proof_invalid(
            "device certificate differs from the frozen candidate PoP or approver generation",
        ));
    }
    let parent_depth = current_device
        .delegation_depth
        .unwrap_or_else(|| usize::try_from(signed.delegation_depth.saturating_sub(1)).unwrap_or(0));
    signed
        .validate_first_acceptance(
            now,
            parent_depth,
            current_device.min_chain_cert_expires_at,
            Some(record.expires_at),
        )
        .map_err(|error| {
            proof_invalid(format!(
                "device certificate acceptance window is invalid: {error}"
            ))
        })?;
    let proposal = arkret_signatures::endpoint_auth::candidate::EndpointCapabilityProposal {
        account_id: signed.account_id.clone(),
        device_generation: signed.device_generation,
        delegation_depth: signed.delegation_depth,
        issuer_device_id: signed.issuer_device_id.clone(),
        endpoint_subject: signed.endpoint_subject.clone(),
        candidate_issued_at: signed.candidate_issued_at,
        not_before: signed.not_before,
        expires_at: signed.expires_at,
    };
    proposal
        .with_candidate_pop(signed.candidate_pop_signature.clone())
        .and_then(|with_pop| with_pop.verify())
        .map_err(|error| {
            proof_invalid(format!(
                "device certificate candidate PoP is invalid: {error}"
            ))
        })?;
    let context = payload
        .pairing_proof_context
        .as_ref()
        .ok_or_else(|| proof_invalid("authorize Event omits pairing proof context"))?;
    let target_proof = DevicePairingTargetProof {
        account_id: authenticated.account_id.clone(),
        device_id: payload.device_id.clone(),
        device_public_key_did: arkret_wire::DidKey::new(
            payload.device_public_key_did.as_str().to_owned(),
        )
        .map_err(|error| proof_invalid(error.to_owned()))?,
        hpke_key: payload.hpke_key.clone(),
        algorithms: payload.algorithms.clone(),
        gate_audience_uri: context.gate_audience_uri.clone(),
        client_nonce: context.client_nonce.clone(),
        issued_at: context.issued_at,
        device_signature: payload
            .device_signature
            .clone()
            .ok_or_else(|| proof_invalid("missing target proof"))?,
    };
    let stored_proof = record
        .target_proof
        .as_ref()
        .ok_or_else(|| proof_invalid("finalized pairing request has no target proof"))?;
    let key = arkret_signatures::device_pairing::verify_device_pairing_originals(
        stored_proof,
        stored_pop,
        &authenticated.account_id,
        &record.gate_audience_uri,
    )
    .map_err(|error| proof_invalid(format!("frozen pairing proofs are invalid: {error}")))?;
    if key != record.new_device_public_key {
        return Err(proof_invalid(
            "frozen challenge does not bind the original public key",
        ));
    }
    if arkret_canonical::canonical_json_bytes(&target_proof)?
        != arkret_canonical::canonical_json_bytes(stored_proof)?
    {
        return Err(proof_invalid(
            "authorize Event target proof differs from the creation original",
        ));
    }
    let challenge = ServerDevicePairingChallenge {
        client_nonce: record.client_nonce.clone(),
        device_pairing_request_id: record.device_pairing_request_id.clone(),
        expires_at: record.expires_at,
        gate_audience_uri: record.gate_audience_uri.clone(),
        pairing_code: record.pairing_code.clone(),
        server_nonce: record.server_nonce.clone(),
        display_name: record.display_name.clone(),
        device_metadata: record.device_metadata.clone(),
    };
    verify_server_device_pairing_target_proof(
        &record.new_device_public_key,
        &challenge,
        &authenticated.account_id,
        &target_proof,
        now,
    )
    .map_err(|error| proof_invalid(format!("device pairing target proof is invalid: {error}")))?;
    Ok(ValidatedPairingIntent { event })
}

async fn resume_device_pairing_admission(
    admission: coauth_data::DevicePairingAdmissionRecord,
    depot: &Depot,
    now: arkret_canonical::Timestamp,
) -> Result<Vec<u8>, ArkretRouteError> {
    let event_submission: arkret_wire::EventAdmissionSubmission =
        arkret_canonical::canonical::from_canonical_json_slice(&admission.authorize_event_bytes)
            .map_err(|_| pairing_temporarily_unavailable())?;
    let event_bytes = arkret_canonical::canonical_json_bytes(&event_submission)?;
    if event_bytes != admission.authorize_event_bytes
        || event_submission.event.event_id != admission.authorize_event_id
    {
        return Err(pairing_temporarily_unavailable());
    }

    let commit = if admission.state == DevicePairingAdmissionState::CommitRecorded {
        let bytes = admission
            .recorded_commit_bytes
            .as_deref()
            .ok_or_else(pairing_temporarily_unavailable)?;
        let digest = Hash::new(arkret_canonical::sha256_digest(bytes))?;
        if admission.recorded_commit_digest.as_ref() != Some(&digest) {
            return Err(pairing_temporarily_unavailable());
        }
        let commit = arkret_canonical::canonical::from_canonical_json_slice::<
            arkret_wire::StreamCommit,
        >(bytes)
        .map_err(|_| pairing_temporarily_unavailable())?;
        verify_recorded_pairing_commit(&admission, &event_submission, &commit, depot, now).await?;
        commit
    } else {
        let config = depot.arkret_config()?;
        let http_client = depot.http_client()?;
        let station = config
            .owning_station()
            .ok_or_else(pairing_temporarily_unavailable)?;
        let channel = InternalAuthorityChannel::new(
            &station.endpoint,
            &http_client,
            station.internal_authority_shared_secret(),
            admission.approving_account_id.station_id.clone(),
        )
        .map_err(map_pairing_peer_error)?;
        let peer_outcome: arkret_wire::AuthoritySubmitResponseBody = channel
            .post_private_json(
                "private_pairing_event_admission",
                PRIVATE_EVENT_ADMISSION_PATH,
                &event_submission,
                Some(admission.authorize_event_id.as_str()),
            )
            .await
            .map_err(map_pairing_peer_error)?;
        let commit = match &peer_outcome {
            arkret_wire::AuthoritySubmitResponseBody::Accepted {
                status: AuthorityCommitStatus::Committed | AuthorityCommitStatus::Duplicate,
                commit,
            } => commit.clone(),
            arkret_wire::AuthoritySubmitResponseBody::Rejected {
                status: AuthorityRejectionStatus::Rejected,
                reason_code,
            } => {
                tracing::warn!(
                    request_id = admission.authorize_event_id.as_str(),
                    reason_code,
                    "owning Station terminally rejected frozen device-pairing Event"
                );
                let mut repo = depot.repo().await?;
                let abandoned = repo
                    .account_handoff()
                    .abandon_pending_device_pairing_admission(
                        &device_pairing_request_id_from_admission(&admission)?,
                        &admission.canonical_request_digest,
                    )
                    .await?;
                if abandoned {
                    repo.save().await?;
                } else {
                    repo.cancel().await.ok();
                }
                return Err(pairing_failed_precondition());
            }
            arkret_wire::AuthoritySubmitResponseBody::Rejected {
                status: AuthorityRejectionStatus::RetryableUnavailable,
                ..
            } => return Err(pairing_temporarily_unavailable()),
        };
        verify_recorded_pairing_commit(&admission, &event_submission, &commit, depot, now).await?;
        let commit_bytes = arkret_canonical::canonical_json_bytes(&commit)?;
        let commit_digest = Hash::new(arkret_canonical::sha256_digest(&commit_bytes))?;
        let request_id = device_pairing_request_id_from_admission(&admission)?;
        let mut repo = depot.repo().await?;
        let accepted = repo
            .account_handoff()
            .record_device_pairing_commit(
                &request_id,
                &admission.canonical_request_digest,
                &commit_bytes,
                &commit_digest,
                now,
            )
            .await?;
        if !accepted {
            repo.cancel().await.ok();
            return Err(pairing_temporarily_unavailable());
        }
        repo.save().await?;
        commit
    };

    let authorized_event_ref = commit.event_ref.clone();
    let payload = DeviceAuthorizePayload::try_from(&event_submission.event)
        .map_err(|_| pairing_temporarily_unavailable())?;
    let outcome = AccountDevicePairResponseBody {
        device_id: payload.device_id.clone(),
        authorized_event_ref: authorized_event_ref.clone(),
    };
    let outcome_bytes = arkret_canonical::canonical_json_bytes(&outcome)?;
    let request_id = device_pairing_request_id_from_admission(&admission)?;
    let mut repo = depot.repo().await?;
    let completed = repo
        .account_handoff()
        .complete_device_pairing_admission(
            &request_id,
            &admission.canonical_request_digest,
            &payload.device_id,
            &authorized_event_ref,
            &outcome_bytes,
            now,
        )
        .await?;
    match completed {
        DevicePairingAdmissionCommit::Completed(bytes)
        | DevicePairingAdmissionCommit::Replay(bytes) => {
            repo.save().await?;
            Ok(bytes)
        }
        DevicePairingAdmissionCommit::DuplicateConflict => {
            repo.cancel().await.ok();
            Err(pairing_duplicate_conflict())
        }
        DevicePairingAdmissionCommit::NotReady => {
            repo.cancel().await.ok();
            Err(pairing_temporarily_unavailable())
        }
    }
}

fn device_pairing_request_id_from_admission(
    admission: &coauth_data::DevicePairingAdmissionRecord,
) -> Result<DevicePairingRequestId, ArkretRouteError> {
    let request: AccountDevicePairRequestBody =
        arkret_canonical::canonical::from_canonical_json_slice(&admission.canonical_request_bytes)
            .map_err(|_| pairing_temporarily_unavailable())?;
    Ok(request.device_pairing_request_id)
}

async fn verify_recorded_pairing_commit(
    admission: &coauth_data::DevicePairingAdmissionRecord,
    submission: &arkret_wire::EventAdmissionSubmission,
    commit: &arkret_wire::StreamCommit,
    depot: &Depot,
    now: arkret_canonical::Timestamp,
) -> Result<(), ArkretRouteError> {
    let expected_station = &admission.approving_account_id.station_id;
    let arkret_wire::ScopeRef::Realm { realm_id } = &submission.event.scope_ref else {
        return Err(pairing_temporarily_unavailable());
    };
    let expected_stream = StreamRef::Realm {
        realm_id: realm_id.clone(),
    };
    commit
        .validate_shape()
        .map_err(|_| pairing_temporarily_unavailable())?;
    commit
        .validate_content_address()
        .map_err(|_| pairing_temporarily_unavailable())?;
    let signer =
        arkret_identity::verification_method_did(commit.signature.verification_method.as_str())
            .map_err(|_| pairing_temporarily_unavailable())?;
    if submission.event.actor_id.as_account_id() != Some(&admission.approving_account_id)
        || commit.event_ref != admission.authorize_event_id
        || commit.stream_ref != expected_stream
        || commit.stream_position < 2
        || commit.previous_commit_ref.is_none()
        || commit.governance_generation != 0
        || !matches!(&commit.authority_ref, arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(origin)
            if &arkret_wire::RealmId::from_event_id(origin) == realm_id)
        || arkret_wire::project_did_to_core_id(&signer).ok().as_ref() != Some(expected_station)
    {
        return Err(pairing_temporarily_unavailable());
    }
    let config = depot.arkret_config()?;
    if crate::services::station_trust::owning_station_id_for(&config) != *expected_station {
        return Err(pairing_temporarily_unavailable());
    }
    let http = depot.http_client()?;
    let resolver = depot.did_resolver_service()?;
    let document = if signer.method() == "webvh" {
        crate::services::did_resolver::resolve_verified_webvh_service_document_at(
            &http,
            resolver.resolver_egress_policy(),
            &signer,
            commit.signature.created_at,
        )
        .await
        .map_err(|_| pairing_temporarily_unavailable())?
    } else {
        let mut repo = depot.read_repo().await?;
        let authority = did_binding::authority_document(
            &http,
            &depot.url_builder()?,
            &config,
            &depot.keyring()?,
            &mut repo,
            resolver.as_ref(),
            depot.verified_did_binding_store()?.as_ref(),
            signer.as_str(),
            DidBindingPurpose::Service,
            did_binding::high_risk_freshness(),
            now,
        )
        .await
        .map_err(|_| pairing_temporarily_unavailable())?;
        repo.cancel().await.ok();
        authority.accepted.document().clone()
    };
    arkret_identity::validate_verification_method_relationship(
        &document,
        &commit.signature.verification_method,
        &signer,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )
    .map_err(|_| pairing_temporarily_unavailable())?;
    let key = arkret_identity::resolve_verification_method_key_from_document(
        &document,
        commit.signature.verification_method.as_str(),
    )
    .map_err(|_| pairing_temporarily_unavailable())?;
    // Keep the original acceptance signature check; only independent Human
    // governor discovery is gone. The private native unit owns the head CAS.
    arkret_signatures::detached_object::verify_detached_object_signature(
        &commit.signature,
        &arkret_canonical::canonical::unsigned_value(commit, &["signature"])
            .map_err(|_| pairing_temporarily_unavailable())?,
        arkret_wire::DetachedSignatureContext::StreamCommit,
        &key.public_key,
    )
    .map_err(|_| pairing_temporarily_unavailable())?;
    Ok(())
}

fn map_pairing_peer_error(error: PeerProtocolClientError) -> ArkretRouteError {
    if let PeerProtocolClientError::Status {
        status,
        problem: Some(ref problem),
    } = error
    {
        let relation = arkret_wire::coordination_relation_descriptor(
            arkret_wire::CoordinationRelation::AccountAuthorityDevicePairingAdmission,
        );
        for rule in relation.error_translations {
            if rule.sub_operation == "ak.peer.events.command.submit.v1"
                && rule.downstream_http_status == status
                && rule.downstream_error_code == problem.code()
                && rule.downstream_reason_code.is_none_or(|reason| {
                    problem
                        .extensions
                        .get("reason_code")
                        .and_then(serde_json::Value::as_str)
                        == Some(reason)
                })
            {
                return match (rule.entry_http_status, rule.entry_error_code) {
                    (409, arkret_wire::ErrorCode::FAILED_PRECONDITION) => {
                        pairing_failed_precondition()
                    }
                    (409, arkret_wire::ErrorCode::DUPLICATE_CONFLICT) => {
                        pairing_duplicate_conflict()
                    }
                    _ => pairing_temporarily_unavailable(),
                };
            }
        }
    }
    pairing_temporarily_unavailable()
}

fn pairing_failed_precondition() -> ArkretRouteError {
    ArkretRouteError::coded(
        StatusCode::CONFLICT,
        arkret_wire::ErrorCode::FAILED_PRECONDITION,
        "owning Station rejected the device authorization",
    )
}
