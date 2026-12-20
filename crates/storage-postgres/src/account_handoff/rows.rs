use super::*;

#[derive(QueryableByName)]
pub(super) struct ServerNowRow {
    #[diesel(sql_type = Timestamptz)]
    pub(super) now: Timestamp,
}

#[derive(QueryableByName)]
pub(super) struct AccountStatusRow {
    #[diesel(sql_type = Text)]
    pub(super) status: String,
}

#[derive(QueryableByName)]
pub(super) struct AdvisoryLockRow {
    #[diesel(sql_type = diesel::sql_types::Bool)]
    pub(super) locked: bool,
}

#[derive(QueryableByName)]
pub(super) struct ExistsRow {
    #[diesel(sql_type = diesel::sql_types::Bool)]
    pub(super) present: bool,
}

#[derive(QueryableByName)]
pub(super) struct RateWindowRow {
    #[diesel(sql_type = BigInt)]
    pub(super) count: i64,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    pub(super) oldest_at: Option<Timestamp>,
}

#[derive(QueryableByName)]
pub(super) struct PrincipalRow {
    #[diesel(sql_type = Text)]
    pub(super) principal_id: arkret_identifiers::DidCoreId,
    #[diesel(sql_type = Text)]
    pub(super) verified_did: String,
}

pub(super) fn principal_from_row(
    row: PrincipalRow,
) -> Result<(arkret_identifiers::DidCoreId, arkret_identifiers::Did), DatabaseError> {
    let did = arkret_identifiers::Did::new(row.verified_did)?;
    ensure_did_projects_to_principal(&did, &row.principal_id)?;
    Ok((row.principal_id, did))
}

pub(super) fn ensure_did_projects_to_principal(
    did: &arkret_identifiers::Did,
    principal_id: &arkret_identifiers::DidCoreId,
) -> Result<(), DatabaseError> {
    if arkret_identifiers::project_did_to_core_id(did)
        .map_or(true, |projected| &projected != principal_id)
    {
        return Err(DatabaseError::invalid_operation());
    }
    Ok(())
}

#[derive(QueryableByName)]
pub(super) struct HandoffRow {
    #[diesel(sql_type = SqlUuid)]
    pub(super) id: Uuid,
    #[diesel(sql_type = SqlUuid)]
    pub(super) request_id: Uuid,
    #[diesel(sql_type = Text)]
    pub(super) request_digest: String,
    #[diesel(sql_type = SqlUuid)]
    pub(super) local_account_id: Uuid,
    #[diesel(sql_type = Nullable<SqlUuid>)]
    pub(super) browser_session_id: Option<Uuid>,
    #[diesel(sql_type = Text)]
    pub(super) audience_id: String,
    #[diesel(sql_type = Text)]
    pub(super) cnf_jkt: String,
    #[diesel(sql_type = Array<Text>)]
    pub(super) allowed_operations: Vec<String>,
    #[diesel(sql_type = Text)]
    pub(super) account_handoff_grant: String,
    #[diesel(sql_type = Timestamptz)]
    pub(super) issued_at: Timestamp,
    #[diesel(sql_type = Timestamptz)]
    pub(super) expires_at: Timestamp,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    pub(super) revoked_at: Option<Timestamp>,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    pub(super) consumed_at: Option<Timestamp>,
}

#[derive(QueryableByName)]
pub(super) struct DevicePairingPendingRow {
    #[diesel(sql_type = Nullable<Jsonb>)]
    pub(super) candidate_pop: Option<serde_json::Value>,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) claimed_by_device_id: Option<String>,
    #[diesel(sql_type = Text)]
    pub(super) device_pairing_request_id: String,
    #[diesel(sql_type = Text)]
    pub(super) pairing_code: String,
    #[diesel(sql_type = Jsonb)]
    pub(super) new_device_public_key: serde_json::Value,
    #[diesel(sql_type = Text)]
    pub(super) client_nonce: String,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) display_name: Option<String>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    pub(super) device_metadata: Option<serde_json::Value>,
    #[diesel(sql_type = Text)]
    pub(super) gate_audience_uri: String,
    #[diesel(sql_type = Text)]
    pub(super) server_nonce: String,
    #[diesel(sql_type = Text)]
    pub(super) state: String,
    #[diesel(sql_type = Nullable<Jsonb>)]
    pub(super) account_id: Option<serde_json::Value>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    pub(super) target_proof: Option<serde_json::Value>,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) finalize_request_digest: Option<String>,
    #[diesel(sql_type = Nullable<Bytea>)]
    pub(super) finalize_outcome: Option<Vec<u8>>,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) admission_state: Option<String>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    pub(super) admission_approving_account_id: Option<serde_json::Value>,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) admission_approving_device_id: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) admission_request_digest: Option<String>,
    #[diesel(sql_type = Nullable<Bytea>)]
    pub(super) admission_request_bytes: Option<Vec<u8>>,
    #[diesel(sql_type = Nullable<Bytea>)]
    pub(super) admission_authorize_event_bytes: Option<Vec<u8>>,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) admission_authorize_event_id: Option<String>,
    #[diesel(sql_type = Nullable<Bytea>)]
    pub(super) admission_recorded_commit_bytes: Option<Vec<u8>>,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) admission_recorded_commit_digest: Option<String>,
    #[diesel(sql_type = Nullable<Bytea>)]
    pub(super) admission_terminal_outcome_bytes: Option<Vec<u8>>,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) authorized_device_id: Option<String>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    pub(super) authorized_event_ref: Option<serde_json::Value>,
    #[diesel(sql_type = Timestamptz)]
    pub(super) expires_at: Timestamp,
}

#[derive(QueryableByName)]
pub(super) struct DevicePairingFailureCandidateRow {
    #[diesel(sql_type = Text)]
    pub(super) state: String,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) admission_state: Option<String>,
}

#[derive(QueryableByName)]
pub(super) struct DevicePairingStageReplayRow {
    #[diesel(sql_type = Text)]
    pub(super) stage_request_digest: String,
    #[diesel(sql_type = Bytea)]
    pub(super) stage_outcome: Vec<u8>,
}

pub(super) fn classify_device_pairing_stage_replay(
    existing_digest: &str,
    existing_outcome: &[u8],
    requested_digest: &arkret_identifiers::Hash,
) -> DevicePairingStageInsert {
    if existing_digest == requested_digest.as_str() {
        DevicePairingStageInsert::Replay(existing_outcome.to_vec())
    } else {
        DevicePairingStageInsert::DuplicateConflict
    }
}

#[derive(QueryableByName)]
pub(super) struct DevicePairingFailureCountRow {
    #[diesel(sql_type = SmallInt)]
    pub(super) failure_count: i16,
}

#[derive(QueryableByName)]
pub(super) struct DevicePairingRequestIdRow {
    #[diesel(sql_type = Text)]
    pub(super) device_pairing_request_id: String,
}

pub(super) fn device_pairing_pending_from_row(
    row: DevicePairingPendingRow,
) -> Result<DevicePairingPendingRecord, DatabaseError> {
    let state = match row.state.as_str() {
        "staged" => None,
        "ready_for_claim" => {
            Some(arkret_models_kernel::device_pairing::DevicePairingState::ReadyForClaim)
        }
        "authorized" => Some(arkret_models_kernel::device_pairing::DevicePairingState::Authorized),
        "expired" => Some(arkret_models_kernel::device_pairing::DevicePairingState::Expired),
        _ => return Err(DatabaseError::invalid_operation()),
    };
    let admission = match row.admission_state.as_deref() {
        None => None,
        Some(raw_state) => {
            let state = match raw_state {
                "submission_pending" => DevicePairingAdmissionState::SubmissionPending,
                "commit_recorded" => DevicePairingAdmissionState::CommitRecorded,
                "completed" => DevicePairingAdmissionState::Completed,
                _ => return Err(DatabaseError::invalid_operation()),
            };
            Some(DevicePairingAdmissionRecord {
                state,
                approving_account_id: serde_json::from_value(
                    row.admission_approving_account_id
                        .ok_or_else(DatabaseError::invalid_operation)?,
                )?,
                approving_device_id: arkret_identifiers::DeviceId::new(
                    row.admission_approving_device_id
                        .ok_or_else(DatabaseError::invalid_operation)?,
                )?,
                canonical_request_digest: arkret_identifiers::Hash::new(
                    row.admission_request_digest
                        .ok_or_else(DatabaseError::invalid_operation)?,
                )?,
                canonical_request_bytes: row
                    .admission_request_bytes
                    .ok_or_else(DatabaseError::invalid_operation)?,
                authorize_event_bytes: row
                    .admission_authorize_event_bytes
                    .ok_or_else(DatabaseError::invalid_operation)?,
                authorize_event_id: arkret_identifiers::EventId::new(
                    row.admission_authorize_event_id
                        .ok_or_else(DatabaseError::invalid_operation)?,
                )?,
                recorded_commit_bytes: row.admission_recorded_commit_bytes,
                recorded_commit_digest: row
                    .admission_recorded_commit_digest
                    .map(arkret_identifiers::Hash::new)
                    .transpose()?,
                terminal_outcome_bytes: row.admission_terminal_outcome_bytes,
            })
        }
    };
    Ok(DevicePairingPendingRecord {
        candidate_pop: row.candidate_pop.map(serde_json::from_value).transpose()?,
        claimed_by_device_id: row
            .claimed_by_device_id
            .map(arkret_identifiers::DeviceId::new)
            .transpose()?,
        device_pairing_request_id:
            arkret_models_kernel::device_pairing::DevicePairingRequestId::new(
                row.device_pairing_request_id,
            )
            .map_err(|_| DatabaseError::invalid_operation())?,
        pairing_code: arkret_models_kernel::device_pairing::DevicePairingCode::new(
            row.pairing_code,
        )
        .map_err(|_| DatabaseError::invalid_operation())?,
        new_device_public_key: serde_json::from_value(row.new_device_public_key)?,
        client_nonce: arkret_models_kernel::device_pairing::DevicePairingNonce::new(
            row.client_nonce,
        )
        .map_err(|_| DatabaseError::invalid_operation())?,
        display_name: row
            .display_name
            .map(arkret_wire::NonEmptyString::new)
            .transpose()
            .map_err(|_| DatabaseError::invalid_operation())?,
        device_metadata: row
            .device_metadata
            .map(serde_json::from_value)
            .transpose()?,
        gate_audience_uri: row.gate_audience_uri,
        server_nonce: arkret_models_kernel::device_pairing::DevicePairingNonce::new(
            row.server_nonce,
        )
        .map_err(|_| DatabaseError::invalid_operation())?,
        state,
        account_id: row.account_id.map(serde_json::from_value).transpose()?,
        target_proof: row.target_proof.map(serde_json::from_value).transpose()?,
        finalize_request_digest: row
            .finalize_request_digest
            .map(arkret_identifiers::Hash::new)
            .transpose()?,
        finalize_outcome: row.finalize_outcome,
        admission,
        authorized_device_id: row
            .authorized_device_id
            .map(arkret_identifiers::DeviceId::new)
            .transpose()?,
        authorized_event_ref: row
            .authorized_event_ref
            .map(serde_json::from_value)
            .transpose()?,
        expires_at: row.expires_at,
    })
}

#[derive(QueryableByName)]
pub(super) struct HandoffCreationAttemptRow {
    #[diesel(sql_type = SqlUuid)]
    pub(super) request_id: Uuid,
    #[diesel(sql_type = Text)]
    pub(super) request_digest: String,
    #[diesel(sql_type = Text)]
    pub(super) canonical_intent_digest: String,
    #[diesel(sql_type = Bytea)]
    pub(super) canonical_intent: Vec<u8>,
    #[diesel(sql_type = Text)]
    pub(super) holder_jkt: String,
    #[diesel(sql_type = Text)]
    pub(super) issuer: String,
    #[diesel(sql_type = Text)]
    pub(super) client_id: String,
    #[diesel(sql_type = Text)]
    pub(super) authorization_code_digest: String,
    #[diesel(sql_type = Text)]
    pub(super) dpop_jti_digest: String,
    #[diesel(sql_type = Text)]
    pub(super) state: String,
    #[diesel(sql_type = Nullable<Jsonb>)]
    pub(super) authorization_checkpoint: Option<serde_json::Value>,
    #[diesel(sql_type = Nullable<Bytea>)]
    pub(super) canonical_outcome: Option<Vec<u8>>,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) outcome_digest: Option<String>,
    #[diesel(sql_type = Timestamptz)]
    pub(super) retained_until: Timestamp,
    #[diesel(sql_type = Timestamptz)]
    pub(super) created_at: Timestamp,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    pub(super) authorized_at: Option<Timestamp>,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    pub(super) committed_at: Option<Timestamp>,
}

#[derive(QueryableByName)]
pub(super) struct ControllerGateAttestationIssuanceRow {
    #[diesel(sql_type = SqlUuid)]
    pub(super) request_id: Uuid,
    #[diesel(sql_type = Text)]
    pub(super) canonical_intent_digest: String,
    #[diesel(sql_type = Text)]
    pub(super) principal_id: arkret_identifiers::DidCoreId,
    #[diesel(sql_type = Text)]
    pub(super) agent_authority_id: arkret_identifiers::DidCoreId,
    #[diesel(sql_type = Nullable<Bytea>)]
    pub(super) canonical_outcome: Option<Vec<u8>>,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) outcome_digest: Option<String>,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    pub(super) attestation_expires_at: Option<Timestamp>,
    #[diesel(sql_type = Timestamptz)]
    pub(super) retained_until: Timestamp,
    #[diesel(sql_type = Timestamptz)]
    pub(super) created_at: Timestamp,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    pub(super) committed_at: Option<Timestamp>,
}

pub(super) fn controller_gate_issuance_from_row(
    row: ControllerGateAttestationIssuanceRow,
) -> Result<ControllerGateAttestationIssuance, DatabaseError> {
    Ok(ControllerGateAttestationIssuance {
        request_id: arkret_identifiers::RequestId::try_from_uuid(row.request_id)?,
        canonical_intent_digest: arkret_identifiers::Hash::new(row.canonical_intent_digest)?,
        principal_id: row.principal_id,
        agent_authority_id: row.agent_authority_id,
        canonical_outcome: row.canonical_outcome,
        outcome_digest: row
            .outcome_digest
            .map(arkret_identifiers::Hash::new)
            .transpose()?,
        attestation_expires_at: row.attestation_expires_at,
        retained_until: row.retained_until,
        created_at: row.created_at,
        committed_at: row.committed_at,
    })
}

#[derive(QueryableByName)]
pub(super) struct CommittedHandoffOutcomeRow {
    #[diesel(sql_type = SqlUuid)]
    pub(super) request_id: Uuid,
    #[diesel(sql_type = Bytea)]
    pub(super) canonical_outcome: Vec<u8>,
}

pub(super) fn creation_attempt_from_row(
    row: HandoffCreationAttemptRow,
) -> Result<AccountHandoffCreationAttempt, DatabaseError> {
    Ok(AccountHandoffCreationAttempt {
        request_id: arkret_identifiers::RequestId::new(format!("ak:request:{}", row.request_id))?,
        request_digest: arkret_identifiers::Hash::new(row.request_digest)?,
        canonical_intent_digest: arkret_identifiers::Hash::new(row.canonical_intent_digest)?,
        canonical_intent: row.canonical_intent,
        holder_jkt: row.holder_jkt,
        issuer: row.issuer,
        client_id: row.client_id,
        authorization_code_digest: arkret_identifiers::Hash::new(row.authorization_code_digest)?,
        dpop_jti_digest: arkret_identifiers::Hash::new(row.dpop_jti_digest)?,
        state: AccountHandoffCreationAttemptState::try_from(row.state.as_str())
            .map_err(|_| DatabaseError::invalid_operation())?,
        authorization_checkpoint: row
            .authorization_checkpoint
            .map(serde_json::from_value)
            .transpose()
            .map_err(|_| DatabaseError::invalid_operation())?,
        canonical_outcome: row.canonical_outcome,
        outcome_digest: row
            .outcome_digest
            .map(arkret_identifiers::Hash::new)
            .transpose()?,
        retained_until: row.retained_until,
        created_at: row.created_at,
        authorized_at: row.authorized_at,
        committed_at: row.committed_at,
    })
}

pub(super) fn handoff_from_row(row: HandoffRow) -> Result<AccountHandoffGrant, DatabaseError> {
    if row
        .allowed_operations
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        != ALLOWED_OPERATIONS
    {
        return Err(DatabaseError::invalid_operation());
    }
    Ok(AccountHandoffGrant {
        id: Ulid::from(row.id),
        request_id: arkret_identifiers::RequestId::new(format!("ak:request:{}", row.request_id))?,
        request_digest: arkret_identifiers::Hash::new(row.request_digest)?,
        local_account_id: Ulid::from(row.local_account_id),
        browser_session_id: row.browser_session_id.map(Ulid::from),
        audience_id: row.audience_id,
        cnf_jkt: row.cnf_jkt,
        allowed_operations: arkret_models_identity::ACCOUNT_HANDOFF_ALLOWED_OPERATIONS,
        account_handoff_grant: row.account_handoff_grant,
        issued_at: row.issued_at,
        expires_at: row.expires_at,
        revoked_at: row.revoked_at,
        consumed_at: row.consumed_at,
    })
}

#[derive(QueryableByName)]
pub(super) struct LeaseRow {
    #[diesel(sql_type = SqlUuid)]
    pub(super) local_account_id: Uuid,
    #[diesel(sql_type = Text)]
    pub(super) audience_id: String,
    #[diesel(sql_type = Text)]
    pub(super) lease_id: String,
    #[diesel(sql_type = Text)]
    pub(super) holder_jkt: String,
    #[diesel(sql_type = BigInt)]
    pub(super) fence: i64,
    #[diesel(sql_type = Timestamptz)]
    pub(super) expires_at: Timestamp,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) reserved_principal_id: Option<arkret_identifiers::DidCoreId>,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) reserved_binding_kind: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) reserved_registration_anchor_digest: Option<String>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    pub(super) principal_registration_anchor: Option<serde_json::Value>,
    #[diesel(sql_type = Text)]
    pub(super) state: String,
    #[diesel(sql_type = Nullable<Jsonb>)]
    pub(super) registry_receipt: Option<serde_json::Value>,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) log_head_digest: Option<String>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    pub(super) registration_did_evidence: Option<serde_json::Value>,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) pcr_genesis_request_digest: Option<String>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    pub(super) pcr_genesis_outcome: Option<serde_json::Value>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    pub(super) binding_receipt: Option<serde_json::Value>,
    #[diesel(sql_type = Nullable<SqlUuid>)]
    pub(super) register_handoff_grant_id: Option<Uuid>,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) register_challenge_id: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) register_request_digest: Option<String>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    pub(super) register_outcome: Option<serde_json::Value>,
    #[diesel(sql_type = Timestamptz)]
    pub(super) created_at: Timestamp,
    #[diesel(sql_type = Timestamptz)]
    pub(super) updated_at: Timestamp,
}

pub(super) fn lease_from_row(row: LeaseRow) -> Result<IdentityCreationLeaseRecord, DatabaseError> {
    let reserved_identity = match (
        row.reserved_principal_id,
        row.reserved_registration_anchor_digest,
        row.principal_registration_anchor,
    ) {
        (None, None, None) => None,
        (Some(principal_id), Some(registration_anchor_digest), Some(anchor)) => {
            let anchor = serde_json::from_value(anchor)?;
            let mut reserved =
                arkret_models_identity::ReservedIdentityCreation::from_anchor(anchor)
                    .map_err(|_| DatabaseError::invalid_operation())?;
            reserved.binding_kind = match row.reserved_binding_kind.as_deref() {
                Some("identity_creation") => {
                    arkret_models_identity::AccountBindingKind::IdentityCreation
                }
                Some("published_did") => arkret_models_identity::AccountBindingKind::PublishedDid,
                _ => return Err(DatabaseError::invalid_operation()),
            };
            if reserved.principal_id != principal_id
                || reserved.registration_anchor_digest.as_str() != registration_anchor_digest
            {
                return Err(DatabaseError::invalid_operation());
            }
            Some(reserved)
        }
        _ => return Err(DatabaseError::invalid_operation()),
    };
    let (register_reservation, register_ledger) = match (
        row.register_handoff_grant_id,
        row.register_challenge_id,
        row.register_request_digest,
        row.register_outcome,
    ) {
        (None, None, None, None) => (None, None),
        (Some(handoff_grant_id), Some(challenge_id), Some(request_digest), None) => {
            let reservation = IdentityCreationRegisterReservation {
                handoff_grant_id: Ulid::from(handoff_grant_id),
                challenge_id,
                request_digest: arkret_identifiers::Hash::new(request_digest)?,
            };
            (Some(reservation), None)
        }
        (Some(handoff_grant_id), Some(challenge_id), Some(request_digest), Some(outcome)) => {
            let reservation = IdentityCreationRegisterReservation {
                handoff_grant_id: Ulid::from(handoff_grant_id),
                challenge_id: challenge_id.clone(),
                request_digest: arkret_identifiers::Hash::new(request_digest.clone())?,
            };
            (
                Some(reservation),
                Some(IdentityCreationRegisterLedger {
                    handoff_grant_id: Ulid::from(handoff_grant_id),
                    challenge_id,
                    request_digest: arkret_identifiers::Hash::new(request_digest)?,
                    outcome: serde_json::from_value(outcome)?,
                }),
            )
        }
        _ => return Err(DatabaseError::invalid_operation()),
    };
    Ok(IdentityCreationLeaseRecord {
        local_account_id: Ulid::from(row.local_account_id),
        audience_id: row.audience_id,
        lease_id: row.lease_id,
        holder_jkt: row.holder_jkt,
        fence: u64::try_from(row.fence)?,
        expires_at: row.expires_at,
        reserved_identity,
        state: IdentityCreationLeaseState::try_from(row.state.as_str())
            .map_err(|_| DatabaseError::invalid_operation())?,
        registry_receipt: row
            .registry_receipt
            .map(serde_json::from_value)
            .transpose()
            .map_err(|_| DatabaseError::invalid_operation())?,
        log_head_digest: row
            .log_head_digest
            .map(arkret_identifiers::Hash::new)
            .transpose()?,
        registration_did_evidence: row
            .registration_did_evidence
            .map(serde_json::from_value)
            .transpose()?,
        pcr_genesis_request_digest: row
            .pcr_genesis_request_digest
            .map(arkret_identifiers::Hash::new)
            .transpose()?,
        pcr_genesis_outcome: row
            .pcr_genesis_outcome
            .map(serde_json::from_value)
            .transpose()?,
        binding_receipt: row
            .binding_receipt
            .map(serde_json::from_value)
            .transpose()?,
        register_reservation,
        register_ledger,
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
}

#[derive(QueryableByName)]
pub(super) struct ChallengeRow {
    #[diesel(sql_type = SqlUuid)]
    pub(super) request_id: Uuid,
    #[diesel(sql_type = Text)]
    pub(super) request_digest: String,
    #[diesel(sql_type = SqlUuid)]
    pub(super) local_account_id: Uuid,
    #[diesel(sql_type = Text)]
    pub(super) challenge_id: String,
    #[diesel(sql_type = Text)]
    pub(super) binding_kind: String,
    #[diesel(sql_type = Text)]
    pub(super) account_subject: String,
    #[diesel(sql_type = Text)]
    pub(super) principal_id: arkret_identifiers::DidCoreId,
    #[diesel(sql_type = Text)]
    pub(super) did: String,
    #[diesel(sql_type = Text)]
    pub(super) registration_anchor_digest: String,
    #[diesel(sql_type = Text)]
    pub(super) did_version_id: String,
    #[diesel(sql_type = Text)]
    pub(super) method_history_head: String,
    #[diesel(sql_type = Text)]
    pub(super) control_key_digest: String,
    #[diesel(sql_type = Text)]
    pub(super) pcr_realm_id: String,
    #[diesel(sql_type = Text)]
    pub(super) realm_create_payload_digest: String,
    #[diesel(sql_type = Text)]
    pub(super) founding_authorize_payload_digest: String,
    #[diesel(sql_type = Text)]
    pub(super) initial_session_request_digest: String,
    #[diesel(sql_type = Text)]
    pub(super) lease_id: String,
    #[diesel(sql_type = BigInt)]
    pub(super) lease_fence: i64,
    #[diesel(sql_type = Text)]
    pub(super) dpop_jkt: String,
    #[diesel(sql_type = Text)]
    pub(super) audience_id: arkret_identifiers::DidCoreId,
    #[diesel(sql_type = Text)]
    pub(super) origin: arkret_identifiers::WebOrigin,
    #[diesel(sql_type = Text)]
    pub(super) trust_domain: String,
    #[diesel(sql_type = Timestamptz)]
    pub(super) issued_at: Timestamp,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    pub(super) consumed_at: Option<Timestamp>,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    pub(super) replaced_at: Option<Timestamp>,
}

#[derive(QueryableByName)]
pub(super) struct DidBindingChallengeRow {
    #[diesel(sql_type = SqlUuid)]
    pub(super) request_id: Uuid,
    #[diesel(sql_type = Text)]
    pub(super) request_digest: String,
    #[diesel(sql_type = SqlUuid)]
    pub(super) issuing_handoff_grant_id: Uuid,
    #[diesel(sql_type = SqlUuid)]
    pub(super) local_account_id: Uuid,
    #[diesel(sql_type = Text)]
    pub(super) account_subject: String,
    #[diesel(sql_type = Text)]
    pub(super) principal_id: arkret_identifiers::DidCoreId,
    #[diesel(sql_type = Text)]
    pub(super) did: String,
    #[diesel(sql_type = Text)]
    pub(super) did_version_id: String,
    #[diesel(sql_type = Text)]
    pub(super) log_head_digest: String,
    #[diesel(sql_type = Text)]
    pub(super) control_key_digest: String,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) witness_evidence: Option<String>,
    #[diesel(sql_type = Text)]
    pub(super) challenge_id: String,
    #[diesel(sql_type = Text)]
    pub(super) challenge: String,
    #[diesel(sql_type = Text)]
    pub(super) dpop_jkt: String,
    #[diesel(sql_type = Text)]
    pub(super) audience_id: arkret_identifiers::DidCoreId,
    #[diesel(sql_type = Text)]
    pub(super) origin: arkret_identifiers::WebOrigin,
    #[diesel(sql_type = Text)]
    pub(super) trust_domain: String,
    #[diesel(sql_type = Timestamptz)]
    pub(super) issued_at: Timestamp,
    #[diesel(sql_type = Timestamptz)]
    pub(super) expires_at: Timestamp,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    pub(super) consumed_at: Option<Timestamp>,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) register_request_digest: Option<String>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    pub(super) register_outcome: Option<serde_json::Value>,
}

pub(super) fn did_binding_challenge_from_row(
    row: DidBindingChallengeRow,
) -> Result<DidBindingChallengeRecord, DatabaseError> {
    let did = arkret_identifiers::Did::new(row.did)?;
    ensure_did_projects_to_principal(&did, &row.principal_id)?;
    Ok(DidBindingChallengeRecord {
        input: DidBindingChallengeInput {
            request_id: arkret_identifiers::RequestId::new(format!(
                "ak:request:{}",
                row.request_id
            ))?,
            request_digest: arkret_identifiers::Hash::new(row.request_digest)?,
            issuing_handoff_grant_id: Ulid::from(row.issuing_handoff_grant_id),
            local_account_id: Ulid::from(row.local_account_id),
            account_subject: arkret_identifiers::Hash::new(row.account_subject)?,
            principal_id: row.principal_id,
            did,
            did_version_id: row.did_version_id,
            log_head_digest: arkret_identifiers::Hash::new(row.log_head_digest)?,
            control_key_digest: arkret_identifiers::Hash::new(row.control_key_digest)?,
            witness_evidence: row.witness_evidence,
            challenge_id: row.challenge_id,
            challenge: row.challenge,
            dpop_jkt: row.dpop_jkt,
            audience_id: row.audience_id,
            origin: row.origin,
            trust_domain: arkret_identifiers::TrustDomainId::new(row.trust_domain)?,
            issued_at: row.issued_at,
            expires_at: row.expires_at,
        },
        consumed_at: row.consumed_at,
        register_request_digest: row
            .register_request_digest
            .map(arkret_identifiers::Hash::new)
            .transpose()?,
        register_outcome: row
            .register_outcome
            .map(serde_json::from_value)
            .transpose()?
            .map(Box::new),
    })
}

#[derive(QueryableByName)]
pub(super) struct AbandonmentRow {
    #[diesel(sql_type = Text)]
    pub(super) request_digest: String,
    #[diesel(sql_type = SqlUuid)]
    pub(super) local_account_id: Uuid,
    #[diesel(sql_type = Text)]
    pub(super) audience_id: String,
    #[diesel(sql_type = Text)]
    pub(super) holder_jkt: String,
    #[diesel(sql_type = Jsonb)]
    pub(super) outcome: serde_json::Value,
}

pub(super) fn challenge_from_row(
    row: ChallengeRow,
) -> Result<IdentityBindingChallengeRecord, DatabaseError> {
    let did = arkret_identifiers::Did::new(row.did)?;
    ensure_did_projects_to_principal(&did, &row.principal_id)?;
    Ok(IdentityBindingChallengeRecord {
        request_id: arkret_identifiers::RequestId::new(format!("ak:request:{}", row.request_id))?,
        request_digest: arkret_identifiers::Hash::new(row.request_digest)?,
        local_account_id: Ulid::from(row.local_account_id),
        challenge_id: row.challenge_id,
        binding_kind: match row.binding_kind.as_str() {
            "identity_creation" => AccountBindingKind::IdentityCreation,
            "published_did" => AccountBindingKind::PublishedDid,
            _ => return Err(DatabaseError::invalid_operation()),
        },
        account_subject: arkret_identifiers::Hash::new(row.account_subject)?,
        principal_id: row.principal_id,
        did,
        registration_anchor_digest: arkret_identifiers::Hash::new(row.registration_anchor_digest)?,
        did_version_id: row.did_version_id,
        method_history_head: arkret_identifiers::Hash::new(row.method_history_head)?,
        control_key_digest: arkret_identifiers::Hash::new(row.control_key_digest)?,
        pcr_realm_id: arkret_identifiers::RealmId::new(row.pcr_realm_id)?,
        realm_create_payload_digest: arkret_identifiers::Hash::new(
            row.realm_create_payload_digest,
        )?,
        founding_authorize_payload_digest: arkret_identifiers::Hash::new(
            row.founding_authorize_payload_digest,
        )?,
        initial_session_request_digest: arkret_identifiers::Hash::new(
            row.initial_session_request_digest,
        )?,
        lease_id: row.lease_id,
        lease_fence: u64::try_from(row.lease_fence)?,
        dpop_jkt: row.dpop_jkt,
        audience_id: row.audience_id,
        origin: row.origin,
        trust_domain: arkret_identifiers::TrustDomainId::new(row.trust_domain)?,
        issued_at: row.issued_at,
        consumed_at: row.consumed_at,
        replaced_at: row.replaced_at,
    })
}

#[derive(QueryableByName)]
pub(super) struct PairingClaimRow {
    #[diesel(sql_type = Text)]
    pub(super) authorization_event_id: String,
    #[diesel(sql_type = Text)]
    pub(super) intent_digest: String,
    #[diesel(sql_type = Text)]
    pub(super) device_pairing_request_id: String,
}
