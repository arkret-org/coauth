use super::*;

fn operation(
    state: SessionGrantOperationState,
    authorization: SessionGrantProofAuthorization<'_>,
    now: Timestamp,
) -> SessionGrantOperation {
    SessionGrantOperation {
        id: Ulid::from(1_u128),
        issuer_id: DidCoreId::new("ak:did_core:web:issuer_id.example".to_owned()).unwrap(),
        operation: SessionGrantOperationDescriptor::Issue,
        proof_kind: None,
        request_identity: "oidc-code-hash".to_owned(),
        canonical_intent_digest: [7; 32],
        canonical_intent: Some(br#"{"kind":"oidc"}"#.to_vec()),
        reserved_grant_id: Some(SessionGrantId::new_v7_at(1_794_657_600_000)),
        reserved_credential_digest: Some(arkret_canonical::sha256_bytes(
            SessionGrantSecret::from_bytes([42; 32]).as_str().as_bytes(),
        )),
        reserved_session_grant: Some(SessionGrantSecret::from_bytes([42; 32])),
        session_chain_handle: Some("session-1".to_owned()),
        grant_not_before: Some(now - jiff::SignedDuration::from_secs(10).checked_mul(60).unwrap()),
        grant_expires_at: Some(now + jiff::SignedDuration::from_secs(50).checked_mul(60).unwrap()),
        proof_authorization_ref: Some(authorization.authorization_ref.to_owned()),
        proof_authorization_checkpoint: Some(authorization.checkpoint.clone()),
        proof_expires_at: Some(authorization.proof_expires_at),
        outcome_digest: None,
        canonical_outcome: None,
        state,
        target_session_grant_id: None,
        result_grant_id: None,
        affected_grant_ids: Vec::new(),
        retained_until: now
            + jiff::SignedDuration::from_secs(7)
                .checked_mul(86400)
                .unwrap(),
        created_at: now - jiff::SignedDuration::from_secs(10).checked_mul(60).unwrap(),
        committed_at: None,
    }
}

#[test]
fn authorized_exact_checkpoint_can_finish_after_proof_expiry() {
    let now = "2026-01-01T00:00:00Z"
        .parse::<arkret_canonical::Timestamp>()
        .expect("fixture timestamp");
    let checkpoint = serde_json::json!({"kind":"oidc","subject_id":"did:web:alice.example"});
    let authorization = SessionGrantProofAuthorization {
        authorization_ref: "oidc:code-hash",
        checkpoint: &checkpoint,
        proof_expires_at: now - jiff::SignedDuration::from_secs(1).checked_mul(60).unwrap(),
    };
    let operation = operation(SessionGrantOperationState::Authorized, authorization, now);

    validate_authorization(&operation, authorization, now)
        .expect("an exact durable checkpoint remains resumable after five minutes");
}

#[test]
fn reserved_operation_cannot_first_consume_expired_proof() {
    let now = "2026-01-01T00:00:00Z"
        .parse::<arkret_canonical::Timestamp>()
        .expect("fixture timestamp");
    let checkpoint = serde_json::json!({"kind":"oidc"});
    let authorization = SessionGrantProofAuthorization {
        authorization_ref: "oidc:code-hash",
        checkpoint: &checkpoint,
        proof_expires_at: now - Some(jiff::SignedDuration::from_secs(1)).unwrap(),
    };
    let operation = operation(SessionGrantOperationState::Reserved, authorization, now);

    assert!(validate_authorization(&operation, authorization, now).is_err());
}

#[test]
fn authorized_resume_rejects_changed_checkpoint_after_expiry() {
    let now = "2026-01-01T00:00:00Z"
        .parse::<arkret_canonical::Timestamp>()
        .expect("fixture timestamp");
    let stored = serde_json::json!({"kind":"oidc","subject_id":"did:web:alice.example"});
    let changed = serde_json::json!({"kind":"oidc","subject_id":"did:web:bob.example"});
    let stored_authorization = SessionGrantProofAuthorization {
        authorization_ref: "oidc:code-hash",
        checkpoint: &stored,
        proof_expires_at: now - jiff::SignedDuration::from_secs(1).checked_mul(60).unwrap(),
    };
    let operation = operation(
        SessionGrantOperationState::Authorized,
        stored_authorization,
        now,
    );
    let changed_authorization = SessionGrantProofAuthorization {
        checkpoint: &changed,
        ..stored_authorization
    };

    assert!(validate_authorization(&operation, changed_authorization, now).is_err());
}
