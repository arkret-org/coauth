use arkret_models_identity::{
    CanonicalSessionPublicJwk, SessionGrantDeviceBinding, SessionGrantHolderBinding,
};

use super::*;

fn metadata() -> SessionGrantMetadata {
    let public_key = CanonicalSessionPublicJwk::new(
        r#"{"crv":"Ed25519","kty":"OKP","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
    )
    .unwrap();
    let account = arkret_wire::AccountId::new(
        "ak:did_core:web:alice.example".parse().unwrap(),
        "ak:did_core:web:station.example".parse().unwrap(),
    );
    let device_id: arkret_identifiers::DeviceId = "ak:device:0190c6aa-1234-7000-8000-000000000001"
        .parse()
        .unwrap();
    SessionGrantMetadata {
        principal_control_realm_id: None,
        id: SessionGrantId::new_v7_at(1_794_657_600_000),
        issuer_id: "ak:did_core:web:issuer.example".parse().unwrap(),
        account_id: account.clone(),
        device_id: Some(device_id.clone()),
        audience_id: account.station_id,
        scopes: vec!["ak.message.create".into(), "ak.message.read".into()],
        session_anchor_at: "2026-11-14T12:00:00.000Z".parse().unwrap(),
        not_before: "2026-11-14T12:00:00.000Z".parse().unwrap(),
        expires_at: "2026-11-14T12:15:00.000Z".parse().unwrap(),
        session_chain_handle: "opaque-record-test-chain".into(),
        cnf_jkt: public_key.thumbprint_sha256().unwrap(),
        session_public_key: public_key,
        credential_class: SessionGrantCredentialClass::Standard,
        holder_binding: SessionGrantHolderBinding::HumanDevice {
            device_binding: device_id.to_string(),
        },
        device_binding: Some(SessionGrantDeviceBinding {
            device_id,
            authorization_event_id: "ak:event:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                .parse()
                .unwrap(),
            device_generation: 1,
        }),
        proof_kind: Some(SessionGrantProofKind::AccountHandoff),
        scope_details: None,
    }
}
fn grant<'a>(
    metadata: &'a SessionGrantMetadata,
    secret: &'a SessionGrantSecret,
    local: &'a LocalAccountId,
) -> NewSessionGrant<'a> {
    NewSessionGrant {
        grant_id: metadata.id.clone(),
        browser_session_id: None,
        issuer_id: &metadata.issuer_id,
        subject_id: &metadata.account_id.principal_id,
        local_account_id: local,
        device_id: metadata
            .device_id
            .as_ref()
            .map(arkret_identifiers::DeviceId::as_str),
        audience_id: &metadata.audience_id,
        scope: metadata
            .scopes
            .iter()
            .map(|scope| scope.parse::<ScopeToken>().unwrap())
            .collect(),
        session_grant: secret,
        metadata,
        session_chain_handle: &metadata.session_chain_handle,
        session_public_key: metadata.session_public_key.as_str(),
        credential_class: "standard",
        not_before: metadata.not_before,
        expires_at: metadata.expires_at,
    }
}
fn operation(
    metadata: &SessionGrantMetadata,
    secret: &SessionGrantSecret,
) -> SessionGrantOperation {
    let intent = br#"{"request_id":"first"}"#.to_vec();
    SessionGrantOperation {
        id: Ulid::from(1_u128),
        issuer_id: metadata.issuer_id.clone(),
        operation: SessionGrantOperationDescriptor::Issue,
        proof_kind: metadata.proof_kind,
        request_identity: "logical-issue".into(),
        canonical_intent_digest: arkret_canonical::sha256_bytes(&intent),
        canonical_intent: Some(intent),
        reserved_grant_id: Some(metadata.id.clone()),
        reserved_credential_digest: Some(arkret_canonical::sha256_bytes(
            secret.as_str().as_bytes(),
        )),
        reserved_session_grant: Some(secret.clone()),
        session_chain_handle: Some(metadata.session_chain_handle.clone()),
        grant_not_before: Some(metadata.not_before),
        grant_expires_at: Some(metadata.expires_at),
        proof_authorization_ref: None,
        proof_authorization_checkpoint: None,
        proof_expires_at: None,
        outcome_digest: None,
        canonical_outcome: None,
        state: SessionGrantOperationState::Reserved,
        target_session_grant_id: None,
        result_grant_id: None,
        affected_grant_ids: vec![],
        retained_until: metadata.expires_at + jiff::SignedDuration::from_hours((7) * 24),
        created_at: metadata.not_before,
        committed_at: None,
    }
}
#[test]
fn valid_material_requires_exact_reserved_secret_record_and_metadata() {
    let metadata = metadata();
    let secret = SessionGrantSecret::from_bytes([1; 32]);
    let local = LocalAccountId::new("local-account").unwrap();
    let operation = operation(&metadata, &secret);
    validate_grant_material(&operation, &grant(&metadata, &secret, &local)).unwrap();
    let other = SessionGrantSecret::from_bytes([2; 32]);
    assert!(validate_grant_material(&operation, &grant(&metadata, &other, &local)).is_err());
    let mut changed = operation.clone();
    changed.reserved_grant_id = Some(SessionGrantId::new_v7_at(1_794_657_600_001));
    assert!(validate_grant_material(&changed, &grant(&metadata, &secret, &local)).is_err());
    let mut changed = operation.clone();
    changed.issuer_id = "ak:did_core:web:another.example".parse().unwrap();
    assert!(validate_grant_material(&changed, &grant(&metadata, &secret, &local)).is_err());
    let mut changed = operation.clone();
    changed.reserved_session_grant = None;
    assert!(validate_grant_material(&changed, &grant(&metadata, &secret, &local)).is_err());
    let mut changed = operation;
    changed.grant_expires_at = Some(metadata.expires_at + jiff::SignedDuration::from_millis(1));
    assert!(validate_grant_material(&changed, &grant(&metadata, &secret, &local)).is_err());
}
#[test]
fn query_projections_cannot_replace_immutable_authorization_metadata() {
    let metadata = metadata();
    let secret = SessionGrantSecret::from_bytes([1; 32]);
    let local = LocalAccountId::new("local-account").unwrap();
    let other: DidCoreId = "ak:did_core:web:another.example".parse().unwrap();
    let mut changed = grant(&metadata, &secret, &local);
    changed.subject_id = &other;
    assert!(validate_grant_projection(&changed).is_err());
    let mut changed = grant(&metadata, &secret, &local);
    changed.audience_id = &other;
    assert!(validate_grant_projection(&changed).is_err());
    let mut changed = grant(&metadata, &secret, &local);
    changed.session_chain_handle = "other-chain";
    assert!(validate_grant_projection(&changed).is_err());
    let mut changed = grant(&metadata, &secret, &local);
    changed.scope = "ak.message.read".parse().unwrap();
    assert!(validate_grant_projection(&changed).is_err());
}
#[test]
fn refresh_preserves_one_holder_chain_and_the_exact_scope() {
    let old = metadata();
    let old_secret = SessionGrantSecret::from_bytes([1; 32]);
    let new_secret = SessionGrantSecret::from_bytes([2; 32]);
    let local = LocalAccountId::new("local-account").unwrap();
    let predecessor = owned_grant(
        Ulid::from(1_u128),
        Ulid::from(2_u128),
        old.not_before,
        grant(&old, &old_secret, &local),
    );
    let mut next = old.clone();
    next.id = SessionGrantId::new_v7_at(1_794_657_600_001);
    validate_refresh_chain(&predecessor, &grant(&next, &new_secret, &local)).unwrap();
    assert!(validate_refresh_chain(&predecessor, &grant(&next, &old_secret, &local)).is_err());
    for change in 0..7 {
        let mut changed = next.clone();
        match change {
            0 => changed.id = old.id.clone(),
            1 => changed.issuer_id = "ak:did_core:web:another.example".parse().unwrap(),
            2 => changed.session_chain_handle = "other-chain".into(),
            3 => changed.scopes.push("ak.message.write".into()),
            4 => {
                changed.device_binding.as_mut().unwrap().device_generation += 1;
            }
            5 => changed.credential_class = SessionGrantCredentialClass::RecoverySession,
            _ => {
                changed.scopes.pop();
            }
        }
        assert!(
            validate_refresh_chain(&predecessor, &grant(&changed, &new_secret, &local)).is_err(),
            "case {change}"
        );
    }
}
