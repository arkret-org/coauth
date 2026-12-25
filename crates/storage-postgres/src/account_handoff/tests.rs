use coauth_data::Ulid;
use jiff::SignedDuration;

use super::quota::lease_quota_advisory_key;
use super::{
    ExistingDidBindingChallengeDisposition, PrincipalRow, classify_device_pairing_stage_replay,
    classify_existing_did_binding_challenge, ensure_did_projects_to_principal, principal_from_row,
    reserved_identity_matches_abandonment_checkpoint,
};

#[test]
fn device_pairing_stage_idempotency_replays_only_equal_canonical_body_digest() {
    let digest = arkret_identifiers::Hash::new(format!("sha256:{}", "1".repeat(64))).unwrap();
    let other = arkret_identifiers::Hash::new(format!("sha256:{}", "2".repeat(64))).unwrap();
    let outcome = br#"{"device_pairing_request_id":"ak:device_pairing_request:01999999-0000-7000-8000-00000000feed"}"#;

    assert_eq!(
        classify_device_pairing_stage_replay(digest.as_str(), outcome, &digest),
        coauth_data::DevicePairingStageInsert::Replay(outcome.to_vec())
    );
    assert_eq!(
        classify_device_pairing_stage_replay(digest.as_str(), outcome, &other),
        coauth_data::DevicePairingStageInsert::DuplicateConflict
    );
}

#[test]
fn lease_quota_advisory_key_is_postgres_text_safe() {
    let account_subject = arkret_identifiers::Hash::new(format!("sha256:{}", "0".repeat(64)))
        .expect("valid account subject");
    let audience_id = "ak:did_core:webvh:QmExample";

    let key = lease_quota_advisory_key(&account_subject, audience_id);

    assert_eq!(
        key,
        format!("71:{}{audience_id}", account_subject.as_str(),)
    );
    assert!(!key.contains('\0'));
}

#[test]
fn abandonment_checkpoint_matches_projected_principal_not_did() {
    let anchor =
        crate::test_utils::principal_registration_anchor_fixture("abandonment-checkpoint", [9; 32]);
    let validated = arkret_identity::validate_principal_registration_anchor(&anchor)
        .expect("valid registration anchor");
    let principal_id = validated.principal_id.clone();
    assert_ne!(validated.did.as_str(), principal_id.as_str());
    let reserved = arkret_models_identity::ReservedIdentityCreation::from_anchor(anchor)
        .expect("valid reservation");

    assert!(reserved_identity_matches_abandonment_checkpoint(
        &reserved,
        &principal_id,
        &validated.did_version_id,
    ));
    assert!(!reserved_identity_matches_abandonment_checkpoint(
        &reserved,
        &principal_id,
        "2-QmWrongWebvhVersion",
    ));
}

#[test]
fn account_handoff_bound_principal_row_rejects_cross_binding_mismatch() {
    let row = PrincipalRow {
        principal_control_realm_id: "ak:realm:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ap0"
            .to_owned(),
        principal_id: arkret_identifiers::DidCoreId::new("ak:did_core:webvh:expected".to_owned())
            .unwrap(),
        verified_did: "did:webvh:other:principal.example".to_owned(),
    };

    assert!(principal_from_row(row).is_err());

    let did = arkret_identifiers::Did::new("did:webvh:other:principal.example".to_owned()).unwrap();
    let principal_id =
        arkret_identifiers::DidCoreId::new("ak:did_core:webvh:expected".to_owned()).unwrap();
    assert!(ensure_did_projects_to_principal(&did, &principal_id).is_err());
}

#[test]
fn did_binding_challenge_reissue_replays_only_the_exact_live_request() {
    let now = arkret_canonical::Timestamp::from_parts(1_800_000_000, 0).expect("time");
    let digest =
        arkret_identifiers::Hash::new(format!("sha256:{}", "1".repeat(64))).expect("digest");
    let other_digest =
        arkret_identifiers::Hash::new(format!("sha256:{}", "2".repeat(64))).expect("digest");
    let grant_id = Ulid::from(1_u128);

    assert_eq!(
        classify_existing_did_binding_challenge(
            &digest,
            grant_id,
            None,
            now + SignedDuration::from_mins(5),
            &digest,
            grant_id,
            now,
        ),
        ExistingDidBindingChallengeDisposition::Replay,
    );
    assert_eq!(
        classify_existing_did_binding_challenge(
            &digest,
            grant_id,
            None,
            now + SignedDuration::from_mins(5),
            &other_digest,
            grant_id,
            now,
        ),
        ExistingDidBindingChallengeDisposition::DuplicateConflict,
    );
    assert_eq!(
        classify_existing_did_binding_challenge(
            &digest,
            grant_id,
            Some(now),
            now + SignedDuration::from_mins(5),
            &digest,
            grant_id,
            now,
        ),
        ExistingDidBindingChallengeDisposition::StaleRequest,
    );
}
