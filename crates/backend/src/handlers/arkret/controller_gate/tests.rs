use arkret_identifiers::{DidCoreId, Hash};
use arkret_signatures::PublicKeyMaterial;
use arkret_signatures::agent_evidence::verify_controller_account_gate_attestation;

use super::*;

fn digest(byte: u8) -> Hash {
    Hash::new(format!("sha256:{}", format!("{byte:02x}").repeat(32))).unwrap()
}

fn attestation() -> ControllerAccountGateAttestation {
    let mut gate = ControllerAccountGateAttestation {
        schema: NonEmptyString::new(
            arkret_wire::SchemaId::CONTROLLER_ACCOUNT_GATE_ATTESTATION_V1.to_owned(),
        )
        .unwrap(),
        principal_id: DidCoreId::new("ak:did_core:web:controller.example").unwrap(),
        eligibility: ControllerAccountEligibility::Active,
        status: ControllerAccountStatus::Active,
        basis: ControllerAccountGateBasis::AccountBindingDefault {
            binding_revision: 7,
            binding_receipt_digest: digest(0x11),
        },
        basis_digest: digest(0x22),
        authority_id: DidCoreId::new("ak:did_core:web:authority.example").unwrap(),
        verification_method: DidUrl::new("did:web:authority.example#account-authority").unwrap(),
        issued_at: "2026-09-16T00:00:00.000Z".parse().unwrap(),
        expires_at: "2026-09-16T00:05:00.000Z".parse().unwrap(),
        proof: AgentAttestationProof {
            signature: NonEmptyString::new("A".repeat(86)).unwrap(),
        },
    };
    gate.basis_digest = gate.expected_basis_digest().unwrap();
    gate
}

#[test]
fn gate_default_requires_exact_initial_binding_and_never_masks_a_successor() {
    use arkret_models_kernel::account_status::{AccountStatusRecord, UnsignedAccountStatusRecord};
    let now = "2026-09-16T00:00:00.000Z".parse().unwrap();
    let account = arkret_wire::AccountId::new(
        DidCoreId::new("ak:did_core:web:controller.example").unwrap(),
        DidCoreId::new("ak:did_core:web:authority.example").unwrap(),
    );
    let pcr = arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [0x61; 32],
    ));
    let sign = |status, sequence, previous| -> AccountStatusRecord {
        arkret_signatures::account_status::sign_account_status_record(
            UnsignedAccountStatusRecord {
                schema: arkret_wire::SchemaId::ACCOUNT_STATUS_RECORD_V1.to_owned(),
                account_authority_id: account.station_id.clone(),
                account_id: account.clone(),
                principal_control_realm_id: pcr.clone(),
                binding_revision: 7,
                status_sequence: sequence,
                previous_account_status_record_id: previous,
                status,
                reason_code: None,
                reason: None,
                issued_at: now,
                expires_at: None,
            },
            DidUrl::new("did:web:authority.example#account-status").unwrap(),
            &sdk_signing_key_from_seed_bytes(&[41; 32]),
        )
        .unwrap()
    };
    let basis = |current, status| {
        default_basis_for_locked_head(
            7,
            digest(0x11),
            &account,
            &pcr,
            &account.station_id,
            status,
            current,
        )
    };
    assert!(basis(None, AccountStatus::Active).is_ok());
    let initial = sign(AccountStatus::Active, 1, None);
    assert_eq!(
        basis(Some(&initial), AccountStatus::Active).unwrap(),
        ControllerAccountGateBasis::AccountBindingDefault {
            binding_revision: 7,
            binding_receipt_digest: digest(0x11)
        }
    );
    let inactive = sign(
        AccountStatus::Suspended,
        2,
        Some(initial.account_status_record_id.clone()),
    );
    assert!(basis(Some(&inactive), AccountStatus::Suspended).is_err());
    let resumed = sign(
        AccountStatus::Active,
        3,
        Some(inactive.account_status_record_id.clone()),
    );
    assert!(basis(Some(&resumed), AccountStatus::Active).is_err());
    let mut foreign = initial.clone();
    foreign.account_id.station_id = DidCoreId::new("ak:did_core:web:other.example").unwrap();
    assert!(basis(Some(&foreign), AccountStatus::Active).is_err());
    let mut wrong_version = initial.clone();
    wrong_version.binding_revision += 1;
    assert!(basis(Some(&wrong_version), AccountStatus::Active).is_err());
    let mut wrong_pcr = initial.clone();
    wrong_pcr.principal_control_realm_id = arkret_wire::RealmId::from_event_id(
        &arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x62; 32]),
    );
    assert!(basis(Some(&wrong_pcr), AccountStatus::Active).is_err());
    assert!(basis(None, AccountStatus::Locked).is_err());
}

#[test]
fn production_controller_gate_signer_uses_sdk_carrier_and_binds_basis_digest() {
    let signing_key = sdk_signing_key_from_seed_bytes(&[41; 32]);
    let mut gate = attestation();
    sign_controller_gate_with_sdk(&mut gate, &signing_key).unwrap();
    let public_key = PublicKeyMaterial::Ed25519Raw {
        bytes: signing_key.verifying_key().to_bytes().to_vec(),
    };
    let now = "2026-09-16T00:02:00.000Z".parse().unwrap();

    verify_controller_account_gate_attestation(
        &gate,
        &gate.principal_id,
        &gate.authority_id,
        &public_key,
        now,
    )
    .unwrap();

    let mut tampered = gate;
    tampered.basis_digest = digest(0x23);
    assert!(
        verify_controller_account_gate_attestation(
            &tampered,
            &tampered.principal_id,
            &tampered.authority_id,
            &public_key,
            now,
        )
        .is_err()
    );
}
