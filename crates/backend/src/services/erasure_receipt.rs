use std::collections::HashMap;

use arkret_models_identity::{AuthenticatedServiceResolution, W3cDidDocument};
use arkret_models_kernel::governance::erasure::{
    ErasureAttemptOutcome, ErasureAuthorizationRef, ErasureReceipt, ErasureReceiptPackage,
    ErasureReceiptProof,
};
use arkret_wire::{Did, DidCoreId};
use coauth_config::ArkretConfig;
use coauth_data::{BoxRepository, RepositoryAccess, UrlBuilder};
use coauth_keyring::Keyring;
use thiserror::Error;

use crate::services::did_resolver::{DidResolveError, DidResolverService};
use crate::services::station_trust::{effective_audience_shared, pinned_station_history};

#[derive(Debug, Error)]
pub enum ErasureReceiptVerificationError {
    #[error("receipt validation failed: {0}")]
    Receipt(#[from] arkret_wire::WireError),
    #[error("issuer DID resolution failed: {0}")]
    DidResolve(#[from] DidResolveError),
    #[error("issuer DID document is not authority-grade: {0}")]
    ResolverNotAuthorityGrade(String),
    #[error("issuer DID document has no verificationMethod entries")]
    NoVerificationMethod,
    #[error("no receipt proof verified under the issuer DID")]
    NoValidIssuerProof,
    #[error("account erasure evidence is contradictory or cannot be independently verified")]
    UnverifiedAccountEvidence,
}

fn is_issuer_proof_candidate(proof: &ErasureReceiptProof, issuer_id: &DidCoreId) -> bool {
    let Ok(controller_did) =
        arkret_identity::verification_method_did(proof.verification_method.as_str())
    else {
        return false;
    };
    arkret_identifiers::project_did_to_core_id(&controller_did)
        .is_ok_and(|controller_id| controller_id == *issuer_id)
}

fn unavailable(error: impl std::fmt::Display) -> ErasureReceiptVerificationError {
    ErasureReceiptVerificationError::ResolverNotAuthorityGrade(error.to_string())
}

async fn enrolled_history(
    http_client: &reqwest::Client,
    config: &ArkretConfig,
    repo: &mut BoxRepository,
    signer: &DidCoreId,
) -> Result<Option<AuthenticatedServiceResolution>, ErasureReceiptVerificationError> {
    for target in &config.stations {
        let enrollment = repo
            .station_trust()
            .find_by_name(&target.name)
            .await
            .map_err(unavailable)?;
        let pinned = effective_audience_shared(target).as_ref() == Some(signer);
        if !pinned
            && !enrollment
                .as_ref()
                .is_some_and(|row| &row.service_id == signer)
        {
            continue;
        }
        // A stale or conflicting enrollment may never fall through to the
        // external resolver and silently replace the accepted Station pin.
        let enrollment =
            enrollment.ok_or_else(|| unavailable("missing receipt signer enrollment"))?;
        return pinned_station_history(http_client, target, &enrollment, signer)
            .await
            .map(Some)
            .map_err(unavailable);
    }
    Ok(None)
}

fn verify_proof(
    proof: &ErasureReceiptProof,
    payload: &[u8],
    controller: &Did,
    document: &W3cDidDocument,
) -> Result<(), ErasureReceiptVerificationError> {
    if crate::handlers::arkret::did_document_verification_methods(document).is_empty() {
        return Err(ErasureReceiptVerificationError::NoVerificationMethod);
    }
    arkret_identity::verify_native_with_document_relationship(
        payload,
        &proof.signature,
        &proof.verification_method,
        controller,
        document,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )
    .map_err(|_| ErasureReceiptVerificationError::NoValidIssuerProof)
}

fn verify_station_proof(
    history: &AuthenticatedServiceResolution,
    receipt: &ErasureReceipt,
    proof: &ErasureReceiptProof,
    payload: &[u8],
    controller: &Did,
    signer: &DidCoreId,
) -> Result<(), ErasureReceiptVerificationError> {
    let document = arkret_identity::authenticated_service_document_at(
        history,
        signer,
        receipt.issued_at.unwrap_or(receipt.completed_at),
    )
    .map_err(unavailable)?;
    verify_proof(proof, payload, controller, &document)
}

/// Verify a `ak.schema.erasure_receipt.v1` receipt before accepting it as a
/// completed erasure proof.
#[allow(clippy::too_many_arguments)]
async fn verify_erasure_receipt(
    http_client: &reqwest::Client,
    url_builder: &UrlBuilder,
    arkret_config: &ArkretConfig,
    keyring: &Keyring,
    repo: &mut BoxRepository,
    did_resolver: &dyn DidResolverService,
    binding_store: &crate::services::did_binding::DurableVerifiedDidBindingStore,
    histories: &mut HashMap<DidCoreId, AuthenticatedServiceResolution>,
    receipt: &ErasureReceipt,
    now: arkret_canonical::Timestamp,
) -> Result<(), ErasureReceiptVerificationError> {
    receipt.validate_minimal()?;
    let proof_payload = receipt.canonical_proof_input()?;

    // Reject proofs whose verification method cannot name this exact issuer
    // before authority resolution. Besides avoiding needless resolution, this
    // keeps foreign or unsupported DID-method proofs on a zero-effect path.
    let (issuer, additional): (Vec<_>, Vec<_>) = receipt
        .proofs
        .iter()
        .partition(|proof| is_issuer_proof_candidate(proof, &receipt.issuer_id));
    if issuer.is_empty() {
        return Err(ErasureReceiptVerificationError::NoValidIssuerProof);
    }

    // Every co-signer must independently authenticate the same immutable bytes.
    for proof in issuer.into_iter().chain(additional) {
        let controller =
            arkret_identity::verification_method_did(proof.verification_method.as_str())
                .map_err(|_| ErasureReceiptVerificationError::NoValidIssuerProof)?;
        let controller_id = arkret_identifiers::project_did_to_core_id(&controller)
            .map_err(|_| ErasureReceiptVerificationError::NoValidIssuerProof)?;
        if let std::collections::hash_map::Entry::Vacant(entry) =
            histories.entry(controller_id.clone())
            && let Some(history) =
                enrolled_history(http_client, arkret_config, repo, &controller_id).await?
        {
            entry.insert(history);
        }
        if let Some(history) = histories.get(&controller_id) {
            verify_station_proof(
                history,
                receipt,
                proof,
                &proof_payload,
                &controller,
                &controller_id,
            )?;
            continue;
        }

        // Non-enrolled controllers require a fresh independent binding.
        // A mutable current-only DID document cannot prove key tenure.
        if !matches!(controller.method(), "webvh" | "key") {
            return Err(unavailable("receipt signer has no verifiable history"));
        }
        let resolution = crate::services::did_binding::authority_document(
            http_client,
            url_builder,
            arkret_config,
            keyring,
            repo,
            did_resolver,
            binding_store,
            controller.as_str(),
            arkret_identity::DidBindingPurpose::Issuer,
            crate::services::did_binding::high_risk_freshness(),
            now,
        )
        .await
        .map_err(unavailable)?;
        let document = if controller.method() == "webvh" {
            crate::services::did_resolver::resolve_verified_webvh_service_document_at_from_current(
                http_client,
                did_resolver.resolver_egress_policy(),
                &resolution.document.id,
                &controller,
                receipt.issued_at.unwrap_or(receipt.completed_at),
            )
            .await?
        } else {
            resolution.document
        };
        verify_proof(proof, &proof_payload, &controller, &document)?;
    }
    Ok(())
}

/// The account channel supplies the signed account trigger, not Event
/// originals, inclusion proofs or independently observed retention digests.
/// A valid signature authenticates the claim, not these external facts.
fn verify_account_evidence(
    receipt: &ErasureReceipt,
) -> Result<(), ErasureReceiptVerificationError> {
    if (receipt.outcome == ErasureAttemptOutcome::Completed && receipt.legal_hold_ref.is_some())
        || receipt.verification_linkage.as_ref().is_some_and(|link| {
            link.retained_digests
                .as_ref()
                .is_some_and(|values| !values.is_empty())
                || link.commit_inclusion.is_some()
                || link.redaction_authorization_ref.as_ref().is_some_and(|source| {
                    !matches!((&receipt.trigger, source), (
                        arkret_models_kernel::events_payloads::event_wire::ErasureTrigger::AccountStatusRecord { account_status_record_id },
                        ErasureAuthorizationRef::AccountStatusRecord(id),
                    ) if id == account_status_record_id)
                })
        })
    {
        return Err(ErasureReceiptVerificationError::UnverifiedAccountEvidence);
    }
    Ok(())
}

/// Authenticate the peer receipt before checking its account evidence.
#[allow(clippy::too_many_arguments)]
pub(super) async fn verify_erasure_receipt_package(
    http_client: &reqwest::Client,
    url_builder: &UrlBuilder,
    arkret_config: &ArkretConfig,
    keyring: &Keyring,
    repo: &mut BoxRepository,
    did_resolver: &dyn DidResolverService,
    binding_store: &crate::services::did_binding::DurableVerifiedDidBindingStore,
    histories: &mut HashMap<DidCoreId, AuthenticatedServiceResolution>,
    package: &ErasureReceiptPackage,
    now: arkret_canonical::Timestamp,
) -> Result<(), ErasureReceiptVerificationError> {
    package.validate_bindings()?;
    verify_erasure_receipt(
        http_client,
        url_builder,
        arkret_config,
        keyring,
        repo,
        did_resolver,
        binding_store,
        histories,
        &package.receipt,
        now,
    )
    .await?;
    verify_account_evidence(&package.receipt)
}

#[cfg(test)]
mod tests {

    use arkret_models_kernel::governance::erasure::ErasureReceiptProof;
    use arkret_wire::{Did, DidUrl};

    use super::is_issuer_proof_candidate;

    fn proof(verification_method: &str) -> ErasureReceiptProof {
        ErasureReceiptProof {
            verification_method: DidUrl::new(verification_method).expect("test DID URL"),
            signature: "A".repeat(86),
        }
    }

    #[test]
    fn station_receipt_selects_the_issuer_key_at_issuance_across_rotation() {
        use arkret_canonical::Timestamp;
        use arkret_models_kernel::governance::erasure::{
            ErasureAttemptOutcome, ErasureAuthorizationRef, ErasureReceipt, ErasureScope,
            ErasureStorageBoundary, ErasureSubject, ErasureSubjectKind,
        };
        use arkret_signatures::webvh::{
            ServiceInceptionInput, ServiceRotationInput,
            prepare_service_inception_with_did_key_seed, prepare_service_rotation,
        };
        use ed25519_dalek::{Signer as _, SigningKey};
        use rand_core_10::SeedableRng as _;

        let at = |second| Timestamp::from_utc_calendar(2026, 8, 18, 0, 0, second).unwrap();
        let key = |seed| SigningKey::from_bytes(&[seed; 32]);
        let public = |seed| {
            arkret_canonical::ed25519_pubkey_to_did_key_multibase(
                key(seed).verifying_key().as_bytes(),
            )
        };
        let inception = prepare_service_inception_with_did_key_seed(
            &mut rand_chacha_10::ChaCha20Rng::from_seed([31; 32]),
            &ServiceInceptionInput {
                principal_endpoint: &"https://receipt-home.example/".parse().unwrap(),
                local_id: "service",
                also_known_as: &[],
                version_created_at: at(1),
                did_key_fragment: Some("station-signing"),
            },
            &[32; 32],
        )
        .unwrap();
        let controller = Did::new(inception.did.clone()).unwrap();
        let issuer = arkret_wire::project_did_to_core_id(&controller).unwrap();
        let mut current = inception.log_entry["state"].clone();
        let method = current["verificationMethod"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|method| method["id"] == inception.did_key_id)
            .unwrap();
        method["publicKeyMultibase"] = serde_json::json!(public(33));
        let rotation = prepare_service_rotation(&ServiceRotationInput {
            did: &inception.did,
            previous_entries: std::slice::from_ref(&inception.log_entry),
            state: &current,
            current_update_seed: &inception.next_update_key_seed,
            next_update_public_key_multibase: &public(34),
            version_created_at: at(10),
        })
        .unwrap();
        let history = arkret_identity::build_authenticated_webvh_service_resolution(
            issuer.clone(),
            "station".into(),
            serde_json::from_value(current).unwrap(),
            vec![inception.log_entry.clone(), rotation.log_entry],
            vec![],
            at(20),
        )
        .unwrap();
        let mut receipt = ErasureReceipt {
            schema: ErasureReceipt::SCHEMA.into(),
            receipt_id: "ak:receipt:0196419b-0000-7000-8000-000000000101".into(),
            trigger: arkret_models_kernel::events_payloads::event_wire::ErasureTrigger::AccountStatusRecord {
                account_status_record_id: "ak:account_status_record:Ae6YFfDokA1FLUx_l-MhAbSvTvoys2ZpRPmqFwrWjd9g".parse().unwrap(),
            },
            issuer_id: issuer.clone(),
            subject: ErasureSubject {
                kind: ErasureSubjectKind::Principal,
                subject_ref: "ak:did_core:web:alice.example".into(),
            },
            applicable_storage_boundaries: vec![ErasureStorageBoundary::AccountPrivateStore],
            scope: Some(ErasureScope {
                storage_boundary: ErasureStorageBoundary::AccountPrivateStore,
                realm_id: None, target_refs: None, retention_policy_id: None, service_scope: None,
            }),
            outcome: ErasureAttemptOutcome::Completed,
            supersedes_receipt_id: None,
            erased_classes: Some(vec![]),
            verification_linkage: None,
            legal_hold_ref: None,
            completed_at: at(5),
            issued_at: None,
            proofs: vec![proof(&inception.did_key_id)],
        };
        let sign = |receipt: &mut ErasureReceipt, seed| {
            let payload = receipt.canonical_proof_input().unwrap();
            receipt.proofs[0].signature =
                arkret_canonical::base64url_encode(key(seed).sign(&payload).to_bytes());
        };
        let verify = |receipt: &ErasureReceipt| {
            super::verify_station_proof(
                &history,
                receipt,
                &receipt.proofs[0],
                &receipt.canonical_proof_input().unwrap(),
                &controller,
                &issuer,
            )
        };
        sign(&mut receipt, 32);
        verify(&receipt).expect("the original assertion key is valid before rotation");
        super::verify_account_evidence(&receipt).unwrap();
        // Re-sign every counterexample with the authorized key. Reject it
        // on the account evidence, not a stale signature or invalid shape.
        use arkret_models_kernel::governance::erasure::ErasureVerificationLinkage;
        let digest = receipt.canonical_payload_digest().unwrap();
        let unrelated =
            arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x2c; 32]);
        let empty = ErasureVerificationLinkage {
            retained_digests: None,
            commit_inclusion: None,
            redaction_authorization_ref: None,
        };
        let arkret_models_kernel::events_payloads::event_wire::ErasureTrigger::AccountStatusRecord {
            account_status_record_id,
        } = &receipt.trigger else { panic!("account trigger required") };
        let mut linked = receipt.clone();
        linked.verification_linkage = Some(ErasureVerificationLinkage {
            redaction_authorization_ref: Some(ErasureAuthorizationRef::AccountStatusRecord(
                account_status_record_id.clone(),
            )),
            ..empty.clone()
        });
        sign(&mut linked, 32);
        linked.validate_minimal().unwrap();
        verify(&linked).unwrap();
        super::verify_account_evidence(&linked).unwrap();
        for linkage in [
            ErasureVerificationLinkage {
                retained_digests: Some(vec![digest.clone()]),
                ..empty.clone()
            },
            ErasureVerificationLinkage {
                commit_inclusion: Some(arkret_wire::CommittedEventRef {
                    event_id: unrelated.clone(),
                    commit_id: arkret_wire::StreamCommitId::from_digest([0x2d; 32]),
                    stream_ref: arkret_wire::StreamRef::Realm {
                        realm_id: arkret_wire::RealmId::from_event_id(&unrelated),
                    },
                    stream_position: 0,
                }),
                ..empty.clone()
            },
            ErasureVerificationLinkage {
                redaction_authorization_ref: Some(ErasureAuthorizationRef::Event(unrelated)),
                ..empty
            },
        ] {
            let mut forged = receipt.clone();
            forged.verification_linkage = Some(linkage);
            sign(&mut forged, 32);
            forged.validate_minimal().unwrap();
            verify(&forged).unwrap();
            assert!(super::verify_account_evidence(&forged).is_err());
        }
        let mut held = receipt.clone();
        held.legal_hold_ref = Some(arkret_canonical::canonical_sha256(&"hold").unwrap());
        sign(&mut held, 32);
        verify(&held).unwrap();
        assert!(super::verify_account_evidence(&held).is_err());
        held.outcome = ErasureAttemptOutcome::BlockedByLegalHold;
        sign(&mut held, 32);
        held.validate_minimal().unwrap();
        verify(&held).unwrap();
        super::verify_account_evidence(&held).unwrap();
        sign(&mut receipt, 33);
        assert!(
            verify(&receipt).is_err(),
            "a current key cannot backdate a proof"
        );
        receipt.issued_at = Some(at(10));
        sign(&mut receipt, 32);
        assert!(
            verify(&receipt).is_err(),
            "the previous key expired at rotation"
        );
        sign(&mut receipt, 33);
        verify(&receipt).expect("explicit issued_at overrides completed_at");
        receipt.subject.subject_ref = "ak:did_core:web:bob.example".into();
        assert!(
            verify(&receipt).is_err(),
            "the original subject must stay bound"
        );
        receipt.issued_at = None;
        receipt.completed_at = at(0);
        sign(&mut receipt, 32);
        assert!(verify(&receipt).is_err(), "no key existed before inception");
    }

    #[test]
    fn issuer_candidate_uses_canonical_controller_projection() {
        let issuer_did = Did::new("did:web:issuer.example").expect("test issuer DID");
        let issuer_id =
            arkret_identifiers::project_did_to_core_id(&issuer_did).expect("test issuer core ID");
        let proof = proof("did:web:issuer.example#receipt-key");

        assert!(is_issuer_proof_candidate(&proof, &issuer_id));
    }

    #[test]
    fn foreign_controller_is_rejected() {
        let issuer_did = Did::new("did:web:issuer.example").expect("test issuer DID");
        let issuer_id =
            arkret_identifiers::project_did_to_core_id(&issuer_did).expect("test issuer core ID");
        let proof = proof("did:web:foreign.example#receipt-key");

        assert!(!is_issuer_proof_candidate(&proof, &issuer_id));
    }

    #[test]
    fn unsupported_controller_is_rejected() {
        let issuer_did = Did::new("did:web:issuer.example").expect("test issuer DID");
        let issuer_id =
            arkret_identifiers::project_did_to_core_id(&issuer_did).expect("test issuer core ID");
        let unsupported = proof("did:example:issuer#receipt-key");

        assert!(!is_issuer_proof_candidate(&unsupported, &issuer_id));
    }
}
