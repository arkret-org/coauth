use arkret_models_collaboration::governance::erasure::{
    ErasureReceipt, ErasureReceiptPackage, ErasureReceiptProof,
};
use arkret_wire::DidCoreId;
use coauth_config::ArkretConfig;
use coauth_data::{BoxRepository, UrlBuilder};
use coauth_keyring::Keyring;
use thiserror::Error;

use crate::services::did_binding_proof::verify_detached_jws_with_sdk;
use crate::services::did_resolver::{DidResolveError, DidResolverService};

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

/// Verify a `ak.schema.erasure_receipt.v1` receipt before accepting it as a
/// completed erasure proof.
#[allow(clippy::too_many_arguments)]
pub async fn verify_erasure_receipt(
    http_client: &reqwest::Client,
    url_builder: &UrlBuilder,
    arkret_config: &ArkretConfig,
    keyring: &Keyring,
    repo: &mut BoxRepository,
    did_resolver: &dyn DidResolverService,
    binding_store: &crate::services::did_binding::DurableVerifiedDidBindingStore,
    receipt: &ErasureReceipt,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(), ErasureReceiptVerificationError> {
    receipt.validate_minimal()?;
    let proof_payload = receipt.canonical_proof_input()?;

    // Reject proofs whose verification method cannot name this exact issuer
    // before authority resolution. Besides avoiding needless resolution, this
    // keeps foreign or unsupported DID-method proofs on a zero-effect path.
    if !receipt
        .proofs
        .iter()
        .any(|proof| is_issuer_proof_candidate(proof, &receipt.issuer_id))
    {
        return Err(ErasureReceiptVerificationError::NoValidIssuerProof);
    }

    // Every co-signer must independently authenticate the same immutable bytes.
    for proof in &receipt.proofs {
        let controller =
            arkret_identity::verification_method_did(proof.verification_method.as_str())
                .map_err(|_| ErasureReceiptVerificationError::NoValidIssuerProof)?;
        let controller_id = arkret_identifiers::project_did_to_core_id(&controller)
            .map_err(|_| ErasureReceiptVerificationError::NoValidIssuerProof)?;
        let resolution = crate::services::did_binding::authority_document(
            http_client,
            url_builder,
            arkret_config,
            keyring,
            repo,
            did_resolver,
            binding_store,
            controller_id.as_str(),
            arkret_identity::DidBindingPurpose::Issuer,
            crate::services::did_binding::high_risk_freshness(),
            now,
        )
        .await
        .map_err(|error| {
            ErasureReceiptVerificationError::ResolverNotAuthorityGrade(error.to_string())
        })?;
        let verification_methods =
            crate::handlers::arkret::did_document_verification_methods(&resolution.document);
        if verification_methods.is_empty() {
            return Err(ErasureReceiptVerificationError::NoVerificationMethod);
        }

        let verified =
            verify_detached_jws_with_sdk(&proof.signature, &proof_payload, verification_methods)
                .map_err(|_| ErasureReceiptVerificationError::NoValidIssuerProof)?;
        if verified != proof.verification_method {
            return Err(ErasureReceiptVerificationError::NoValidIssuerProof);
        }
    }
    Ok(())
}

/// Authenticate the peer receipt and all signed verification linkage.
#[allow(clippy::too_many_arguments)]
pub async fn verify_erasure_receipt_package(
    http_client: &reqwest::Client,
    url_builder: &UrlBuilder,
    arkret_config: &ArkretConfig,
    keyring: &Keyring,
    repo: &mut BoxRepository,
    did_resolver: &dyn DidResolverService,
    binding_store: &crate::services::did_binding::DurableVerifiedDidBindingStore,
    package: &ErasureReceiptPackage,
    now: chrono::DateTime<chrono::Utc>,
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
        &package.receipt,
        now,
    )
    .await
}

#[cfg(test)]
mod tests {

    use arkret_models_collaboration::governance::erasure::ErasureReceiptProof;
    use arkret_wire::{Did, DidUrl};

    use super::is_issuer_proof_candidate;

    fn proof(verification_method: &str) -> ErasureReceiptProof {
        ErasureReceiptProof {
            verification_method: DidUrl::new(verification_method).expect("test DID URL"),
            signature: "test-signature".to_owned(),
        }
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
