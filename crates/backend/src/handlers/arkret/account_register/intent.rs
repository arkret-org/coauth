//! Admission coordinates taken from the signed identity creation.
use arkret_models_identity::{
    InitialSessionGrantIntent, PrincipalRegistrationAnchor, ValidatedRegistrationAnchor,
};
use arkret_wire::{
    Did, DidCoreId, Hash, PcrGenesisUnit, RealmId, RegistrationDidEvidenceDraft, TrustDomainId,
    WebOrigin,
};

use super::{AccountRegisterRequestBody, ArkretRouteError, proof_invalid};

pub(super) struct RegistrationIntent<'a> {
    pub did: Did,
    pub identity_creation_lease_handle: String,
    pub lease_fence: u64,
    pub principal_registration_anchor: &'a PrincipalRegistrationAnchor,
    pub registration_did_evidence_draft: &'a RegistrationDidEvidenceDraft,
    pub pcr_genesis_unit: &'a PcrGenesisUnit,
    pub initial_session: &'a InitialSessionGrantIntent,
    pub principal_id: DidCoreId,
    pub account_subject: Hash,
    pub registration_anchor_digest: Hash,
    pub did_version_id: String,
    pub control_key_digest: Hash,
    pub pcr_realm_id: RealmId,
    pub realm_create_payload_digest: Hash,
    pub founding_authorize_payload_digest: Hash,
    pub initial_session_request_digest: Hash,
    pub dpop_jkt: String,
    pub audience_id: DidCoreId,
    pub origin: WebOrigin,
    pub trust_domain: TrustDomainId,
}

impl<'a> RegistrationIntent<'a> {
    pub(super) fn from_request(body: &'a AccountRegisterRequestBody) -> Self {
        let registration = &body.identity_creation;
        let proof = &registration.control_proof;
        Self {
            did: proof.did.clone(),
            identity_creation_lease_handle: proof.identity_creation_lease_handle.clone(),
            lease_fence: proof.lease_fence,
            principal_registration_anchor: &registration.principal_registration_anchor,
            registration_did_evidence_draft: &registration.registration_did_evidence_draft,
            pcr_genesis_unit: &registration.pcr_genesis_unit,
            initial_session: &registration.initial_session,
            principal_id: proof.principal_id.clone(),
            account_subject: proof.account_subject.clone(),
            registration_anchor_digest: proof.registration_anchor_digest.clone(),
            did_version_id: proof.did_version_id.clone(),
            control_key_digest: proof.control_key_digest.clone(),
            pcr_realm_id: proof.pcr_realm_id.clone(),
            realm_create_payload_digest: proof.realm_create_payload_digest.clone(),
            founding_authorize_payload_digest: proof.founding_authorize_payload_digest.clone(),
            initial_session_request_digest: proof.initial_session_request_digest.clone(),
            dpop_jkt: proof.dpop_jkt.clone(),
            audience_id: proof.audience_id.clone(),
            origin: proof.origin.clone(),
            trust_domain: proof.trust_domain.clone(),
        }
    }
}

pub(super) fn verify_control(
    body: &AccountRegisterRequestBody,
    anchor: &ValidatedRegistrationAnchor,
) -> Result<(), ArkretRouteError> {
    arkret_signatures::webvh::verify_identity_creation_control_proof(
        anchor,
        &body.identity_creation.control_proof,
    )
    .map_err(|e| proof_invalid(e.to_string()))
}
