//! Shared admission facts for the two disjoint registration proof domains.
use arkret_models_identity::{
    InitialSessionGrantIntent, PrincipalRegistrationAnchor, ValidatedRegistrationAnchor,
};
use arkret_wire::{
    Did, DidCoreId, Hash, PcrGenesisUnit, RealmId, RegistrationDidEvidenceDraft, TrustDomainId,
    WebOrigin,
};

use super::{
    AccountBindingKind, AccountRegisterRequestBody, ArkretRouteError, proof_invalid,
    schema_violation,
};

pub(super) struct RegistrationIntent<'a> {
    pub binding_kind: AccountBindingKind,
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
    pub(super) fn from_request(
        body: &'a AccountRegisterRequestBody,
    ) -> Result<Self, ArkretRouteError> {
        // Read the shared coordinates directly from their typed sources. Never
        // re-encode a signature under the other branch's signing domain.
        macro_rules! intent {
            ($kind:ident, $registration:expr, $proof:expr) => {{
                let proof = $proof;
                let registration = $registration;
                Self {
                    binding_kind: AccountBindingKind::$kind,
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
                    founding_authorize_payload_digest: proof
                        .founding_authorize_payload_digest
                        .clone(),
                    initial_session_request_digest: proof.initial_session_request_digest.clone(),
                    dpop_jkt: proof.dpop_jkt.clone(),
                    audience_id: proof.audience_id.clone(),
                    origin: proof.origin.clone(),
                    trust_domain: proof.trust_domain.clone(),
                }
            }};
        }
        match (
            &body.identity_creation,
            &body.published_identity,
            &body.proof,
        ) {
            (Some(new), None, None) => Ok(intent!(IdentityCreation, new, &new.control_proof)),
            (None, Some(existing), Some(proof)) => {
                let mut value =
                    serde_json::to_value(body).map_err(|e| schema_violation(e.to_string()))?;
                let signed = value
                    .get_mut("proof")
                    .and_then(serde_json::Value::as_object_mut)
                    .ok_or_else(|| schema_violation("missing registration proof"))?;
                signed.remove("signature");
                signed.remove("request_canonical_digest");
                if arkret_canonical::canonical_sha256(&value)?
                    != proof.request_canonical_digest.as_str()
                {
                    return Err(proof_invalid(
                        "registration request differs from the signed request",
                    ));
                }
                Ok(intent!(PublishedDid, existing, proof))
            }
            _ => Err(schema_violation(
                "expected one complete registration branch",
            )),
        }
    }
}

pub(super) fn verify_control(
    body: &AccountRegisterRequestBody,
    anchor: &ValidatedRegistrationAnchor,
) -> Result<(), ArkretRouteError> {
    match (&body.identity_creation, &body.proof) {
        (Some(new), None) => arkret_signatures::webvh::verify_identity_creation_control_proof(
            anchor,
            &new.control_proof,
        ),
        (None, Some(proof)) => {
            arkret_signatures::webvh::verify_account_registration_control_proof(anchor, proof)
        }
        _ => return Err(schema_violation("missing or ambiguous control proof")),
    }
    .map_err(|e| proof_invalid(e.to_string()))
}
