//! `ak.gate.account.security_rotation_approval.command.issue.v1`
//! (`POST /_arkret/gate/account/security-rotation-approvals`).

use arkret_identifiers::SessionGrantSecret;
use arkret_models_crypto::security_transaction::{
    SecurityRotationAaApproval, SecurityRotationApprovalRequestBody,
};
use arkret_models_identity::{SessionGrantCredentialClass, SessionGrantHolderBinding};
use arkret_wire::Base64UrlString;
use arkret_wire::recovery_policy_approval::{
    RECOVERY_POLICY_APPROVAL_MAX_AGE, RECOVERY_POLICY_AUTHENTICATION_MAX_AGE,
};
use coauth_data::RepositoryAccess as _;
use coauth_data::user::{PrincipalDidRepository as _, UserRepository as _};
use ed25519_dalek::Signer as _;
use salvo::prelude::*;

use super::canonical_response::ArkretCanonicalJson;
use super::{ArkretRouteError, owning_station_id_for};
use crate::handlers::common::DepotExt as _;
use crate::services::dpop::{
    DpopVerifier, dpop_authorization_token, dpop_header_from_request, dpop_htu, dpop_replay_record,
    verified_proof_valid_through,
};

fn sign_security_rotation_approval(
    mut approval: SecurityRotationAaApproval,
    signing_key: &ed25519_dalek::SigningKey,
) -> Result<SecurityRotationAaApproval, String> {
    let preimage = approval.signing_bytes().map_err(|e| e.to_string())?;
    let sig = signing_key.sign(&preimage);
    approval.signature = Base64UrlString::new(arkret_canonical::base64url_encode(sig.to_bytes()))
        .map_err(|error| error.to_string())?;
    approval
        .validate_structural()
        .map_err(|error| error.to_string())?;
    Ok(approval)
}

fn proof_invalid(message: impl Into<String>) -> ArkretRouteError {
    ArkretRouteError::CodedDetailed {
        status: StatusCode::UNAUTHORIZED,
        code: arkret_wire::ErrorCode::SIGNATURE_INVALID,
        message: message.into(),
        details: vec![(
            "reason_code",
            serde_json::json!(arkret_wire::ReasonCode::PROOF_INVALID),
        )],
    }
}

fn authentication_required() -> ArkretRouteError {
    ArkretRouteError::coded(
        StatusCode::UNAUTHORIZED,
        arkret_wire::ErrorCode::REAUTHENTICATION_REQUIRED,
        "fresh Account Authority authentication is required for security rotation approval",
    )
}

#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(request_body = crate::salvo_utils::OpenApiObject))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub async fn issue_security_rotation_approval(
    req: &mut Request,
    depot: &Depot,
) -> Result<ArkretCanonicalJson, ArkretRouteError> {
    let secret = SessionGrantSecret::new(
        dpop_authorization_token(req).ok_or_else(|| proof_invalid("DPoP SessionGrant required"))?,
    )
    .map_err(|_| proof_invalid("invalid SessionGrant"))?;
    let proof =
        dpop_header_from_request(req).ok_or_else(|| proof_invalid("DPoP proof required"))?;
    let htu = dpop_htu(&depot.url_builder()?.http_base(), req);
    let body: SecurityRotationApprovalRequestBody = req.parse_json().await.map_err(|_| {
        ArkretRouteError::BadRequest("invalid security rotation approval request".into())
    })?;
    let clock = crate::handlers::make_clock();
    body.validate(clock.now()).map_err(|error| {
        ArkretRouteError::coded(
            StatusCode::UNPROCESSABLE_ENTITY,
            arkret_wire::ErrorCode::SCHEMA_VIOLATION,
            error,
        )
    })?;

    let config = depot.arkret_config()?;
    let issuer = owning_station_id_for(&config);
    let issuer_context =
        crate::services::account_status_publication::AccountStatusIssuerContext::from_depot(depot)?;
    let mut repo = depot.repo().await?;
    let grant = repo
        .oauth_session_grant()
        .lookup_by_secret(&issuer, &secret)
        .await?
        .ok_or_else(|| proof_invalid("SessionGrant is unknown or inactive"))?;
    let metadata = &grant.metadata;
    let device_id = metadata
        .device_id
        .as_ref()
        .filter(|_| {
            metadata.credential_class == SessionGrantCredentialClass::Standard
                && matches!(
                    metadata.holder_binding,
                    SessionGrantHolderBinding::HumanDevice { .. }
                )
                && metadata.audience_id == metadata.account_id.station_id
        })
        .ok_or_else(|| {
            proof_invalid("an owning-Station standard Human Device SessionGrant is required")
        })?;
    if body.account_id() != &metadata.account_id || body.authorizing_device_id() != device_id {
        return Err(proof_invalid(
            "security rotation approval target does not match the authenticated Account and Device",
        ));
    }

    let verified = DpopVerifier::verify_without_replay(
        &proof,
        "POST",
        &htu,
        clock.now(),
        Some(secret.as_str()),
    )
    .map_err(|error| proof_invalid(error.to_string()))?;
    DpopVerifier::require_matching_jkt(&verified.jkt, &metadata.cnf_jkt)
        .map_err(|error| proof_invalid(error.to_string()))?;
    let dpop_valid_through = verified_proof_valid_through(&verified)
        .map_err(|error| proof_invalid(error.to_string()))?;

    let browser_id = grant
        .browser_session_id
        .ok_or_else(authentication_required)?;
    let browser = repo
        .browser_session()
        .lookup(browser_id)
        .await?
        .filter(|session| {
            session.finished_at.is_none()
                && session.user.id.to_string() == grant.local_account_id.as_str()
        })
        .ok_or_else(authentication_required)?;
    let user = repo
        .user()
        .lookup_for_gate(browser.user.id)
        .await?
        .filter(|user| user.is_valid())
        .ok_or_else(authentication_required)?;
    let binding = repo
        .principal_did()
        .get_by_principal_id_and_audience_for_gate(
            metadata.account_id.principal_id.as_str(),
            metadata.audience_id.as_str(),
        )
        .await?
        .filter(|binding| binding.user_id == user.id && binding.account_id == metadata.account_id)
        .ok_or_else(|| proof_invalid("security rotation target is outside the exact Account"))?;

    let keyring = depot.keyring()?;
    let prepared = issuer_context
        .prepare(&mut repo, &keyring, &issuer, &binding, clock.now())
        .await
        .map_err(|error| ArkretRouteError::Internal(error.into()))?;
    if !repo
        .dpop_replay()
        .consume_jti(dpop_replay_record(&verified.claims.jti, clock.now()))
        .await?
    {
        return Err(proof_invalid("DPoP proof was already used"));
    }
    let browser = repo
        .browser_session()
        .lookup(browser_id)
        .await?
        .filter(|session| session.finished_at.is_none())
        .ok_or_else(authentication_required)?;
    let last_authenticated_at = repo
        .browser_session()
        .get_last_authentication(&browser)
        .await?
        .map(|authentication| authentication.created_at)
        .ok_or_else(authentication_required)?;
    let observed = clock.now();
    let now = arkret_canonical::normalize_timestamp_canonical(observed);
    let expires_at = (now + RECOVERY_POLICY_APPROVAL_MAX_AGE)
        .min(metadata.expires_at)
        .min(last_authenticated_at + RECOVERY_POLICY_AUTHENTICATION_MAX_AGE);
    let expires_at = arkret_canonical::normalize_timestamp_canonical(expires_at);
    let active = repo
        .oauth_session_grant()
        .lookup_by_secret(&issuer, &secret)
        .await?
        .is_some_and(|current| current.is_active(&*clock));
    if !active || now > dpop_valid_through {
        return Err(proof_invalid(
            "SessionGrant or DPoP proof is no longer active",
        ));
    }
    if last_authenticated_at > observed || expires_at <= now {
        return Err(authentication_required());
    }

    let request_intent_digest = body
        .derive_request_intent_digest(&issuer)
        .map_err(|error| ArkretRouteError::Internal(error.into()))?;
    let verification_method = prepared.verification_method().clone();
    let signing_seed = keyring
        .account_authority_seed()
        .map_err(|error| ArkretRouteError::Internal(Box::new(error)))?;
    let approval = SecurityRotationAaApproval {
        issuer_id: issuer.clone(),
        station_id: metadata.account_id.station_id.clone(),
        account_id: metadata.account_id.clone(),
        authorizing_device_id: device_id.clone(),
        device_generation: body.device_generation(),
        transaction_id: body.transaction_id().clone(),
        prepared_plan_digest: body.prepared_plan_digest().clone(),
        request_intent_digest,
        purpose: body.purpose(),
        execution_window_expires_at: body.execution_window_expires_at(),
        issued_at: now,
        expires_at,
        verification_method,
        signature: Base64UrlString::new("A".repeat(86))
            .map_err(|error| ArkretRouteError::Internal(error.into()))?,
    };
    issuer_context
        .ensure_current_authority(&issuer)
        .map_err(|error| ArkretRouteError::Internal(error.into()))?;
    let approval = sign_security_rotation_approval(
        approval,
        &ed25519_dalek::SigningKey::from_bytes(&signing_seed),
    )
    .map_err(|error| ArkretRouteError::Internal(error.into()))?;
    let bytes = arkret_canonical::canonical_json_bytes(&approval)?;
    repo.save().await?;
    Ok(ArkretCanonicalJson(bytes))
}

#[cfg(test)]
mod tests {
    use arkret_identifiers::{DeviceId, DidCoreId, Hash, TransactionId};
    use arkret_models_crypto::{
        SecurityRotationAaApprovalPurpose, SecurityRotationContinuationBasis,
    };
    use arkret_wire::AccountId;
    use ed25519_dalek::Verifier as _;
    use jiff::SignedDuration;

    use super::*;

    fn sample_hash(byte: char) -> Hash {
        Hash::new(format!("sha256:{}", byte.to_string().repeat(64))).unwrap()
    }

    fn sample_account_id() -> AccountId {
        AccountId::new(
            DidCoreId::new("ak:did_core:webvh:z6mkprincipal").unwrap(),
            DidCoreId::new("ak:did_core:webvh:z6mkstation").unwrap(),
        )
    }

    fn sample_device_id() -> DeviceId {
        DeviceId::new("ak:device:01964137-0000-7000-8000-000000000001").unwrap()
    }

    fn sample_tx_id() -> TransactionId {
        TransactionId::new("ak:transaction:01964137-0000-7000-8000-000000000002").unwrap()
    }

    #[test]
    fn security_rotation_approval_create_and_continue_sign_and_verify() {
        let now =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let issuer = DidCoreId::new("ak:did_core:webvh:z6mkstation").unwrap();
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let verifying_key = signing_key.verifying_key();

        let create_req = SecurityRotationApprovalRequestBody::Create {
            account_id: sample_account_id(),
            authorizing_device_id: sample_device_id(),
            device_generation: 3,
            transaction_id: sample_tx_id(),
            prepared_plan_digest: sample_hash('a'),
            request_intent_digest: sample_hash('b'),
        };
        create_req.validate(now).unwrap();
        let create_digest = create_req.derive_request_intent_digest(&issuer).unwrap();
        assert_eq!(create_digest, sample_hash('b'));

        let continue_req = SecurityRotationApprovalRequestBody::ContinueIrreversiblePrefix {
            account_id: sample_account_id(),
            authorizing_device_id: sample_device_id(),
            device_generation: 3,
            transaction_id: sample_tx_id(),
            prepared_plan_digest: sample_hash('a'),
            continuation_basis: SecurityRotationContinuationBasis {
                transaction_request_digest: sample_hash('c'),
                prepared_plan_digest: sample_hash('a'),
                accepted_steps_digest: sample_hash('d'),
                accepted_step_count: 2,
                previous_window_expires_at: now - SignedDuration::from_secs(10),
                remaining_work_commitment: sample_hash('e'),
            },
            execution_window_expires_at: now + SignedDuration::from_mins(10),
        };
        continue_req.validate(now).unwrap();
        let continue_digest = continue_req.derive_request_intent_digest(&issuer).unwrap();
        assert!(continue_digest.as_str().starts_with("sha256:"));

        let approval = sign_security_rotation_approval(
            SecurityRotationAaApproval {
                issuer_id: issuer,
                station_id: sample_account_id().station_id,
                account_id: sample_account_id(),
                authorizing_device_id: sample_device_id(),
                device_generation: 3,
                transaction_id: sample_tx_id(),
                prepared_plan_digest: sample_hash('a'),
                request_intent_digest: continue_digest,
                execution_window_expires_at: continue_req.execution_window_expires_at(),
                purpose:
                    SecurityRotationAaApprovalPurpose::SecurityRotationContinueIrreversiblePrefix,
                issued_at: now,
                expires_at: now + SignedDuration::from_mins(5),
                verification_method: arkret_wire::DidUrl::new(
                    "did:webvh:z6mkstation:auth.example#account-authority",
                )
                .unwrap(),
                signature: Base64UrlString::new("A".repeat(86)).unwrap(),
            },
            &signing_key,
        )
        .unwrap();

        continue_req.validate_response(&approval).unwrap();
        let mut changed = approval.clone();
        changed.execution_window_expires_at = Some(now + SignedDuration::from_mins(9));
        assert!(continue_req.validate_response(&changed).is_err());
        let encoded = serde_json::to_value(&approval).unwrap();
        assert_eq!(
            encoded["rotation_kind"],
            "security_rotation_continue_irreversible_prefix"
        );
        assert!(encoded.get("purpose").is_none());
        let preimage = approval.signing_bytes().unwrap();
        assert!(preimage.starts_with(b"ak.security_rotation_aa_approval.v1\n"));
        let raw_sig = arkret_canonical::base64url_decode(approval.signature.as_str()).unwrap();
        let sig = ed25519_dalek::Signature::from_slice(&raw_sig).unwrap();
        verifying_key.verify(&preimage, &sig).unwrap();
    }
}
