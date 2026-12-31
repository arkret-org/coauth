//! `ak.gate.account.device_revoke_approval.command.issue.v1`
//! (`POST /_arkret/gate/account/device-revoke-approvals`).

use arkret_identifiers::SessionGrantSecret;
use arkret_models_crypto::security_transaction::{
    DeviceRevokeApproval, DeviceRevokeApprovalRequestBody,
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

fn sign_device_revoke_approval(
    mut approval: DeviceRevokeApproval,
    signing_key: &ed25519_dalek::SigningKey,
) -> Result<DeviceRevokeApproval, String> {
    let preimage = approval.signing_bytes().map_err(|e| e.to_string())?;
    let sig = signing_key.sign(&preimage);
    approval.signature = Base64UrlString::new(arkret_canonical::base64url_encode(sig.to_bytes()))
        .map_err(std::borrow::ToOwned::to_owned)?;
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
        arkret_wire::ReasonCode::REAUTHENTICATION_REQUIRED,
        "fresh Account Authority authentication is required for device revoke approval",
    )
}

#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(request_body = crate::salvo_utils::OpenApiObject))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub async fn issue_device_revoke_approval(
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
    let body: DeviceRevokeApprovalRequestBody = req.parse_json().await.map_err(|_| {
        ArkretRouteError::BadRequest("invalid device revoke approval request".into())
    })?;
    let clock = crate::handlers::make_clock();
    body.account_id.validate().map_err(|error| {
        ArkretRouteError::coded(
            StatusCode::UNPROCESSABLE_ENTITY,
            arkret_wire::ErrorCode::SCHEMA_VIOLATION,
            error.to_string(),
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
    if body.account_id != metadata.account_id
        || &body.authorizing_device_id != device_id
        || metadata.device_binding.as_ref().is_none_or(|binding| {
            binding.device_id != *device_id || binding.device_generation != body.device_generation
        })
    {
        return Err(proof_invalid(
            "device revoke approval target does not match the authenticated Account and Device",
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
        .filter(coauth_data::User::is_valid)
        .ok_or_else(authentication_required)?;
    let binding = repo
        .principal_did()
        .get_by_principal_id_and_audience_for_gate(
            metadata.account_id.principal_id.as_str(),
            metadata.audience_id.as_str(),
        )
        .await?
        .filter(|binding| binding.user_id == user.id && binding.account_id == metadata.account_id)
        .ok_or_else(|| proof_invalid("device revoke target is outside the exact Account"))?;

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

    let verification_method = prepared.verification_method().clone();
    let signing_seed = keyring
        .account_authority_seed()
        .map_err(|error| ArkretRouteError::Internal(Box::new(error)))?;
    let approval = DeviceRevokeApproval {
        issuer_id: issuer.clone(),
        station_id: metadata.account_id.station_id.clone(),
        account_id: metadata.account_id.clone(),
        authorizing_device_id: device_id.clone(),
        device_generation: body.device_generation,
        revoke_event_id: body.revoke_event_id,
        issued_at: now,
        expires_at,
        verification_method,
        signature: Base64UrlString::new("A".repeat(86))
            .map_err(|error| ArkretRouteError::Internal(error.into()))?,
    };
    issuer_context
        .ensure_current_authority(&issuer)
        .map_err(|error| ArkretRouteError::Internal(error.into()))?;
    let approval = sign_device_revoke_approval(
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
    use ed25519_dalek::Verifier as _;

    use super::*;

    #[test]
    fn approval_signature_binds_the_generation() {
        let mut approval = DeviceRevokeApproval {
            issuer_id: arkret_wire::DidCoreId::new("ak:did_core:web:aa.example").unwrap(),
            station_id: arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
            account_id: arkret_wire::AccountId::new(
                arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
                arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
            ),
            authorizing_device_id: arkret_wire::DeviceId::new(
                "ak:device:01964137-0000-7000-8000-00000000000a",
            )
            .unwrap(),
            device_generation: 1,
            revoke_event_id: arkret_wire::EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [7; 32],
            ),
            issued_at: arkret_canonical::Timestamp::from_millisecond(1000).unwrap(),
            expires_at: arkret_canonical::Timestamp::from_millisecond(120000).unwrap(),
            verification_method: arkret_wire::DidUrl::new("did:web:aa.example#authority").unwrap(),
            signature: Base64UrlString::new("A".repeat(86)).unwrap(),
        };
        let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        approval = sign_device_revoke_approval(approval, &key).unwrap();
        let sig = key.sign(&approval.signing_bytes().unwrap());
        assert_eq!(
            arkret_canonical::base64url_encode(sig.to_bytes()),
            approval.signature.as_str()
        );
        approval.device_generation += 1;
        assert!(
            key.verifying_key()
                .verify(&approval.signing_bytes().unwrap(), &sig)
                .is_err()
        );
    }
}
