use arkret_identifiers::SessionGrantSecret;
use arkret_models_identity::{SessionGrantCredentialClass, SessionGrantHolderBinding};
use arkret_wire::recovery_policy_approval::{
    RECOVERY_POLICY_APPROVAL_MAX_AGE, RECOVERY_POLICY_AUTHENTICATION_MAX_AGE,
    RecoveryPolicyApprovalCore, RecoveryPolicyApprovalRequestBody,
};
use coauth_data::RepositoryAccess as _;
use coauth_data::user::{PrincipalDidRepository as _, UserRepository as _};
use salvo::prelude::*;

use super::canonical_response::ArkretCanonicalJson;
use super::{ArkretRouteError, owning_station_id_for};
use crate::handlers::common::DepotExt as _;
use crate::services::dpop::{
    DpopVerifier, dpop_authorization_token, dpop_header_from_request, dpop_htu, dpop_replay_record,
    verified_proof_valid_through,
};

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
        "fresh Account Authority authentication is required for recovery policy publication",
    )
}

#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(request_body = crate::salvo_utils::OpenApiObject))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub async fn issue_recovery_policy_approval(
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
    let body: RecoveryPolicyApprovalRequestBody = req.parse_json().await.map_err(|_| {
        ArkretRouteError::BadRequest("invalid recovery policy approval request".into())
    })?;
    body.validate().map_err(|error| {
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
    let clock = crate::handlers::make_clock();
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
        .filter(|binding| {
            binding.user_id == user.id
                && binding.account_id == metadata.account_id
                && binding.principal_control_realm_id == body.realm_id
        })
        .ok_or_else(|| proof_invalid("recovery policy target is outside the exact Account PCR"))?;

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
    let core = RecoveryPolicyApprovalCore {
        approval_nonce: uuid::Uuid::now_v7(),
        account_id: metadata.account_id.clone(),
        session_grant_ref: metadata.grant_ref(),
        device_id: device_id.clone(),
        holder_jkt: metadata.cnf_jkt.clone(),
        target: body,
        issued_at: now,
        expires_at,
        verification_method,
    };
    issuer_context
        .ensure_current_authority(&issuer)
        .map_err(|error| ArkretRouteError::Internal(error.into()))?;
    let approval = arkret_signatures::recovery_policy_approval::sign_recovery_policy_approval(
        core,
        &crate::arkret_key_bridge::sdk_signing_key_from_seed_bytes(&signing_seed),
    )
    .map_err(|error| ArkretRouteError::Internal(Box::new(error)))?;
    let bytes = arkret_canonical::canonical_json_bytes(&approval)?;
    repo.save().await?;
    Ok(ArkretCanonicalJson(bytes))
}
