use arkret_identifiers::DidCoreId;
use arkret_models_kernel::session_grant_bodies::RecoverySessionGrantRequestBody;
use arkret_models_kernel::session_grants::{
    AgentSessionGrantRequestBody, HumanSessionGrantRequestBody, SessionGrantRequestBody,
    SessionGrantResponseBody,
};
use coauth_data::user::PrincipalDidRepository as _;
use coauth_data::{
    LocalAccountId, NewSessionGrantOperation, RepositoryAccess as _, SessionGrantCommitOutcome,
    SessionGrantOperation, SessionGrantReserveOutcome,
};
use salvo::prelude::*;

use super::*;
use crate::handlers::arkret::canonical_response::ArkretCanonicalJson;
use crate::handlers::arkret::*;
use crate::services::session_grant::{
    AgentGrantIssuance, HumanGrantIssuance, RecoveryGrantIssuance, SessionGrantError,
    SessionGrantIssuanceSeed, commit_session_grant_issuance,
    issue_recovery_session_grant_for_audience, issue_session_grant_for_audience,
    mint_agent_session_grant,
};
use crate::services::station_trust::owning_station_id_for;

mod command;

// ── Canonical Account Authority session-grant issuance ─────────────
//
// Human issuance consumes a Bound AccountHandoff plus an accepted-device PoP.
// Agent issuance is a separate scoped request variant. OIDC authorization
// codes are consumed only by AccountHandoff creation.

/// `POST /_arkret/gate/account/session-grants` — canonical session-grant
/// issuance. Returns the SDK `SessionGrantResponseBody`.
#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(request_body = crate::salvo_utils::OpenApiObject, responses((status_code = 200, description = "Accepted", body = arkret_models_identity::SessionGrantResponseBody))))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub async fn issue_session_grant_endpoint(
    req: &mut Request,
    depot: &Depot,
) -> Result<ArkretCanonicalJson, ArkretRouteError> {
    let raw_body: serde_json::Value = req
        .parse_json()
        .await
        .map_err(|_| ArkretRouteError::BadRequest("invalid json body".into()))?;
    require_principal_id(&raw_body)?;
    let body: SessionGrantRequestBody =
        serde_json::from_value(raw_body.clone()).map_err(|error| {
            ArkretRouteError::coded(
                StatusCode::UNPROCESSABLE_ENTITY,
                arkret_wire::ErrorCode::SCHEMA_VIOLATION,
                error.to_string(),
            )
        })?;
    body.validate().map_err(|error| {
        // A well-formed proof bound to a different resource or signer is an
        // authentication failure. Never expose the principal or a lifecycle
        // distinction when rejecting the binding before issuer lookup.
        if let SessionGrantRequestBody::Agent(agent) = &body {
            let principal =
                arkret_identity::verification_method_did(agent.proof.verification_method.as_str())
                    .ok()
                    .and_then(|did| arkret_identifiers::project_did_to_core_id(&did).ok());
            if agent.agent_account_id.station_id != agent.proof.audience_id
                || principal.as_ref() != Some(&agent.agent_account_id.principal_id)
                || agent
                    .canonical_request_digest()
                    .is_ok_and(|digest| digest != agent.proof.request_canonical_digest)
            {
                return grant_proof_invalid("invalid Agent session proof binding");
            }
        }
        ArkretRouteError::coded(
            StatusCode::UNPROCESSABLE_ENTITY,
            arkret_wire::ErrorCode::SCHEMA_VIOLATION,
            error.to_string(),
        )
    })?;
    match body {
        SessionGrantRequestBody::Agent(agent) => {
            let dpop_binding = extract_kickoff_dpop(req, depot).await?;
            let binding = require_agent_key_proof_dpop_binding(dpop_binding)?;
            let expected_target =
                crate::services::dpop::dpop_htu(&depot.url_builder()?.http_base(), req);
            require_agent_request_binding(
                &agent.proof.holder_jkt,
                &agent.proof.issuer_id,
                &agent.proof.canonical_target_uri,
                &binding.jkt,
                &owning_station_id_for(&depot.arkret_config()?),
                &expected_target,
            )?;
            command::agent(depot, agent, binding)
                .await
                .map(ArkretCanonicalJson)
        }
        SessionGrantRequestBody::Human(human) => {
            let (handoff_token, dpop) =
                super::super::account_handoff::verify_account_handoff_holder_without_lookup(
                    req, depot,
                )?;
            command::human(depot, human, handoff_token, dpop)
                .await
                .map(ArkretCanonicalJson)
        }
        SessionGrantRequestBody::Recovery(recovery) => {
            let (handoff_token, dpop) =
                super::super::account_handoff::verify_account_handoff_holder_without_lookup(
                    req, depot,
                )?;
            command::recovery(depot, recovery, handoff_token, dpop)
                .await
                .map(ArkretCanonicalJson)
        }
    }
}

async fn extract_kickoff_dpop(
    req: &Request,
    depot: &Depot,
) -> Result<Option<crate::handlers::account::auth::DpopSessionBinding>, ArkretRouteError> {
    let url_builder = depot.url_builder()?;
    crate::handlers::account::auth::extract_dpop_binding_for_kickoff_without_replay(
        req,
        depot,
        &url_builder,
    )
    .map_err(|error| grant_proof_invalid(format!("invalid grant-binding DPoP proof: {error}")))
}

fn require_agent_key_proof_dpop_binding(
    binding: Option<crate::handlers::account::auth::DpopSessionBinding>,
) -> Result<crate::handlers::account::auth::DpopSessionBinding, ArkretRouteError> {
    let binding = binding.ok_or_else(|| {
        ArkretRouteError::coded(
            StatusCode::UNAUTHORIZED,
            arkret_wire::ReasonCode::DID_PROOF_REQUIRED,
            "agent_key_proof session grant requires a grant-binding DPoP proof",
        )
    })?;
    Ok(binding)
}

fn grant_proof_invalid(message: impl Into<String>) -> ArkretRouteError {
    ArkretRouteError::CodedDetailed {
        status: StatusCode::UNAUTHORIZED,
        code: arkret_wire::ErrorCode::SIGNATURE_INVALID,
        message: message.into(),
        details: vec![(
            "reason_code",
            serde_json::Value::String(arkret_wire::ReasonCode::PROOF_INVALID.to_owned()),
        )],
    }
}

pub(super) fn agent_session_rejection(
    rejection: crate::handlers::account::agents::AgentAuthRejection,
) -> ArkretRouteError {
    // Let the registry project the exact reason to its code and recovery class.
    ArkretRouteError::coded(
        rejection.http_status(),
        rejection.reason_code().unwrap_or(rejection.code()),
        rejection.code(),
    )
}

fn require_agent_request_binding(
    signed_holder: &str,
    signed_issuer: &arkret_wire::DidCoreId,
    signed_target: &str,
    holder: &str,
    issuer: &arkret_wire::DidCoreId,
    target: &str,
) -> Result<(), ArkretRouteError> {
    if signed_holder != holder || signed_issuer != issuer || signed_target != target {
        return Err(grant_proof_invalid(
            "Agent proof does not bind the verified DPoP holder, issuer and target",
        ));
    }
    Ok(())
}

fn require_principal_id(raw_body: &serde_json::Value) -> Result<(), ArkretRouteError> {
    let top_level = raw_body
        .get("principal_id")
        .and_then(serde_json::Value::as_str);
    let human_proof = raw_body
        .get("accepted_device_possession_proof")
        .and_then(|proof| proof.get("account_id"))
        .and_then(|account| account.get("principal_id"))
        .and_then(serde_json::Value::as_str);
    if top_level
        .or(human_proof)
        .or_else(|| {
            raw_body
                .pointer("/agent_account_id/principal_id")
                .and_then(serde_json::Value::as_str)
        })
        .is_none_or(|principal_id| principal_id.trim().is_empty())
    {
        return Err(ArkretRouteError::coded(
            StatusCode::NOT_FOUND,
            arkret_wire::ReasonCode::PRINCIPAL_UNKNOWN,
            "principal_unknown",
        ));
    }
    Ok(())
}

fn map_session_grant_material_error(error: SessionGrantError) -> ArkretRouteError {
    match error {
        SessionGrantError::PrincipalUnknown => ArkretRouteError::coded(
            StatusCode::NOT_FOUND,
            arkret_wire::ReasonCode::PRINCIPAL_UNKNOWN,
            "principal_unknown",
        ),
        other => ArkretRouteError::Internal(Box::new(other)),
    }
}

pub(crate) fn map_oidc_exchange_error(
    error: crate::handlers::account::auth::oidc_bridge::OidcExchangeError,
) -> ArkretRouteError {
    if error.code == arkret_wire::ErrorCode::INTERNAL_ERROR {
        return ArkretRouteError::Internal(Box::<dyn std::error::Error + Send + Sync>::from(
            error.message,
        ));
    }
    let (status, code) = match error.code {
        arkret_wire::ReasonCode::PROOF_INVALID
        | "invalid_authorization_code"
        | "invalid_client" => return super::super::account_handoff::proof_invalid(error.message),
        "invalid_audience" => (
            StatusCode::BAD_REQUEST,
            arkret_wire::ReasonCode::AUDIENCE_MISMATCH,
        ),
        "invalid_request" => (
            StatusCode::UNPROCESSABLE_ENTITY,
            arkret_wire::ErrorCode::SCHEMA_VIOLATION,
        ),
        "invalid_discovery_binding" => (
            StatusCode::CONFLICT,
            arkret_wire::ErrorCode::FAILED_PRECONDITION,
        ),
        "upstream_link_required" => (
            StatusCode::FORBIDDEN,
            arkret_wire::ErrorCode::CLAIM_REQUIRED,
        ),
        "principal_unknown" => (
            StatusCode::NOT_FOUND,
            arkret_wire::ReasonCode::PRINCIPAL_UNKNOWN,
        ),
        code @ arkret_wire::ReasonCode::DEVICE_REVOKED => (StatusCode::CONFLICT, code),
        // Account lifecycle statuses are context-dependent: the Spec registry
        // splits them per entry point, and issuance is the
        // `session_issuance_or_refresh` context. Read the split from the
        // generated table rather than restating it here.
        "account_locked" | "account_suspended" | "account_deactivated" | "account_erased" => (
            super::account_lifecycle_status(
                error.code,
                arkret_wire::ErrorStatusContext::SessionIssuanceOrRefresh,
            ),
            error.code,
        ),
        "account_unavailable" | "principal_account_registration_failed" => (
            StatusCode::SERVICE_UNAVAILABLE,
            arkret_wire::ReasonCode::SERVICE_UNAVAILABLE,
        ),
        "session_grant_denied" => (
            StatusCode::FORBIDDEN,
            arkret_wire::ReasonCode::POLICY_DENIED,
        ),
        _ => (
            StatusCode::UNPROCESSABLE_ENTITY,
            arkret_wire::ErrorCode::SCHEMA_VIOLATION,
        ),
    };
    let message = if error.code == code {
        error.message
    } else {
        format!("reason_code={}; {}", error.code, error.message)
    };
    ArkretRouteError::coded(status, code, message)
}

fn bounded_issue_expiry(
    now: arkret_canonical::Timestamp,
    ttl: jiff::SignedDuration,
    cap: Option<arkret_canonical::Timestamp>,
) -> arkret_canonical::Timestamp {
    // Freeze the same canonical precision before both reservation and signing.
    // PostgreSQL handoff timestamps may contain microseconds; rounding down
    // preserves the authority's expiry bound without changing frozen material.
    arkret_canonical::normalize_timestamp_canonical(
        cap.map_or(now + ttl, |cap| (now + ttl).min(cap)),
    )
}

#[cfg(test)]
mod tests;
