use arkret_identifiers::{DeviceId, SessionGrantId};
use arkret_models_kernel::account_lifecycle::SessionRevokeRequestBody;
use coauth_data::{
    NewSessionGrantOperation, RepositoryAccess, SessionGrant, SessionGrantProofAuthorization,
    SessionGrantReserveOutcome, SessionGrantRevokeOutcome, SessionGrantRevokeSelector,
};
use jiff::SignedDuration;
use salvo::prelude::*;
use sha2::Digest as _;

use super::*;
use crate::handlers::arkret::*;
#[cfg(test)]
use crate::services::session_grant::AgentGrantIssuance;
#[cfg(test)]
use crate::services::session_grant::SessionGrantIssuanceSeed;
#[cfg(test)]
use crate::services::session_grant::mint_agent_session_grant;
use crate::services::station_trust::owning_station_id_for;

const SESSION_REVOKE_PROOF_MAX_WINDOW_SECS: i64 = 300;

fn session_grant_not_found() -> ArkretRouteError {
    ArkretRouteError::coded(
        StatusCode::NOT_FOUND,
        arkret_wire::ReasonCode::SESSION_GRANT_NOT_FOUND,
        "session grant is unknown, inactive, or not owned by the current principal",
    )
}

fn selector_conflict(message: impl Into<String>) -> ArkretRouteError {
    ArkretRouteError::coded(
        StatusCode::UNPROCESSABLE_ENTITY,
        arkret_wire::ReasonCode::SESSION_REVOKE_SELECTOR_CONFLICT,
        message,
    )
}

fn lifecycle_proof_required(message: impl Into<String>) -> ArkretRouteError {
    ArkretRouteError::coded(
        StatusCode::UNAUTHORIZED,
        arkret_wire::ReasonCode::DID_PROOF_REQUIRED,
        message,
    )
}

fn lifecycle_proof_invalid(message: impl Into<String>) -> ArkretRouteError {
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

fn dpop_session_grant(req: &Request) -> Result<&str, ArkretRouteError> {
    crate::services::dpop::dpop_authorization_token(req).ok_or_else(|| {
        ArkretRouteError::Unauthorized("Authorization: DPoP <session_grant> is required".to_owned())
    })
}

async fn parse_session_revoke_body(
    req: &mut Request,
) -> Result<SessionRevokeRequestBody, ArkretRouteError> {
    req.parse_json::<SessionRevokeRequestBody>()
        .await
        .map_err(|_| ArkretRouteError::BadRequest("invalid session revoke body".to_owned()))
}

enum RevokeSelector {
    Current,
    Grant(SessionGrantId),
    Device(DeviceId),
    All,
}

fn revoke_selector(body: &SessionRevokeRequestBody) -> Result<RevokeSelector, ArkretRouteError> {
    if body.all_sessions == Some(false) {
        return Err(selector_conflict(
            "all_sessions selector must be omitted or set to true",
        ));
    }

    let mut selector_count = 0;
    if body.target_session_grant_id.is_some() {
        selector_count += 1;
    }
    if body.target_device_id.is_some() {
        selector_count += 1;
    }
    if body.all_sessions == Some(true) {
        selector_count += 1;
    }
    if selector_count > 1 {
        return Err(selector_conflict(
            "target_session_grant_id, target_device_id and all_sessions are mutually exclusive",
        ));
    }
    body.validate_shape()
        .map_err(|error| selector_conflict(error.to_string()))?;
    if let Some(target_session_grant_id) = body.target_session_grant_id.clone() {
        Ok(RevokeSelector::Grant(target_session_grant_id))
    } else if let Some(target_device_id) = body.target_device_id.clone() {
        Ok(RevokeSelector::Device(target_device_id))
    } else if body.all_sessions == Some(true) {
        Ok(RevokeSelector::All)
    } else {
        Ok(RevokeSelector::Current)
    }
}

fn canonical_revoke_intent(
    body: &SessionRevokeRequestBody,
    authorizing_grant_id: &SessionGrantId,
    holder_binding: &str,
    selector: &coauth_data::SessionGrantRevokeTarget,
) -> Result<Vec<u8>, ArkretRouteError> {
    Ok(arkret_canonical::canonical_json_bytes(
        &serde_json::json!({
            "presented_grant_id": authorizing_grant_id,
            "holder_jkt": holder_binding,
            "selector": selector,
            "request": body,
        }),
    )?)
}

fn grant_payload(grant: &SessionGrant) -> Option<SessionGrantMetadata> {
    grant
        .metadata
        .validate()
        .ok()
        .map(|()| grant.metadata.clone())
}

fn grant_is_agent_delegated_to_controller(
    grant: &SessionGrant,
    controller_principal_id: &str,
) -> bool {
    let Some(payload) = grant_payload(grant) else {
        return false;
    };
    if payload.proof_kind != Some(arkret_models_identity::SessionGrantProofKind::AgentKeyProof) {
        return false;
    }
    payload
        .scope_details
        .as_ref()
        .map(|details| details.controller_principal_id.as_str())
        .is_some_and(|value| value == controller_principal_id)
}

fn grant_is_owned_by_current_principal(grant: &SessionGrant, principal_id: &str) -> bool {
    grant.subject_id.as_str() == principal_id
        || grant_is_agent_delegated_to_controller(grant, principal_id)
}

use crate::handlers::arkret::canonical_response::ArkretCanonicalJson;

#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(request_body = Option<crate::salvo_utils::OpenApiObject>, responses((status_code = 200, description = "Accepted", body = arkret_models_kernel::account_lifecycle::SessionRevokeResponseBody))))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub async fn revoke_session_grant_endpoint(
    req: &mut Request,
    depot: &Depot,
) -> Result<ArkretCanonicalJson, ArkretRouteError> {
    use crate::services::dpop::{DpopVerifier, dpop_header_from_request, dpop_htu};

    let url_builder = depot.url_builder()?;
    let arkret_config = depot.arkret_config()?;

    let clock = crate::handlers::make_clock();
    let mut rng = crate::handlers::make_rng();

    let body = parse_session_revoke_body(req).await?;
    let selector = revoke_selector(&body)?;
    let service_id = owning_station_id_for(&arkret_config);
    let now = clock.now();
    let mut repo = depot.repo().await?;
    let presented_session_grant =
        arkret_identifiers::SessionGrantSecret::new(dpop_session_grant(req)?)
            .map_err(|_| lifecycle_proof_invalid("invalid opaque session credential"))?;
    let dpop_header = dpop_header_from_request(req)
        .ok_or_else(|| lifecycle_proof_required("session revoke requires holder DPoP proof"))?;
    let current_grant = repo
        .oauth_session_grant()
        .lookup_by_secret(&service_id, &presented_session_grant)
        .await?
        .ok_or_else(session_grant_not_found)?;
    let presented_claims = current_grant.metadata.clone();
    if presented_claims.id != current_grant.grant_id
        || presented_claims.issuer_id != current_grant.issuer_id
        || presented_claims.account_id.principal_id != current_grant.subject_id
    {
        return Err(lifecycle_proof_invalid(
            "presented session grant does not match the issuer_id ledger",
        ));
    }
    let htm = req.method().as_str().to_ascii_uppercase();
    let htu = dpop_htu(&url_builder.http_base(), req);
    let dpop = DpopVerifier::verify_without_replay(
        &dpop_header,
        &htm,
        &htu,
        now,
        Some(presented_session_grant.as_str()),
    )
    .map_err(|error| lifecycle_proof_invalid(error.to_string()))?;
    let expected_jkt = presented_claims
        .session_public_key
        .thumbprint_sha256()
        .map_err(|error| lifecycle_proof_invalid(error.to_string()))?;
    DpopVerifier::require_matching_jkt(&dpop.jkt, &expected_jkt)
        .map_err(|error| lifecycle_proof_invalid(error.to_string()))?;
    let holder_binding = dpop.jkt;
    let dpop_jti = dpop.claims.jti;
    if current_grant.issuer_id != service_id
        || grant_payload(&current_grant).is_none_or(|claims| {
            claims.validate().is_err()
                || claims.id != current_grant.grant_id
                || claims.issuer_id != current_grant.issuer_id
                || claims.account_id.principal_id != current_grant.subject_id
        })
    {
        return Err(lifecycle_proof_invalid(
            "authorizing session grant does not match the issuer ledger",
        ));
    }

    let current_device_id = current_grant
        .device_id
        .as_ref()
        .map(|value| DeviceId::new(value.clone()))
        .transpose()
        .map_err(|error| {
            ArkretRouteError::coded(
                StatusCode::BAD_REQUEST,
                arkret_wire::ReasonCode::PARAM_INVALID,
                format!("current session grant device_id is invalid: {error}"),
            )
        })?;

    let cross_session = match &selector {
        RevokeSelector::Current => false,
        RevokeSelector::Grant(target_session_grant_id) => {
            target_session_grant_id != &current_grant.grant_id
        }
        RevokeSelector::Device(_) | RevokeSelector::All => true,
    };
    let current_principal_id = current_grant.subject_id.clone();
    let target_session_grant_id = match &selector {
        RevokeSelector::Current => Some(current_grant.grant_id.clone()),
        RevokeSelector::Grant(target_session_grant_id) => {
            let target = repo
                .oauth_session_grant()
                .lookup_by_grant_id(&service_id, target_session_grant_id)
                .await?
                .filter(|grant| {
                    grant_is_owned_by_current_principal(grant, current_principal_id.as_str())
                })
                .ok_or_else(session_grant_not_found)?;
            Some(target.grant_id)
        }
        RevokeSelector::Device(_) | RevokeSelector::All => None,
    };
    let operation_selector = match &selector {
        RevokeSelector::Current | RevokeSelector::Grant(_) => {
            coauth_data::SessionGrantRevokeTarget::Grant {
                grant_id: target_session_grant_id
                    .as_ref()
                    .expect("grant selector has an id")
                    .clone(),
            }
        }
        RevokeSelector::Device(target_device_id) => coauth_data::SessionGrantRevokeTarget::Device {
            subject_id: current_principal_id.clone(),
            device_id: target_device_id.to_string(),
        },
        RevokeSelector::All => coauth_data::SessionGrantRevokeTarget::AllForSubject {
            subject_id: current_principal_id.clone(),
        },
    };
    let canonical_intent = canonical_revoke_intent(
        &body,
        &current_grant.grant_id,
        &holder_binding,
        &operation_selector,
    )?;
    let canonical_intent_digest: [u8; 32] = sha2::Sha256::digest(&canonical_intent).into();
    let request_identity = format!(
        "revoke:{}",
        hex::encode(sha2::Sha256::digest(
            arkret_canonical::canonical_json_bytes(&(
                &current_grant.metadata.account_id,
                &holder_binding,
                &body.request_id
            ))?
        ))
    );
    let proof_expires_at = std::cmp::min(
        current_grant.expires_at,
        now + SignedDuration::from_secs(SESSION_REVOKE_PROOF_MAX_WINDOW_SECS),
    );
    let reserved = repo
        .oauth_session_grant()
        .reserve_operation(
            &mut rng,
            &*clock,
            NewSessionGrantOperation {
                issuer_id: current_grant.issuer_id.clone(),
                operation: coauth_data::SessionGrantOperationDescriptor::Revoke {
                    selector: operation_selector,
                },
                proof_kind: None,
                request_identity: &request_identity,
                canonical_intent_digest,
                canonical_intent: &canonical_intent,
                target_session_grant_id: target_session_grant_id.as_ref(),
                grant_not_before: None,
                grant_expires_at: None,
                retained_until: proof_expires_at + jiff::SignedDuration::from_hours((7) * 24),
            },
        )
        .await?;
    let operation = match reserved {
        SessionGrantReserveOutcome::Reserved(operation) => operation,
        SessionGrantReserveOutcome::Pending(operation)
            if operation.state == coauth_data::SessionGrantOperationState::Reserved =>
        {
            operation
        }
        SessionGrantReserveOutcome::Replay(operation) => {
            let bytes = operation.canonical_outcome.ok_or_else(|| {
                ArkretRouteError::coded(
                    StatusCode::SERVICE_UNAVAILABLE,
                    arkret_wire::ReasonCode::SESSION_GRANT_REPLAY_INDETERMINATE,
                    "revoke replay has no canonical outcome",
                )
            })?;
            if !repo
                .dpop_replay()
                .consume_jti(crate::services::dpop::dpop_replay_record(&dpop_jti, now))
                .await?
            {
                repo.cancel().await?;
                return Err(lifecycle_proof_invalid(
                    "session revoke DPoP JTI was already consumed",
                ));
            }
            repo.save().await?;
            return Ok(ArkretCanonicalJson(bytes));
        }
        SessionGrantReserveOutcome::Conflict(_) => {
            repo.cancel().await.ok();
            return Err(ArkretRouteError::coded(
                StatusCode::CONFLICT,
                arkret_wire::ErrorCode::DUPLICATE_CONFLICT,
                "revoke request_id conflicts with a different canonical intent",
            ));
        }
        SessionGrantReserveOutcome::Indeterminate(_) => {
            repo.save().await?;
            return Err(ArkretRouteError::coded(
                StatusCode::SERVICE_UNAVAILABLE,
                arkret_wire::ReasonCode::SESSION_GRANT_REPLAY_INDETERMINATE,
                "revoke replay material is unavailable",
            ));
        }
        SessionGrantReserveOutcome::Pending(_) => {
            repo.cancel().await.ok();
            return Err(ArkretRouteError::coded(
                StatusCode::SERVICE_UNAVAILABLE,
                arkret_wire::ReasonCode::SESSION_GRANT_REPLAY_INDETERMINATE,
                "revoke authorization checkpoint is incomplete",
            ));
        }
    };

    // Exact committed replay wins before current grant or proof-time checks.
    if !current_grant.is_active(&clock) {
        repo.cancel().await.ok();
        if current_grant.expires_at <= now {
            return Err(ArkretRouteError::session_grant_replay_expired(
                current_grant.grant_id,
            ));
        }
        let state = super::replay_terminal_state(current_grant.lifecycle_state)
            .expect("lifecycle state checked to be terminal above");
        return Err(ArkretRouteError::session_grant_replay_terminal(
            current_grant.grant_id,
            state,
        ));
    }

    // Cross-session withdrawal requires a device-bound grant. The current
    // credential and holder DPoP were verified before reserving the request.
    if cross_session && current_device_id.is_none() {
        repo.cancel().await?;
        return Err(lifecycle_proof_required(
            "cross-session revoke requires a device-bound grant",
        ));
    }
    let inserted = repo
        .dpop_replay()
        .consume_jti(crate::services::dpop::dpop_replay_record(&dpop_jti, now))
        .await?;
    if !inserted {
        repo.cancel().await.ok();
        return Err(lifecycle_proof_invalid(
            "session revoke DPoP JTI was already consumed",
        ));
    }
    let authorization_ref = format!("revoke-proof:{request_identity}");
    let checkpoint = serde_json::json!({
        "kind": "session_revoke",
        "request_identity": request_identity,
        "dpop_jti_digest": crate::services::dpop::dpop_jti_digest(&dpop_jti),
        "request_canonical_digest": arkret_canonical::sha256_digest(&canonical_intent),
    });
    let durable_selector = match &selector {
        RevokeSelector::Current | RevokeSelector::Grant(_) => SessionGrantRevokeSelector::Grant(
            target_session_grant_id
                .as_ref()
                .expect("grant selector has an id"),
        ),
        RevokeSelector::Device(device_id) => SessionGrantRevokeSelector::Device {
            subject_id: &current_principal_id,
            device_id: device_id.as_str(),
        },
        RevokeSelector::All => SessionGrantRevokeSelector::AllForSubject {
            subject_id: &current_principal_id,
        },
    };
    let committed = repo
        .oauth_session_grant()
        .commit_revoke(
            &*clock,
            operation.id,
            SessionGrantProofAuthorization {
                authorization_ref: &authorization_ref,
                checkpoint: &checkpoint,
                proof_expires_at,
            },
            durable_selector,
        )
        .await?;
    let chaos_committed = matches!(&committed, SessionGrantRevokeOutcome::Revoked { .. });
    let response = match committed {
        SessionGrantRevokeOutcome::Revoked { operation, .. } => {
            operation.canonical_outcome.ok_or_else(|| {
                ArkretRouteError::coded(
                    StatusCode::SERVICE_UNAVAILABLE,
                    arkret_wire::ReasonCode::SESSION_GRANT_REPLAY_INDETERMINATE,
                    "revoke commit has no repository canonical outcome",
                )
            })?
        }
        SessionGrantRevokeOutcome::Replay(operation) => {
            operation.canonical_outcome.ok_or_else(|| {
                ArkretRouteError::coded(
                    StatusCode::SERVICE_UNAVAILABLE,
                    arkret_wire::ReasonCode::SESSION_GRANT_REPLAY_INDETERMINATE,
                    "revoke commit replay has no canonical outcome",
                )
            })?
        }
        SessionGrantRevokeOutcome::AlreadyTerminal { operation, .. } => {
            operation.canonical_outcome.ok_or_else(|| {
                ArkretRouteError::coded(
                    StatusCode::SERVICE_UNAVAILABLE,
                    arkret_wire::ReasonCode::SESSION_GRANT_REPLAY_INDETERMINATE,
                    "terminal revoke commit has no repository canonical outcome",
                )
            })?
        }
        SessionGrantRevokeOutcome::Indeterminate(_) => {
            repo.save().await?;
            return Err(ArkretRouteError::coded(
                StatusCode::SERVICE_UNAVAILABLE,
                arkret_wire::ReasonCode::SESSION_GRANT_REPLAY_INDETERMINATE,
                "revoke outcome is indeterminate",
            ));
        }
    };

    repo.save().await?;
    if chaos_committed {
        super::super::test_chaos::maybe_delay_post_commit(
            "session_grant_revoke_post_commit_pre_response",
            &request_identity,
        )
        .await;
    }
    Ok(ArkretCanonicalJson(response))
}

#[cfg(test)]
mod tests {
    use coauth_config::{ArkretConfig, DeploymentProfileConfig, PrincipalMethodConfig};
    use coauth_iana::jose::{JsonWebKeyOperation, JsonWebKeyUse};
    use coauth_jose::jwk::JsonWebKeyPublicParameters;
    use coauth_keyring::PrivateKey;
    use coauth_oauth_types::scope::Scope;
    use jiff::SignedDuration;
    use rand_chacha::ChaChaRng;
    use rand_core::SeedableRng;

    use super::*;

    fn personal_did_web_config() -> ArkretConfig {
        ArkretConfig {
            deployment_profile: DeploymentProfileConfig::PersonalNode,
            principal_method: PrincipalMethodConfig::DidWebvh,
            runtime_owning_station_identity: coauth_config::RuntimeOwningStationIdentity::fixture(
                "did:web:auth.example",
            ),
            ..ArkretConfig::default()
        }
    }

    fn agent_session_grant(controller_principal_id: &str) -> SessionGrant {
        let now = arkret_canonical::Timestamp::now();
        let mut session_rng = ChaChaRng::seed_from_u64(0x4e18);
        let session_key = PrivateKey::generate_ed25519(&mut session_rng);
        let session_public_key = serde_json::to_string(
            &coauth_keyring::JsonWebKey::new(JsonWebKeyPublicParameters::from(&session_key))
                .with_use(JsonWebKeyUse::Sig)
                .with_key_ops(vec![JsonWebKeyOperation::Verify])
                .with_kid("agent-revoke-session-key"),
        )
        .unwrap();
        let issuance_seed = SessionGrantIssuanceSeed::new(
            SessionGrantId::new_v7_at(1_794_657_600_000),
            arkret_identifiers::SessionGrantSecret::from_bytes([0x51; 32]),
            "agent-revoke-test-session",
            now,
            now + SignedDuration::from_mins(15),
        )
        .unwrap();
        let material = mint_agent_session_grant(
            &issuance_seed,
            &personal_did_web_config(),
            AgentGrantIssuance {
                agent_id: &arkret_identifiers::DidCoreId::new("ak:did_core:web:agent.example").unwrap(),
                local_account_id: coauth_data::LocalAccountId::new("test-account").unwrap(),
                audience_id: arkret_identifiers::DidCoreId::new("ak:did_core:web:coland.example").unwrap(),
                scopes: vec!["ak.self.committed_event.stream.subscribe.v1".to_owned()],
                dpop_jkt: arkret_models_identity::CanonicalSessionPublicJwk::new(session_public_key.clone()).unwrap().thumbprint_sha256().unwrap(),
                session_public_key,
                scope_details: serde_json::json!({
                    "controller_principal_id": controller_principal_id,
                    "agent_key_authorization_event_id":"ak:event:AQilOsNi6WF7kBMfOVLw4LjFp75pXSq5WJ0WMmJw3kgK",
                    "realm_ids":[], "strand_ids":[], "resources":{"realm_ids":[],"strand_ids":[]},
                    "constraints":{"allowed_tracks":[],"allowed_data_labels":[],"allowed_endpoints":[]},
                    "capability_grant_ids":[],"policy_refs":[],
                }).as_object().unwrap().clone(),
                agent_key_authorization_ref: arkret_identifiers::EventId::new(
                    "ak:event:AQilOsNi6WF7kBMfOVLw4LjFp75pXSq5WJ0WMmJw3kgK",
                )
                .unwrap(),
                verification_method: arkret_wire::DidUrl::new("did:web:agent.example#runtime-key")
                    .unwrap(),
            },
        )
        .expect("agent grant should mint");

        SessionGrant {
            id: ulid::Ulid::from_string("01J44Q10GR4AMTFZEEF936DTCM").unwrap(),
            grant_id: material.grant_id,
            browser_session_id: None,
            issuer_id: material.issuer_id,
            subject_id: material.subject_id,
            local_account_id: material.local_account_id,
            device_id: material.device_id,
            audience_id: material.audience_id,
            scope: Scope::from_iter(["ak.self.committed_event.stream.subscribe.v1"
                .parse()
                .unwrap()]),
            session_grant: material.session_grant,
            session_chain_handle: material.session_chain_handle,
            metadata: material.metadata,
            session_public_key: material.session_public_key,
            credential_class: material.credential_class,
            created_at: now,
            expires_at: now + SignedDuration::from_mins(15),
            lifecycle_state: coauth_data::SessionGrantLifecycleState::Active,
            revoked_at: None,
            superseded_at: None,
            successor_grant_id: None,
            issuance_operation_id: ulid::Ulid::from_string("01J44Q10GR4AMTFZEEF936DTCN").unwrap(),
        }
    }

    #[test]
    fn agent_key_proof_grant_is_owned_by_accountable_controller_only() {
        let grant = agent_session_grant("ak:did_core:web:controller.example");

        // Agent SessionGrants carry no device coordinate.
        assert_eq!(grant.device_id, None);

        assert!(grant_is_agent_delegated_to_controller(
            &grant,
            "ak:did_core:web:controller.example"
        ));
        assert!(grant_is_owned_by_current_principal(
            &grant,
            "ak:did_core:web:controller.example"
        ));
        assert!(!grant_is_agent_delegated_to_controller(
            &grant,
            "ak:did_core:web:other-controller.example"
        ));
        assert!(!grant_is_owned_by_current_principal(
            &grant,
            "ak:did_core:web:other-controller.example"
        ));
    }

    #[test]
    fn malformed_or_non_agent_grant_is_not_controller_delegated() {
        let mut grant = agent_session_grant("ak:did_core:web:controller.example");
        grant.metadata.scope_details = None;

        assert!(!grant_is_agent_delegated_to_controller(
            &grant,
            "ak:did_core:web:controller.example"
        ));
    }
}
