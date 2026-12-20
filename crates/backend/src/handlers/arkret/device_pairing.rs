//! Account Authority-owned device-pairing atomic creation and code-claim boundary.

use arkret_identity::DidBindingPurpose;
use arkret_models_identity::{
    AccountHandoffAllowedOperation, SessionGrantCredentialClass, SessionGrantHolderBinding,
};
use arkret_models_kernel::device_pairing::{
    AccountDevicePairRequestBody, AccountDevicePairResponseBody, DevicePairingBootstrap,
    DevicePairingCode, DevicePairingCodeClaimRequestBody, DevicePairingCodeClaimResponseBody,
    DevicePairingCreateRequestBody, DevicePairingCreateResponseBody, DevicePairingNonce,
    DevicePairingRequestId, DevicePairingResolveRequestBody, DevicePairingState,
    DevicePairingStatusRequestBody, DevicePairingStatusResponseBody, DevicePairingTargetProof,
};
use arkret_models_kernel::events_payloads::device_identity::{
    DeviceAuthorizationBindingKind, DeviceAuthorizePayload, DeviceOrPrincipalRef,
};
use arkret_signatures::device_pairing::{
    ServerDevicePairingChallenge, verify_server_device_pairing_target_proof,
};
use arkret_wire::{AuthorityCommitStatus, AuthorityRejectionStatus, Hash, StreamRef};
use base64ct::{Base64UrlUnpadded, Encoding as _};
use coauth_data::user::{PrincipalDidRepository as _, UserRepository as _};
use coauth_data::{
    Clock as _, DevicePairingAdmissionCommit, DevicePairingAdmissionReserve,
    DevicePairingAdmissionState, DevicePairingFinalizeCommit, DevicePairingPendingRecord,
    DevicePairingStageInsert, NewDevicePairingAdmission, NewDevicePairingPendingRecord,
    RepositoryAccess,
};
use jiff::SignedDuration;
use rand_core::RngCore;
use salvo::prelude::*;

use super::account_handoff::{proof_invalid, random_opaque};
use super::session_grant::{
    CurrentDeviceAdmission, acquire_private_current_device_admission, require_outer_dpop_fresh,
};
use super::{ArkretCanonicalJson, ArkretRouteError, authenticate_account_handoff};
use crate::handlers::common::{DepotExt as _, extract_bound_activity_tracker};
use crate::services::did_binding;
use crate::services::dpop::{DpopVerifier, dpop_header_from_request, dpop_htu};
use crate::services::peer_protocol_client::{InternalAuthorityChannel, PeerProtocolClientError};

const PAIRING_TTL: SignedDuration = SignedDuration::from_mins(10);
const PAIRING_TOMBSTONE_RETENTION: SignedDuration = SignedDuration::from_hours(24);
const PAIRING_CODE_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const PRIVATE_EVENT_ADMISSION_PATH: &str = "/_coland/account-authority/events/admit";

fn mint_pairing_code(rng: &mut (impl RngCore + ?Sized)) -> DevicePairingCode {
    let mut bytes = [0_u8; 8];
    rng.fill_bytes(&mut bytes);
    let code: String = bytes
        .into_iter()
        .map(|byte| PAIRING_CODE_ALPHABET[usize::from(byte & 31)] as char)
        .collect();
    DevicePairingCode::new(code).expect("closed pairing-code alphabet")
}

fn mint_nonce(rng: &mut (impl RngCore + ?Sized)) -> DevicePairingNonce {
    DevicePairingNonce::new(random_opaque(rng, 32)).expect("32-byte base64url nonce")
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct DevicePairingToken {
    r: DevicePairingRequestId,
    c: DevicePairingCode,
}

fn parse_device_pairing_token(
    token: &str,
) -> Result<(DevicePairingRequestId, DevicePairingCode), ArkretRouteError> {
    let bytes = Base64UrlUnpadded::decode_vec(token).map_err(|_| internal_not_found())?;
    let value: DevicePairingToken =
        serde_json::from_slice(&bytes).map_err(|_| internal_not_found())?;
    let canonical =
        arkret_canonical::canonical_json_bytes(&value).map_err(|_| internal_not_found())?;
    if canonical != bytes {
        return Err(internal_not_found());
    }
    Ok((value.r, value.c))
}

#[derive(serde::Serialize)]
struct PairingAdmissionIntent<'a, T> {
    operation_id: &'static str,
    account_id: &'a arkret_wire::AccountId,
    device_id: &'a arkret_wire::DeviceId,
    request: &'a T,
}

fn valid_stage_idempotency_key(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._~:-".contains(&byte))
}

/// `ak.gate.account.device_pairing.command.create.v1`.
#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(request_body = DevicePairingCreateRequestBody, responses((status_code = 200, description = "Accepted", body = arkret_models_kernel::device_pairing::DevicePairingCreateResponseBody))))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub async fn create_device_pairing(
    req: &mut Request,
    depot: &Depot,
) -> Result<ArkretCanonicalJson, ArkretRouteError> {
    let (handoff, dpop) = authenticate_account_handoff(
        req,
        depot,
        AccountHandoffAllowedOperation::CreateDevicePairing,
    )
    .await?;
    let requester = extract_bound_activity_tracker(req, depot).requester_fingerprint();
    depot
        .limiter()?
        .check_device_pairing(requester, handoff.local_account_id, &dpop.jkt)
        .await
        .map_err(|_| ArkretRouteError::rate_limited("device pairing is rate limited", 60_000))?;

    let body: DevicePairingCreateRequestBody = req
        .parse_json()
        .await
        .map_err(|_| ArkretRouteError::BadRequest("invalid json body".to_owned()))?;
    let key = super::required_header(req, "idempotency-key")?;
    if !valid_stage_idempotency_key(&key)
        || req.headers().get_all("idempotency-key").iter().count() != 1
    {
        return Err(ArkretRouteError::BadRequest(
            "invalid Idempotency-Key".to_owned(),
        ));
    }
    let stage_idempotency_key =
        arkret_canonical::canonical_sha256(&(&body.target_proof.account_id, &dpop.jkt, &key))?;
    let stage_request_digest = Hash::new(arkret_canonical::canonical_sha256(&(&dpop.jkt, &body))?)?;
    let clock = crate::handlers::make_clock();
    let now = arkret_canonical::normalize_timestamp_canonical(clock.now());
    let expires_at = now + PAIRING_TTL;
    let gate_audience_uri = depot
        .url_builder()?
        .http_base()
        .as_str()
        .trim_end_matches('/')
        .to_owned();
    let mut rng = crate::handlers::make_rng();
    let mut repo = depot.repo().await?;

    let user = repo
        .user()
        .lookup(handoff.local_account_id)
        .await?
        .ok_or(ArkretRouteError::NotFound)?;
    let binding = repo
        .principal_did()
        .get_for_user_and_audience(&user, &handoff.audience_id)
        .await?
        .ok_or(ArkretRouteError::NotFound)?;
    if body.target_proof.account_id != binding.account_id
        || body.target_proof.device_id != body.device_id
        || body.target_proof.hpke_key != body.hpke_key
        || body.target_proof.algorithms != body.algorithms
        || body.target_proof.client_nonce != body.client_nonce
        || body.target_proof.gate_audience_uri != gate_audience_uri
    {
        return Err(proof_invalid(
            "pairing proof differs from the authenticated creation request",
        ));
    }
    for _ in 0..8 {
        let device_pairing_request_id = DevicePairingRequestId::new(format!(
            "device_pairing_request:{}",
            uuid::Uuid::now_v7()
        ))?;
        let pairing_code = mint_pairing_code(&mut *rng);
        let server_nonce = mint_nonce(&mut *rng);
        let outcome = DevicePairingCreateResponseBody {
            state: DevicePairingState::ReadyForClaim,
            device_pairing_request_id: device_pairing_request_id.clone(),
            pairing_code: pairing_code.clone(),
            gate_audience_uri: gate_audience_uri.clone(),
            server_nonce: server_nonce.clone(),
            expires_at,
        };
        let bytes = arkret_canonical::canonical_json_bytes(&outcome)?;
        let inserted = repo
            .account_handoff()
            .insert_device_pairing_stage(NewDevicePairingPendingRecord {
                account_scope: Some(binding.account_id.clone()),
                stage_idempotency_key: stage_idempotency_key.clone(),
                stage_request_digest: stage_request_digest.clone(),
                stage_outcome: bytes.clone(),
                device_pairing_request_id,
                pairing_code,
                new_device_public_key: body.new_device_public_key.clone(),
                client_nonce: body.client_nonce.clone(),
                display_name: body.display_name.clone(),
                device_metadata: body.device_metadata.clone(),
                gate_audience_uri: gate_audience_uri.clone(),
                server_nonce,
                expires_at,
                retained_until: expires_at + PAIRING_TOMBSTONE_RETENTION,
                created_at: now,
            })
            .await?;
        match inserted {
            DevicePairingStageInsert::Inserted => {
                let now = crate::handlers::make_clock().now();
                if let Err(error) = arkret_signatures::device_pairing::verify_device_pairing_create(
                    &body,
                    &binding.account_id,
                    &gate_audience_uri,
                    now,
                ) {
                    repo.cancel().await?;
                    return Err(proof_invalid(format!(
                        "device pairing proof is invalid: {error}"
                    )));
                }

                // No provisional row is committed. Bind the proof and supersede
                // prior unclaimed records in the same account-locked transaction.
                let committed = repo
                    .account_handoff()
                    .finalize_device_pairing(
                        coauth_data::storage::account_handoff::DevicePairingFinalizeInput {
                            request_id: &outcome.device_pairing_request_id,
                            pairing_code: &outcome.pairing_code,
                            account_id: &binding.account_id,
                            target_proof: &body.target_proof,
                            request_digest: &stage_request_digest,
                            canonical_outcome: &bytes,
                            now,
                        },
                    )
                    .await?;
                if !matches!(committed, DevicePairingFinalizeCommit::Committed(_)) {
                    repo.cancel().await?;
                    return Err(duplicate_conflict());
                }
                repo.save().await?;
                return Ok(ArkretCanonicalJson(bytes));
            }
            DevicePairingStageInsert::Replay(bytes) => {
                repo.cancel().await.ok();
                return Ok(ArkretCanonicalJson(bytes));
            }
            DevicePairingStageInsert::DuplicateConflict => {
                repo.cancel().await.ok();
                return Err(duplicate_conflict());
            }
            DevicePairingStageInsert::IdentifierCollision => {}
        }
    }

    repo.cancel().await.ok();
    Err(ArkretRouteError::coded(
        StatusCode::SERVICE_UNAVAILABLE,
        arkret_wire::ErrorCode::TEMPORARILY_UNAVAILABLE,
        "could not mint a unique live device-pairing credential",
    ))
}

/// Implementation-private owning-Station adapter for the public resolve
/// operation. It reads the Account Authority's sole pairing ledger.
#[handler]
pub async fn private_resolve_device_pairing_adapter(
    req: &mut Request,
    depot: &Depot,
) -> Result<ArkretCanonicalJson, ArkretRouteError> {
    let config = depot.arkret_config()?;
    let station = authenticated_pairing_station(req, &config)?;
    let body: DevicePairingResolveRequestBody =
        req.parse_json().await.map_err(|_| internal_not_found())?;
    let (request_id, pairing_code) = parse_device_pairing_token(body.pairing_token.as_str())?;
    let now = arkret_canonical::normalize_timestamp_canonical(crate::handlers::make_clock().now());
    let mut repo = depot.read_repo().await?;
    let record = repo
        .account_handoff()
        .get_device_pairing_stage(&request_id)
        .await?
        .filter(|record| {
            record.pairing_code == pairing_code
                && record.state == Some(DevicePairingState::ReadyForClaim)
                && record.admission.is_none()
                && record.expires_at > now
        })
        .ok_or_else(internal_not_found)?;
    let outcome = DevicePairingBootstrap {
        station_base_url: station.endpoint.as_str().trim_end_matches('/').to_owned(),
        device_pairing_request_id: record.device_pairing_request_id,
        pairing_code: record.pairing_code,
        new_device_public_key: record.new_device_public_key,
        client_nonce: record.client_nonce,
        gate_audience_uri: record.gate_audience_uri,
        server_nonce: record.server_nonce,
        display_name: record.display_name,
        device_metadata: record.device_metadata,
        expires_at: record.expires_at,
    };
    let bytes = arkret_canonical::canonical_json_bytes(&outcome)?;
    repo.cancel().await.ok();
    Ok(ArkretCanonicalJson(bytes))
}

/// Implementation-private owning-Station adapter for the public status
/// operation. Non-terminal journal state remains non-enumerating.
#[handler]
pub async fn private_device_pairing_status_adapter(
    req: &mut Request,
    depot: &Depot,
) -> Result<ArkretCanonicalJson, ArkretRouteError> {
    authenticated_pairing_station(req, &depot.arkret_config()?)?;
    let body: DevicePairingStatusRequestBody =
        req.parse_json().await.map_err(|_| internal_not_found())?;
    let now = arkret_canonical::normalize_timestamp_canonical(crate::handlers::make_clock().now());
    let mut repo = depot.read_repo().await?;
    let record = repo
        .account_handoff()
        .get_device_pairing_stage(&body.device_pairing_request_id)
        .await?
        .filter(|record| record.pairing_code == body.pairing_code)
        .ok_or_else(internal_not_found)?;
    if record
        .admission
        .as_ref()
        .is_some_and(|admission| admission.state != DevicePairingAdmissionState::Completed)
    {
        repo.cancel().await.ok();
        return Err(internal_not_found());
    }
    let public_state =
        if record.state != Some(DevicePairingState::Authorized) && record.expires_at <= now {
            DevicePairingState::Expired
        } else {
            record.state.ok_or_else(internal_not_found)?
        };
    if public_state == DevicePairingState::ReadyForClaim
        && let Some(exchange) = record.exchange.as_ref()
    {
        let outcome = exchange_status(exchange)?;
        repo.cancel().await?;
        return Ok(outcome);
    }
    let authorized = public_state == DevicePairingState::Authorized;
    let outcome = DevicePairingStatusResponseBody {
        candidate: None,
        candidate_digest: None,
        candidate_pop_signature: None,
        state: public_state,
        device_id: authorized.then_some(record.authorized_device_id).flatten(),
        authorized_event_ref: authorized.then_some(record.authorized_event_ref).flatten(),
    };
    outcome.validate().map_err(|_| internal_not_found())?;
    let bytes = arkret_canonical::canonical_json_bytes(&outcome)?;
    repo.cancel().await.ok();
    Ok(ArkretCanonicalJson(bytes))
}

use arkret_models_kernel::device_pairing::{
    DevicePairingConfirmRequestBody, DevicePairingProposeRequestBody,
};
use arkret_signatures::endpoint_auth::candidate::EndpointCapabilityProposal;
use coauth_data::account_handoff::DevicePairingExchange;

fn exchange_status(
    exchange: &DevicePairingExchange,
) -> Result<ArkretCanonicalJson, ArkretRouteError> {
    let proposal = EndpointCapabilityProposal::from(exchange.candidate.clone());
    if proposal.digest()? != exchange.candidate_digest
        || exchange.confirmation_idempotency_digest.is_some()
            != exchange.candidate_pop_signature.is_some()
    {
        return Err(proof_invalid(
            "pairing candidate commitment differs from the frozen proposal",
        ));
    }
    if let Some(signature) = &exchange.candidate_pop_signature {
        proposal.with_candidate_pop(signature.clone())?.verify()?;
    }
    let candidate_pop_signature = exchange.candidate_pop_signature.clone();
    let state = if candidate_pop_signature.is_some() {
        DevicePairingState::CandidateSigned
    } else {
        DevicePairingState::CandidatePending
    };
    let body = DevicePairingStatusResponseBody {
        state,
        candidate_pop_signature,
        candidate: Some(exchange.candidate.clone()),
        candidate_digest: Some(exchange.candidate_digest.clone()),
        device_id: None,
        authorized_event_ref: None,
    };
    body.validate().map_err(|e| proof_invalid(e.to_string()))?;
    Ok(ArkretCanonicalJson(arkret_canonical::canonical_json_bytes(
        &body,
    )?))
}

fn exchange_key(req: &Request) -> Result<String, ArkretRouteError> {
    let key = super::required_header(req, "idempotency-key")?;
    if !valid_stage_idempotency_key(&key)
        || req.headers().get_all("idempotency-key").iter().count() != 1
    {
        return Err(ArkretRouteError::BadRequest(
            "invalid Idempotency-Key".to_owned(),
        ));
    }
    Ok(key)
}

/// `ak.gate.account.device_pairing.command.propose.v1`.
#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(request_body = DevicePairingProposeRequestBody, responses((status_code = 200, description = "Frozen candidate", body = DevicePairingStatusResponseBody))))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub async fn propose_device_pairing(
    req: &mut Request,
    depot: &Depot,
) -> Result<ArkretCanonicalJson, ArkretRouteError> {
    let authenticated = authenticate_current_device(req, depot, "device pairing proposal").await?;
    let requester = extract_bound_activity_tracker(req, depot).requester_fingerprint();
    depot
        .limiter()?
        .check_device_pairing(
            requester,
            authenticated.local_account_id,
            authenticated.device_id.as_str(),
        )
        .await
        .map_err(|_| ArkretRouteError::rate_limited("device pairing is rate limited", 60_000))?;
    let body: DevicePairingProposeRequestBody = req
        .parse_json()
        .await
        .map_err(|_| ArkretRouteError::BadRequest("invalid proposal".into()))?;
    let key = exchange_key(req)?;
    let now = arkret_canonical::normalize_timestamp_canonical(crate::handlers::make_clock().now());
    let intent_digest = Hash::new(arkret_canonical::canonical_sha256(&(
        &authenticated.account_id,
        &authenticated.device_id,
        &key,
        &body,
    ))?)?;
    let current = acquire_private_current_device_admission(
        depot,
        &authenticated.account_id,
        authenticated.device_id.clone(),
        arkret_wire::DeviceRevocationDeniedAction::EventWrite,
        Some(&authenticated.device_binding),
        None,
        intent_digest,
        now,
    )
    .await?;
    let mut repo = depot.repo().await?;
    let record = repo
        .account_handoff()
        .get_device_pairing_by_code(&body.pairing_code, now)
        .await?
        .filter(|r| {
            r.state == Some(DevicePairingState::ReadyForClaim)
                && r.account_id.as_ref() == Some(&authenticated.account_id)
                && r.pairing_code == body.pairing_code
                && r.device_pairing_request_id == body.device_pairing_request_id
                && r.admission.is_none()
                && r.expires_at > crate::handlers::make_clock().now()
        })
        .ok_or_else(internal_not_found)?;
    let target = record
        .target_proof
        .as_ref()
        .ok_or_else(internal_not_found)?;
    let proposal = EndpointCapabilityProposal::from(body.candidate.clone());
    let hpke = arkret_canonical::decode_multibase_base58btc(target.hpke_key.as_str())
        .map_err(|_| proof_invalid("invalid HPKE key"))?;
    if proposal.account_id != authenticated.account_id
        || proposal.issuer_device_id != authenticated.device_id
        || current.binding != authenticated.device_binding
        || proposal.device_generation != current.binding.device_generation
        || !matches!(&proposal.endpoint_subject,arkret_wire::EndpointSubject::HumanDevice{device_id,signing_key,hpke_key,algorithms} if device_id==&target.device_id && signing_key==&record.new_device_public_key.key && hpke.strip_prefix(&[0xec,1]).is_some_and(|bytes|arkret_canonical::base64url_encode(bytes)==hpke_key.as_str()) && algorithms.iter().map(String::as_str).eq(target.algorithms.iter().map(|a|a.as_str())))
    {
        return Err(proof_invalid("candidate differs from pairing commitment"));
    }
    let next = DevicePairingExchange {
        proposal_key: arkret_canonical::canonical_sha256(&(
            &authenticated.account_id,
            &authenticated.device_id,
            key,
        ))?,
        confirmation_idempotency_digest: None,
        candidate: body.candidate,
        candidate_digest: proposal
            .digest()
            .map_err(|e| proof_invalid(e.to_string()))?,
        candidate_pop_signature: None,
    };
    let now = crate::handlers::make_clock().now();
    require_pairing_credentials_current(&authenticated, now)?;
    require_pairing_current_device_window(&current, now)?;
    if let Some(existing) = record.exchange {
        repo.cancel().await?;
        if existing.proposal_key != next.proposal_key || existing.candidate != next.candidate {
            return Err(pairing_duplicate_conflict());
        }
        return exchange_status(&next);
    }
    proposal
        .validate_exchange(now, current.binding.device_generation)
        .map_err(|e| proof_invalid(e.to_string()))?;
    if !repo
        .account_handoff()
        .store_pairing_exchange(&body.device_pairing_request_id, None, &next, now)
        .await
        .map_err(|error| {
            if error.is_unique_violation() {
                pairing_duplicate_conflict()
            } else {
                error.into()
            }
        })?
    {
        return Err(pairing_duplicate_conflict());
    }
    let result = exchange_status(&next)?;
    repo.save().await?;
    Ok(result)
}

/// Confirm a candidate key without establishing an Account session.
#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(request_body = DevicePairingConfirmRequestBody, responses((status_code = 200, description = "Signed candidate", body = DevicePairingStatusResponseBody))))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub async fn confirm_device_pairing(
    req: &mut Request,
    depot: &Depot,
) -> Result<ArkretCanonicalJson, ArkretRouteError> {
    if req.uri().query().is_some() {
        return Err(ArkretRouteError::BadRequest(
            "pairing credentials must be in the JSON body".into(),
        ));
    }
    let requester = extract_bound_activity_tracker(req, depot).requester_fingerprint();
    depot
        .limiter()?
        .check_pairing_candidate(requester)
        .await
        .map_err(|_| ArkretRouteError::rate_limited("device pairing is rate limited", 60_000))?;
    let body: DevicePairingConfirmRequestBody =
        req.parse_json().await.map_err(|_| internal_not_found())?;
    let key = exchange_key(req)?;
    let mut repo = depot.repo().await?;
    let now = crate::handlers::make_clock().now();
    let record = repo
        .account_handoff()
        .get_device_pairing_by_code(&body.pairing_code, now)
        .await?
        .filter(|r| {
            r.state == Some(DevicePairingState::ReadyForClaim)
                && r.pairing_code == body.pairing_code
                && r.device_pairing_request_id == body.device_pairing_request_id
                && r.admission.is_none()
                && r.expires_at > crate::handlers::make_clock().now()
        })
        .ok_or_else(internal_not_found)?;
    let now = crate::handlers::make_clock().now();
    let previous = record.exchange.ok_or_else(internal_not_found)?;
    if previous.candidate_digest != body.candidate_digest {
        return Err(pairing_duplicate_conflict());
    }
    let confirmation = arkret_canonical::canonical_sha256(&(
        &previous.candidate.account_id,
        &previous.candidate.endpoint_subject,
        key,
    ))?;
    if let Some(identity) = previous.confirmation_idempotency_digest.as_ref() {
        repo.cancel().await?;
        if identity != &confirmation
            || previous.candidate_pop_signature.as_ref() != Some(&body.candidate_pop_signature)
        {
            return Err(pairing_duplicate_conflict());
        }
        return exchange_status(&previous);
    }
    let proposal = EndpointCapabilityProposal::from(previous.candidate.clone());
    proposal
        .validate_exchange(now, previous.candidate.device_generation)
        .map_err(|_| internal_not_found())?;
    proposal
        .with_candidate_pop(body.candidate_pop_signature.clone())
        .map_err(|_| internal_not_found())?;
    let next = DevicePairingExchange {
        confirmation_idempotency_digest: Some(confirmation),
        candidate_pop_signature: Some(body.candidate_pop_signature),
        ..previous.clone()
    };
    if !repo
        .account_handoff()
        .store_pairing_exchange(
            &body.device_pairing_request_id,
            Some(&previous),
            &next,
            crate::handlers::make_clock().now(),
        )
        .await
        .map_err(|error| {
            if error.is_unique_violation() {
                pairing_duplicate_conflict()
            } else {
                error.into()
            }
        })?
    {
        return Err(pairing_duplicate_conflict());
    }
    let result = exchange_status(&next)?;
    repo.save().await?;
    Ok(result)
}

fn authenticated_pairing_station<'a>(
    req: &Request,
    config: &'a coauth_config::ArkretConfig,
) -> Result<&'a coauth_config::StationConfig, ArkretRouteError> {
    let (caller, _) = super::authenticated_station(config, req).ok_or_else(internal_not_found)?;
    config
        .owning_station()
        .filter(|owner| owner.name == caller.name)
        .ok_or_else(internal_not_found)
}

fn duplicate_conflict() -> ArkretRouteError {
    ArkretRouteError::coded(
        StatusCode::CONFLICT,
        arkret_wire::ErrorCode::DUPLICATE_CONFLICT,
        "Idempotency-Key was reused with a different canonical stage request",
    )
}

fn internal_not_found() -> ArkretRouteError {
    ArkretRouteError::NotFound
}

/// `ak.gate.account.device_pairing.command.approve.v1`.
#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(request_body = AccountDevicePairRequestBody, responses((status_code = 200, description = "Accepted", body = arkret_models_kernel::device_pairing::AccountDevicePairResponseBody))))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub async fn pair_device(
    req: &mut Request,
    depot: &Depot,
) -> Result<ArkretCanonicalJson, ArkretRouteError> {
    let authenticated = authenticate_current_device(req, depot, "device pairing").await?;
    let body: AccountDevicePairRequestBody = req
        .parse_json()
        .await
        .map_err(|_| ArkretRouteError::BadRequest("invalid json body".to_owned()))?;
    let requester = extract_bound_activity_tracker(req, depot).requester_fingerprint();
    depot
        .limiter()?
        .check_device_pairing(
            requester,
            authenticated.local_account_id,
            authenticated.device_id.as_str(),
        )
        .await
        .map_err(|_| ArkretRouteError::rate_limited("device pairing is rate limited", 60_000))?;
    admission::approve(depot, authenticated, body)
        .await
        .map(ArkretCanonicalJson)
}

mod admission;

fn require_pairing_current_device_window(
    current_device: &CurrentDeviceAdmission,
    now: arkret_canonical::Timestamp,
) -> Result<(), ArkretRouteError> {
    if now >= current_device.expires_at() {
        return Err(pairing_temporarily_unavailable());
    }
    Ok(())
}

fn pairing_temporarily_unavailable() -> ArkretRouteError {
    ArkretRouteError::coded(
        StatusCode::SERVICE_UNAVAILABLE,
        arkret_wire::ErrorCode::TEMPORARILY_UNAVAILABLE,
        "device pairing terminal admission is temporarily unavailable",
    )
}

fn pairing_duplicate_conflict() -> ArkretRouteError {
    ArkretRouteError::coded(
        StatusCode::CONFLICT,
        arkret_wire::ErrorCode::DUPLICATE_CONFLICT,
        "device pairing request was reused with different canonical content or holder",
    )
}

struct AuthenticatedCurrentDevice {
    account_id: arkret_wire::AccountId,
    local_account_id: coauth_data::Ulid,
    device_id: arkret_identifiers::DeviceId,
    device_binding: arkret_models_identity::SessionGrantDeviceBinding,
    principal_control_realm_id: arkret_wire::RealmId,
    // These bounds differ: the opaque credential expires exclusively while
    // the existing verified DPoP iat bound is inclusive (including its lower
    // future-clock boundary). Neither is the private device observation TTL.
    credential_expires_at: arkret_canonical::Timestamp,
    outer_dpop_valid_through: arkret_canonical::Timestamp,
}

fn require_pairing_credentials_current(
    authenticated: &AuthenticatedCurrentDevice,
    now: arkret_canonical::Timestamp,
) -> Result<(), ArkretRouteError> {
    require_outer_dpop_fresh(authenticated.outer_dpop_valid_through, now)?;
    if now >= authenticated.credential_expires_at {
        return Err(ArkretRouteError::Unauthorized(
            "session grant has expired".into(),
        ));
    }
    Ok(())
}

/// `ak.gate.account.device_pairing.command.claim_code.v1`.
#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(request_body = crate::salvo_utils::OpenApiObject))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub async fn claim_device_pairing_code(
    req: &mut Request,
    depot: &Depot,
) -> Result<ArkretCanonicalJson, ArkretRouteError> {
    let authenticated =
        authenticate_current_device(req, depot, "device pairing code claim").await?;
    let requester = extract_bound_activity_tracker(req, depot).requester_fingerprint();
    depot
        .limiter()?
        .check_device_pairing(
            requester,
            authenticated.local_account_id,
            authenticated.device_id.as_str(),
        )
        .await
        .map_err(|_| ArkretRouteError::rate_limited("device pairing is rate limited", 60_000))?;
    let body: DevicePairingCodeClaimRequestBody = req
        .parse_json()
        .await
        .map_err(|_| ArkretRouteError::BadRequest("invalid json body".to_owned()))?;

    let intent_digest = Hash::new(arkret_canonical::canonical_sha256(
        &PairingAdmissionIntent {
            operation_id:
                arkret_wire::ServiceOperationId::GATE_ACCOUNT_DEVICE_PAIRING_COMMAND_CLAIM_CODE_V1,
            account_id: &authenticated.account_id,
            device_id: &authenticated.device_id,
            request: &body,
        },
    )?)?;
    let now = arkret_canonical::normalize_timestamp_canonical(crate::handlers::make_clock().now());
    let current_device = acquire_private_current_device_admission(
        depot,
        &authenticated.account_id,
        authenticated.device_id.clone(),
        arkret_wire::DeviceRevocationDeniedAction::DevicePairingCodeClaim,
        Some(&authenticated.device_binding),
        None,
        intent_digest,
        now,
    )
    .await?;

    let mut repo = depot.repo().await?;
    let Some(record) = repo
        .account_handoff()
        .get_device_pairing_by_code(&body.pairing_code, now)
        .await?
    else {
        repo.cancel().await.ok();
        return Err(ArkretRouteError::NotFound);
    };

    // get_device_pairing_by_code takes the pending row lock. Neither that
    // wait nor a pool checkout extends the authenticated Station observation.
    let now = crate::handlers::make_clock().now();
    if let Err(error) = require_pairing_credentials_current(&authenticated, now) {
        repo.cancel().await?;
        return Err(error);
    }
    if let Err(error) = require_pairing_current_device_window(&current_device, now) {
        repo.cancel().await?;
        return Err(error);
    }

    let usable = record.state == Some(DevicePairingState::ReadyForClaim)
        && record.expires_at > now
        && record.admission.is_none()
        && record.account_id.as_ref() == Some(&authenticated.account_id)
        && record.target_proof.is_some();
    if !usable {
        repo.account_handoff()
            .record_device_pairing_failure(&record.device_pairing_request_id, now)
            .await?;
        let at = crate::handlers::make_clock().now();
        let qualification = require_pairing_credentials_current(&authenticated, at)
            .and_then(|()| require_pairing_current_device_window(&current_device, at));
        if let Err(error) = qualification {
            repo.cancel().await?;
            return Err(error);
        }
        repo.save().await?;
        return Err(ArkretRouteError::NotFound);
    }

    let challenge = ServerDevicePairingChallenge {
        client_nonce: record.client_nonce.clone(),
        device_pairing_request_id: record.device_pairing_request_id.clone(),
        expires_at: record.expires_at,
        gate_audience_uri: record.gate_audience_uri.clone(),
        pairing_code: record.pairing_code.clone(),
        server_nonce: record.server_nonce.clone(),
        display_name: record.display_name.clone(),
        device_metadata: record.device_metadata.clone(),
    };
    let target_proof = record
        .target_proof
        .clone()
        .expect("usable pairing record has a target proof");
    if verify_server_device_pairing_target_proof(
        &record.new_device_public_key,
        &challenge,
        &authenticated.account_id,
        &target_proof,
        now,
    )
    .is_err()
    {
        repo.account_handoff()
            .record_device_pairing_failure(&record.device_pairing_request_id, now)
            .await?;
        let at = crate::handlers::make_clock().now();
        let qualification = require_pairing_credentials_current(&authenticated, at)
            .and_then(|()| require_pairing_current_device_window(&current_device, at));
        if let Err(error) = qualification {
            repo.cancel().await?;
            return Err(error);
        }
        repo.save().await?;
        return Err(ArkretRouteError::NotFound);
    }

    let arkret_config = depot.arkret_config()?;
    let station = arkret_config
        .owning_station()
        .ok_or_else(pairing_temporarily_unavailable)?;
    let outcome = DevicePairingCodeClaimResponseBody {
        bootstrap: DevicePairingBootstrap {
            station_base_url: station.endpoint.as_str().trim_end_matches('/').to_owned(),
            device_pairing_request_id: record.device_pairing_request_id,
            pairing_code: record.pairing_code,
            new_device_public_key: record.new_device_public_key,
            client_nonce: record.client_nonce,
            gate_audience_uri: record.gate_audience_uri,
            server_nonce: record.server_nonce,
            display_name: record.display_name,
            device_metadata: record.device_metadata,
            expires_at: record.expires_at,
        },
        target_proof,
    };
    let bytes = arkret_canonical::canonical_json_bytes(&outcome)?;
    let now = crate::handlers::make_clock().now();
    if !repo
        .account_handoff()
        .claim_device_pairing(
            &outcome.bootstrap.device_pairing_request_id,
            &authenticated.account_id,
            &authenticated.device_id,
            now,
        )
        .await?
    {
        repo.cancel().await?;
        return Err(ArkretRouteError::NotFound);
    }
    let now = crate::handlers::make_clock().now();
    require_pairing_credentials_current(&authenticated, now)?;
    require_pairing_current_device_window(&current_device, now)?;
    if now >= outcome.bootstrap.expires_at {
        repo.cancel().await?;
        return Err(ArkretRouteError::NotFound);
    }
    repo.save().await?;
    Ok(ArkretCanonicalJson(bytes))
}

async fn authenticate_current_device(
    req: &Request,
    depot: &Depot,
    operation: &str,
) -> Result<AuthenticatedCurrentDevice, ArkretRouteError> {
    let session_grant = crate::services::dpop::dpop_authorization_token(req).ok_or_else(|| {
        ArkretRouteError::Unauthorized(format!(
            "Authorization: DPoP <session_grant> is required for {operation}"
        ))
    })?;
    let secret = arkret_identifiers::SessionGrantSecret::new(session_grant)
        .map_err(|_| ArkretRouteError::Unauthorized("invalid opaque session credential".into()))?;
    let mut repo = depot.repo().await?;
    let issuer_id = crate::services::station_trust::owning_station_id_for(&depot.arkret_config()?);
    let grant = repo
        .oauth_session_grant()
        .lookup_by_secret(&issuer_id, &secret)
        .await?
        .ok_or_else(|| ArkretRouteError::Unauthorized("session grant is not active".into()))?;
    let claims = grant.metadata.clone();
    claims.validate()?;
    if claims.credential_class != SessionGrantCredentialClass::Standard
        || !matches!(
            claims.holder_binding,
            SessionGrantHolderBinding::HumanDevice { .. }
        )
    {
        return Err(ArkretRouteError::Unauthorized(format!(
            "{operation} requires a Standard human SessionGrant"
        )));
    }
    let device_binding = claims.device_binding.clone().ok_or_else(|| {
        ArkretRouteError::Unauthorized(format!("{operation} requires an accepted device binding"))
    })?;
    let dpop_header = dpop_header_from_request(req)
        .ok_or_else(|| ArkretRouteError::Unauthorized(format!("{operation} requires DPoP")))?;
    let clock = crate::handlers::make_clock();
    let now = clock.now();
    let htu = dpop_htu(&depot.url_builder()?.http_base(), req);
    let dpop = DpopVerifier::verify_without_replay(
        &dpop_header,
        req.method().as_str(),
        &htu,
        now,
        Some(session_grant),
    )
    .map_err(|error| ArkretRouteError::Unauthorized(format!("invalid DPoP proof: {error}")))?;
    let expected_jkt = claims
        .session_public_key
        .thumbprint_sha256()
        .map_err(|error| ArkretRouteError::Unauthorized(format!("invalid session key: {error}")))?;
    DpopVerifier::require_matching_jkt(&dpop.jkt, &expected_jkt)
        .map_err(|error| ArkretRouteError::Unauthorized(format!("invalid DPoP holder: {error}")))?;
    let outer_dpop_valid_through = crate::services::dpop::verified_proof_valid_through(&dpop)
        .map_err(|error| ArkretRouteError::Unauthorized(format!("invalid DPoP window: {error}")))?;

    if !grant.is_active(&*clock)
        || grant.grant_id != claims.id
        || grant.issuer_id != claims.issuer_id
        || grant.subject_id != claims.account_id.principal_id
        || grant.audience_id != claims.audience_id
        || grant.device_id.as_deref() != Some(device_binding.device_id.as_str())
    {
        repo.cancel().await.ok();
        return Err(ArkretRouteError::Unauthorized(
            "session grant is not active for this device".to_owned(),
        ));
    }
    let consumed = repo
        .dpop_replay()
        .consume_jti(crate::services::dpop::dpop_replay_record(
            &dpop.claims.jti,
            now,
        ))
        .await?;
    if !consumed {
        repo.cancel().await.ok();
        return Err(ArkretRouteError::Unauthorized(
            "device pairing code-claim DPoP JTI was already consumed".to_owned(),
        ));
    }
    let local_account_id = grant.local_account_id.as_str().parse().map_err(|error| {
        ArkretRouteError::Internal(
            format!("invalid local account id in session grant: {error}").into(),
        )
    })?;
    let user = repo.user().lookup(local_account_id).await?.ok_or_else(|| {
        ArkretRouteError::Unauthorized("session account is unavailable".to_owned())
    })?;
    if user.status != arkret_models_kernel::objects::account_status::AccountStatus::Active {
        return Err(ArkretRouteError::Unauthorized(
            "current account lifecycle forbids device pairing".into(),
        ));
    }
    if let Some(session_id) = grant.browser_session_id {
        let session = repo
            .browser_session()
            .lookup(session_id)
            .await?
            .filter(|session| session.user.id == user.id && session.finished_at.is_none())
            .ok_or_else(|| {
                ArkretRouteError::Unauthorized("session authentication context has ended".into())
            })?;
        let _ = session;
    }
    let principal_binding = repo
        .principal_did()
        .get_for_user_and_audience(&user, claims.audience_id.as_str())
        .await?
        .filter(|binding| binding.account_id == claims.account_id)
        .ok_or_else(|| {
            ArkretRouteError::Unauthorized(
                "session grant does not match the durable principal binding".to_owned(),
            )
        })?;
    let authenticated = AuthenticatedCurrentDevice {
        account_id: claims.account_id,
        local_account_id,
        device_id: device_binding.device_id.clone(),
        device_binding,
        principal_control_realm_id: principal_binding.principal_control_realm_id,
        credential_expires_at: grant.expires_at,
        outer_dpop_valid_through,
    };
    if let Err(error) = require_pairing_credentials_current(&authenticated, clock.now()) {
        repo.cancel().await?;
        return Err(error);
    }
    repo.save().await?;
    Ok(authenticated)
}

#[cfg(test)]
mod tests;
