//! Canonical account-first identity creation and binding.
use arkret_models_collaboration::account_operations::{
    AccountRegisterRequestBody, AccountRegisterResponseBody,
};
use arkret_models_collaboration::objects::account_status::AccountStatus;
use arkret_models_collaboration::principal_operations::PcrGenesisAdmissionInput;
use arkret_models_collaboration::session_grants::SessionGrantResponseBody;
use arkret_models_identity::{
    AccountBindingKind, AccountBindingReceipt, AccountBindingState, AccountHandoffAllowedOperation,
    DidOperationSubmitResponseBody, DidOperationSubmitStatus, IdentityCreationLeaseState,
    IdentityCreationOperationStatus, STANDARD_INITIAL_SESSION_GRANT_OPERATIONS,
};
use coauth_data::RepositoryAccess as _;
use coauth_data::account_handoff::{
    IdentityCreationBindingCommit, IdentityCreationRegisterReplay,
    IdentityCreationRegistrationContext,
};
use coauth_data::storage::user::BrowserSessionRepository as _;
use coauth_data::user::{
    PrincipalDidRepository as _, UserRepository as _, VerifiedPrincipalDidBindingInput,
};
use salvo::prelude::*;

use super::account_handoff::{
    authenticate_account_handoff, enforce_handoff_operation,
    verify_account_handoff_holder_without_lookup,
};
use super::session_grant::{
    acquire_private_current_device_admission, require_current_authority_fresh,
    require_outer_dpop_fresh,
};
use super::{ArkretRouteError, DepotExt};
use crate::handlers::account::auth::oidc_bridge::{
    VerifiedPrincipalIdentity, ensure_coland_account_registered,
};
use crate::handlers::{make_clock, make_rng};
use crate::services::account_status_publication::{
    author_and_enqueue_transition, validate_transition_plan,
};
use crate::services::coland_webvh;
use crate::services::peer_protocol_client::{InternalAuthorityChannel, PeerProtocolClientError};
use crate::services::session_grant::{
    HumanGrantIssuance, IssuanceCommit, SessionGrantIssuanceSeed, commit_session_grant_issuance,
    issue_session_grant_for_audience,
};
use crate::services::station_trust::{owning_station_did_for, owning_station_id_for};

const PRIVATE_PRINCIPAL_GENESIS_PATH: &str = "/_coland/account-authority/principal-genesis/admit";

/// `POST /_arkret/gate/account/register` identity-creation branch.
#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(request_body = AccountRegisterRequestBody))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub async fn account_register_endpoint(
    req: &mut Request,
    depot: &Depot,
) -> Result<Json<AccountRegisterResponseBody>, ArkretRouteError> {
    let (handoff_token, replay_dpop) = verify_account_handoff_holder_without_lookup(req, depot)?;
    let mut replay_repo = depot.repo().await?;
    let mut grant = replay_repo
        .account_handoff()
        .get_by_token(&handoff_token, chrono::Utc::now())
        .await?
        .ok_or_else(|| {
            ArkretRouteError::coded(
                StatusCode::UNAUTHORIZED,
                arkret_wire::ErrorCode::UNAUTHENTICATED,
                "account handoff is expired, revoked, or unknown",
            )
        })?;
    replay_repo.cancel().await.ok();
    if replay_dpop.jkt != grant.cnf_jkt {
        return Err(proof_invalid(
            "account handoff DPoP key does not match the credential cnf.jkt",
        ));
    }
    enforce_handoff_operation(&grant, AccountHandoffAllowedOperation::Register)?;

    let body: AccountRegisterRequestBody = req
        .parse_json()
        .await
        .map_err(|_| schema_violation("invalid account register body"))?;
    body.validate()
        .map_err(|error| schema_violation(error.to_string()))?;
    if body.proof.is_some() {
        return Err(failed_precondition(
            "published-DID registration cannot establish a pair-bound local PCR lineage",
        ));
    }
    let identity_creation = body
        .identity_creation
        .as_ref()
        .ok_or_else(|| schema_violation("account handoff register requires identity_creation"))?;
    let request_digest = canonical_register_request_digest(&body)?;

    let mut repo = depot.repo().await?;
    let replay = repo
        .account_handoff()
        .registration_replay(
            &grant,
            &identity_creation.identity_creation_lease_id,
            identity_creation.lease_fence,
            &identity_creation.control_proof.challenge_id,
            &request_digest,
        )
        .await?;
    match replay {
        IdentityCreationRegisterReplay::Pending => {
            repo.cancel().await.ok();
            let (active_grant, _dpop) =
                authenticate_account_handoff(req, depot, AccountHandoffAllowedOperation::Register)
                    .await?;
            if active_grant.id != grant.id {
                return Err(proof_invalid(
                    "account handoff identity changed during replay check",
                ));
            }
            grant = active_grant;
        }
        IdentityCreationRegisterReplay::Replay(outcome) => {
            repo.cancel().await.ok();
            return Ok(Json(*outcome));
        }
        IdentityCreationRegisterReplay::DuplicateConflict => {
            repo.cancel().await.ok();
            return Err(duplicate_conflict(
                "identity-creation register request differs from the completed request",
            ));
        }
    }
    if identity_creation.principal_registration_anchor.did() != &body.did
        || identity_creation.control_proof.principal_id != body.principal_id
        || identity_creation.control_proof.did != body.did
    {
        return Err(failed_precondition(
            "principal_id does not match the identity-creation operation and control proof",
        ));
    }

    let clock = make_clock();
    let now = arkret_canonical::normalize_timestamp_canonical(clock.now());
    let mut repo = depot.repo().await?;
    let context = repo
        .account_handoff()
        .registration_context(
            &grant,
            &identity_creation.identity_creation_lease_id,
            identity_creation.lease_fence,
            &identity_creation.control_proof.challenge_id,
        )
        .await?;
    let context = match context {
        coauth_data::IdentityCreationRegistrationAdmission::Ready(context) => *context,
        coauth_data::IdentityCreationRegistrationAdmission::AccountInactive => {
            return Err(ArkretRouteError::coded(
                StatusCode::FORBIDDEN,
                arkret_wire::ErrorCode::ACCOUNT_DEACTIVATED,
                "account is not active",
            ));
        }
        coauth_data::IdentityCreationRegistrationAdmission::ChallengeExpired => {
            return Err(super::account_handoff::identity_creation_error(
                arkret_wire::ReasonCode::IDENTITY_CREATION_CHALLENGE_EXPIRED,
                "identity binding challenge expired",
            ));
        }
        coauth_data::IdentityCreationRegistrationAdmission::ChallengeConsumed => {
            return Err(super::account_handoff::identity_creation_error(
                arkret_wire::ReasonCode::IDENTITY_CREATION_CHALLENGE_ALREADY_CONSUMED,
                "identity binding challenge was already consumed",
            ));
        }
        coauth_data::IdentityCreationRegistrationAdmission::ExecutionAuthorityInvalid
        | coauth_data::IdentityCreationRegistrationAdmission::ChallengeMismatch
        | coauth_data::IdentityCreationRegistrationAdmission::ChallengeReplaced => {
            return Err(failed_precondition(
                "lease, fence, reservation, or challenge is stale",
            ));
        }
    };
    if let Some(reservation) = context.lease.register_reservation.as_ref() {
        if reservation.handoff_grant_id != grant.id
            || reservation.challenge_id != identity_creation.control_proof.challenge_id
            || reservation.request_digest != request_digest
        {
            repo.cancel().await.ok();
            return Err(duplicate_conflict(
                "identity-creation dispatch is frozen to another request",
            ));
        }
    } else if context.lease.state != IdentityCreationLeaseState::Reserved {
        repo.cancel().await.ok();
        return Err(failed_precondition(
            "identity-creation saga has no durable register request fence",
        ));
    }

    identity_creation
        .validate()
        .map_err(|error| proof_invalid(error.to_string()))?;
    validate_registration_transcript(&context, identity_creation)?;
    let create_event = identity_creation.pcr_genesis_unit.create();
    if arkret_identifiers::RealmId::from_event_id(&create_event.event_id)
        != identity_creation.control_proof.pcr_realm_id
        || create_event.scope_ref != arkret_wire::ScopeRef::RealmGenesis
    {
        return Err(proof_invalid(
            "PCR realm_id is not the root-signed create event_id retyped as a realm",
        ));
    }
    validate_initial_session_request(identity_creation, &grant)?;
    // Resolve the exact Station once for the whole registration
    // transaction. The same owning Station identity is the handoff/session audience,
    // the PCR submission target, and the server pinned by the resulting
    // AccountId.
    let station = station_target(depot, &grant.audience_id)?;
    let browser_session_id = grant.browser_session_id.ok_or_else(|| {
        failed_precondition("identity creation requires its originating browser session")
    })?;
    let mut prerequisite_repo = depot.repo().await?;
    let browser_session = prerequisite_repo
        .browser_session()
        .lookup(browser_session_id)
        .await?
        .ok_or_else(|| failed_precondition("originating browser session no longer exists"))?;
    prerequisite_repo.cancel().await.ok();
    let keyring = depot.keyring()?;
    // `account-lifecycle.md` §2.1.2 ruling B.2 keeps this: the control proof and
    // the registration DID evidence draft are verified *before* the first DID
    // registry I/O, behind the frozen-reservation barrier. A later genesis
    // rejection cannot withdraw an already published DID, so a lawful DID
    // operation carrying an invalid extra proof must still be refused here.
    let validated = arkret_identity::validate_principal_registration_anchor(
        &identity_creation.principal_registration_anchor,
    )
    .map_err(|error| proof_invalid(error.to_string()))?;
    arkret_signatures::webvh::verify_identity_creation_control_proof(
        &validated,
        &identity_creation.control_proof,
    )
    .map_err(|error| proof_invalid(error.to_string()))?;
    if validated.principal_id != body.principal_id {
        return Err(proof_invalid(
            "validated inception principal does not match the registration principal",
        ));
    }
    let registration_did_operation = match &identity_creation.principal_registration_anchor {
        arkret_models_identity::PrincipalRegistrationAnchor::WebvhRegistration {
            registration_did_operation,
            ..
        } => registration_did_operation.as_ref(),
    };
    arkret_signatures::webvh::verify_registration_did_evidence_draft(
        registration_did_operation,
        &identity_creation.registration_did_evidence_draft,
    )
    .map_err(|error| proof_invalid(error.to_string()))?;

    let (registry_outcome, registration_did_evidence) = match context.lease.state {
        IdentityCreationLeaseState::Reserved => {
            let dispatch_now = clock.now();
            if context.grant.expires_at <= dispatch_now || context.lease.expires_at <= dispatch_now
            {
                return Err(failed_precondition(
                    "identity creation execution authority expired before registry dispatch",
                ));
            }
            let dispatch_reservation = repo
                .account_handoff()
                .reserve_registration_dispatch(&context, &request_digest, dispatch_now)
                .await?;
            match dispatch_reservation {
                coauth_data::IdentityCreationRegisterReserve::Reserved
                | coauth_data::IdentityCreationRegisterReserve::Replay => {}
                coauth_data::IdentityCreationRegisterReserve::DuplicateConflict => {
                    repo.cancel().await.ok();
                    return Err(duplicate_conflict(
                        "identity-creation dispatch is frozen to another request",
                    ));
                }
                coauth_data::IdentityCreationRegisterReserve::Stale => {
                    repo.cancel().await.ok();
                    return Err(failed_precondition(
                        "identity creation lost its lease, challenge, or dispatch fence",
                    ));
                }
            }
            // Commit the exact request fence before the first external effect.
            // A response-loss retry can now distinguish recovery from a new,
            // expired first attempt without holding a database transaction
            // open across network I/O.
            repo.save().await?;
            let outcome = coland_webvh::submit_did_operation(
                &depot.http_client()?,
                &station.endpoint,
                station.bearer.as_deref(),
                registration_did_operation,
            )
            .await
            .map_err(|error| {
                ArkretRouteError::coded(
                    StatusCode::SERVICE_UNAVAILABLE,
                    arkret_wire::ErrorCode::SERVICE_UNAVAILABLE,
                    format!("principal registry rejected identity creation: {error}"),
                )
            })?;
            outcome
                .validate_accepted_for_request(registration_did_operation)
                .map_err(|error| failed_precondition(error.to_string()))?;
            let registration_did_evidence = identity_creation
                .registration_did_evidence_draft
                .clone()
                .accept(outcome.accepted_at)
                .map_err(|error| proof_invalid(error.to_string()))?;
            let head = &validated.method_history_head;
            let mut repo = depot.repo().await?;
            if !repo
                .account_handoff()
                .mark_did_published(&context, &outcome, head, &registration_did_evidence, now)
                .await?
            {
                repo.cancel().await.ok();
                return Err(failed_precondition(
                    "identity creation lost its lease or reservation fence",
                ));
            }
            repo.save().await?;
            (outcome, registration_did_evidence)
        }
        IdentityCreationLeaseState::DidPublished
        | IdentityCreationLeaseState::PcrAccepted
        | IdentityCreationLeaseState::AccountBound => {
            repo.cancel().await.ok();
            let outcome: DidOperationSubmitResponseBody =
                context.lease.registry_receipt.clone().ok_or_else(|| {
                    failed_precondition("published identity has no registry receipt")
                })?;
            outcome
                .validate_accepted_for_request(registration_did_operation)
                .map_err(|error| failed_precondition(error.to_string()))?;
            let registration_did_evidence = context
                .lease
                .registration_did_evidence
                .clone()
                .ok_or_else(|| {
                    failed_precondition(
                        "published identity has no frozen registration DID evidence",
                    )
                })?;
            if registration_did_evidence.accepted_at != outcome.accepted_at {
                return Err(failed_precondition(
                    "frozen registration DID evidence does not carry the registry acceptance time",
                ));
            }
            let head = &validated.method_history_head;
            if context.lease.state == IdentityCreationLeaseState::DidPublished {
                let mut repo = depot.repo().await?;
                if !repo
                    .account_handoff()
                    .mark_did_published(&context, &outcome, head, &registration_did_evidence, now)
                    .await?
                {
                    repo.cancel().await.ok();
                    return Err(failed_precondition(
                        "published identity recovery lost its current fence",
                    ));
                }
                repo.save().await?;
            }
            (outcome, registration_did_evidence)
        }
        IdentityCreationLeaseState::Active => {
            return Err(failed_precondition(
                "identity creation operation has not been reserved",
            ));
        }
        IdentityCreationLeaseState::Completed => {
            return Err(super::account_handoff::identity_creation_error(
                arkret_wire::ReasonCode::IDENTITY_CREATION_CHALLENGE_ALREADY_CONSUMED,
                "identity binding challenge was already consumed",
            ));
        }
    };

    let pcr_request = PcrGenesisAdmissionInput {
        account_authority_id: owning_station_id_for(&depot.arkret_config()?),
        principal_id: body.principal_id.clone(),
        did: body.did.clone(),
        pcr_realm_id: identity_creation.control_proof.pcr_realm_id.clone(),
        idempotency_key: arkret_wire::IdempotencyKey::new(format!(
            "pcr-genesis:{}",
            request_digest.as_str()
        ))
        .map_err(schema_violation)?,
        registration_request_digest: request_digest.clone(),
        did_version_id: identity_creation.control_proof.did_version_id.clone(),
        control_key_digest: identity_creation.control_proof.control_key_digest.clone(),
        principal_registration_anchor: identity_creation.principal_registration_anchor.clone(),
        registration_did_evidence,
        identity_creation_control_proof: identity_creation.control_proof.clone(),
        genesis_unit: identity_creation.pcr_genesis_unit.clone(),
    };
    pcr_request
        .validate()
        .map_err(|error| proof_invalid(error.to_string()))?;
    let pcr_request_digest = pcr_request.canonical_request_digest()?;
    let pcr_outcome = if matches!(
        context.lease.state,
        IdentityCreationLeaseState::Reserved | IdentityCreationLeaseState::DidPublished
    ) {
        let http_client = depot.http_client()?;
        let channel = InternalAuthorityChannel::new(
            &station.endpoint,
            &http_client,
            station.internal_authority_shared_secret.as_deref(),
            station.service_id.clone(),
        )
        .map_err(map_peer_error)?;
        let mut repo = depot.repo().await?;
        if !repo
            .account_handoff()
            .reserve_pcr_genesis_dispatch(&context, &pcr_request_digest, &request_digest)
            .await?
        {
            repo.cancel().await.ok();
            return Err(failed_precondition(
                "PCR dispatch no longer matches its active frozen registration",
            ));
        }
        repo.save().await?;
        let outcome: arkret_models_collaboration::principal_operations::PcrGenesisAdmissionResponseBody =
            channel
                .post_private_json(
                    "private_principal_genesis_admission",
                    PRIVATE_PRINCIPAL_GENESIS_PATH,
                    &pcr_request,
                    Some(pcr_request.idempotency_key.as_str()),
                )
                .await
                .map_err(map_peer_error)?;
        outcome
            .validate_against(&pcr_request)
            .map_err(|error| failed_precondition(error.to_string()))?;
        let mut repo = depot.repo().await?;
        if !repo
            .account_handoff()
            .mark_pcr_accepted(&context, &pcr_request_digest, &outcome, now)
            .await?
        {
            repo.cancel().await.ok();
            return Err(failed_precondition(
                "PCR genesis outcome could not be durably attached to this registration",
            ));
        }
        repo.save().await?;
        outcome
    } else {
        let outcome = context
            .lease
            .pcr_genesis_outcome
            .clone()
            .ok_or_else(|| failed_precondition("PCR-accepted saga has no durable outcome"))?;
        if context.lease.pcr_genesis_request_digest.as_ref() != Some(&pcr_request_digest) {
            return Err(duplicate_conflict(
                "PCR genesis request differs from the durable accepted request",
            ));
        }
        outcome
            .validate_against(&pcr_request)
            .map_err(|error| failed_precondition(error.to_string()))?;
        outcome
    };
    // `account-lifecycle.md` §2.1.2 step 7: the origin Station alone verifies
    // the genesis unit from the frozen relay. The Account Authority only checks
    // that this authenticated outcome matches its own frozen material verbatim
    // — account/principal/PCR, the DID operation and its log pins, the
    // registration evidence digest, the device/key/HPKE descriptor, the lease
    // fence and the request identity, all covered by `validate_against` above.
    // The pinned private channel supplies the selected Station identity; the
    // outcome carries only the two accepted StreamCommits and never repeats a
    // receipt issuer. It does not re-resolve the two Events or replay genesis.
    let account_id =
        arkret_wire::AccountId::new(body.principal_id.clone(), station.service_id.clone());

    let operation_status = match registry_outcome.status {
        DidOperationSubmitStatus::Accepted => IdentityCreationOperationStatus::Accepted,
        DidOperationSubmitStatus::Duplicate => IdentityCreationOperationStatus::Duplicate,
        _ => unreachable!("registry outcome validated above"),
    };
    let log_head_digest = validated.method_history_head.clone();
    let mut receipt = AccountBindingReceipt {
        binding_state: AccountBindingState::Bound,
        binding_kind: AccountBindingKind::IdentityCreation,
        account_authority_id: owning_station_id_for(&depot.arkret_config()?),
        account_subject: context.challenge.account_subject.clone(),
        principal_id: body.principal_id.clone(),
        did: body.did.clone(),
        did_version_id: identity_creation.control_proof.did_version_id.clone(),
        control_key_digest: identity_creation.control_proof.control_key_digest.clone(),
        identity_creation_lease_id: identity_creation.identity_creation_lease_id.clone(),
        lease_fence: identity_creation.lease_fence,
        operation_status,
        registration_anchor_digest: validated.registration_anchor_digest,
        issued_at: now,
        proof: arkret_wire::PayloadProof {
            verification_method: arkret_wire::DidUrl::new(format!(
                "{}#{}",
                owning_station_did_for(&depot.arkret_config()?),
                crate::services::peer_protocol_client::ACCOUNT_AUTHORITY_VERIFICATION_METHOD_FRAGMENT
            ))
            .map_err(|error| {
                ArkretRouteError::Internal(Box::<dyn std::error::Error + Send + Sync>::from(
                    error.to_owned(),
                ))
            })?,
            payload_digest: Some(arkret_identifiers::Hash::new(format!(
                "sha256:{}",
                "0".repeat(64)
            ))?),
            created_at: now,
            domain: None,
            audience: None,
            proof_purpose: None,
            signature: None,
            jws: Some(String::new()),
        },
    };
    sign_account_binding_receipt(&mut receipt, &keyring)?;
    let mut rng = make_rng();
    let mut repo = depot.repo().await?;
    if context.lease.state != IdentityCreationLeaseState::AccountBound {
        if !repo
            .account_handoff()
            .mark_account_bound(&context, &receipt, now)
            .await?
        {
            repo.cancel().await.ok();
            return Err(failed_precondition(
                "PCR-accepted identity could not be atomically bound to the account",
            ));
        }
        let user = repo
            .user()
            .lookup(grant.local_account_id)
            .await?
            .ok_or(ArkretRouteError::NotFound)?;
        let existing_binding = repo
            .principal_did()
            .get_for_user_and_audience(&user, &grant.audience_id)
            .await?;
        let durable_binding = match existing_binding {
            Some(existing)
                if existing.principal_id == body.principal_id
                    && existing.key_log_head == log_head_digest =>
            {
                existing
            }
            Some(_) => {
                repo.cancel().await.ok();
                return Err(duplicate_conflict(
                    "service account already has a different verified principal binding",
                ));
            }
            None => {
                repo.principal_did()
                    .add_verified(
                        &mut *rng,
                        &*clock,
                        &user,
                        VerifiedPrincipalDidBindingInput {
                            audience_id: station.service_id.clone(),
                            principal_id: body.principal_id.clone(),
                            key_log_head: log_head_digest,
                            verified_did: body.did.clone(),
                            verified_version_id: identity_creation
                                .control_proof
                                .did_version_id
                                .clone(),
                            binding_receipt: receipt.clone(),
                            accepted_id: station.service_id.clone(),
                            binding_version: 1,
                            binding_receipt_digest: arkret_identifiers::Hash::new(
                                arkret_canonical::canonical_sha256(&receipt)?,
                            )?,
                            account_id: account_id.clone(),
                            principal_control_realm_id: identity_creation
                                .control_proof
                                .pcr_realm_id
                                .clone(),
                        },
                    )
                    .await?
            }
        };
        let account_status_connector = depot.station()?;
        let account_authority_id = owning_station_id_for(&depot.arkret_config()?);
        let issuer_context =
            crate::services::account_status_publication::AccountStatusIssuerContext::from_depot(
                depot,
            )?;
        let initial_status_publication = author_and_enqueue_transition(
            &mut repo,
            &mut *rng,
            &*clock,
            account_status_connector.as_ref(),
            &keyring,
            account_authority_id.as_str(),
            &user,
            &durable_binding,
            AccountStatus::Active,
            None,
            now,
            &issuer_context,
        )
        .await
        .map_err(|error| failed_precondition(error.to_string()))?;
        validate_transition_plan(
            &user,
            &durable_binding,
            AccountStatus::Active,
            &initial_status_publication,
        )
        .map_err(|error| failed_precondition(error.to_string()))?;
        repo.save().await?;
        repo = depot.repo().await?;
    }

    // The account-first flow mints its initial grant directly instead of
    // passing through the OIDC exchange path. Keep the same fail-closed
    // invariant here: the Station account and primary localpart must
    // be durably projected before a usable grant can escape this saga.
    //
    // Account projection is idempotent, so a retry after a later Coauth
    // failure safely replays this step. Do not hold a Coauth transaction open
    // across the Station request.
    repo.cancel().await.ok();
    let verified_principal = VerifiedPrincipalIdentity {
        principal_id: body.principal_id.clone(),
        did: body.did.clone(),
    };
    ensure_coland_account_registered(
        &depot.http_client()?,
        Some(station.endpoint.as_str()),
        &verified_principal,
        station.internal_authority_shared_secret.as_deref(),
        browser_session.user.display_name.as_deref(),
        Some(identity_creation.initial_session.device_id.as_str()),
        browser_session.user.localpart.as_str(),
    )
    .await
    .map_err(|error| {
        failed_precondition(format!(
            "principal account projection must complete before initial grant issuance: {error}"
        ))
    })?;
    repo = depot.repo().await?;

    let initial = &identity_creation.initial_session;
    let session_public_key: coauth_jose::jwk::PublicJsonWebKey =
        serde_json::from_str(initial.session_public_key.as_str())
            .map_err(|error| proof_invalid(error.to_string()))?;
    let device_admission = acquire_private_current_device_admission(
        depot,
        &account_id,
        initial.device_id.clone(),
        arkret_wire::DeviceRevocationDeniedAction::SessionGrantIssueOrRefresh,
        None,
        None,
        request_digest.clone(),
        now,
    )
    .await?;
    let admission_deadline = device_admission.expires_at().min(grant.expires_at);
    let dpop_valid_through = crate::services::dpop::verified_proof_valid_through(&replay_dpop)
        .map_err(|error| proof_invalid(error.to_string()))?;
    let device_binding = device_admission.binding;
    // Allocate through the same issuer ledger as every other issuance. No
    // response material exists before the ID and credential fences are owned.
    let request_identity = format!("internal-register:{request_digest}");
    #[derive(serde::Serialize)]
    struct RegistrationGrantIntent<'a> {
        registration_request_digest: &'a str,
        account_id: &'a arkret_wire::AccountId,
        device_id: &'a arkret_identifiers::DeviceId,
        audience_id: &'a arkret_identifiers::DidCoreId,
        session_public_key: &'a arkret_models_identity::CanonicalSessionPublicJwk,
        scopes: &'a [arkret_models_identity::InitialSessionGrantOperation],
        proof_kind: arkret_models_identity::SessionGrantProofKind,
    }
    let canonical_intent = arkret_canonical::canonical_json_bytes(&RegistrationGrantIntent {
        registration_request_digest: request_digest.as_str(),
        account_id: &account_id,
        device_id: &initial.device_id,
        audience_id: &initial.audience_id,
        session_public_key: &initial.session_public_key,
        scopes: &STANDARD_INITIAL_SESSION_GRANT_OPERATIONS,
        proof_kind: arkret_models_identity::SessionGrantProofKind::AccountHandoff,
    })?;
    let reserved = repo
        .oauth_session_grant()
        .reserve_operation(
            &mut *rng,
            &*clock,
            coauth_data::NewSessionGrantOperation {
                issuer_id: owning_station_id_for(&depot.arkret_config()?),
                operation: coauth_data::SessionGrantOperationDescriptor::Issue,
                proof_kind: Some(arkret_models_identity::SessionGrantProofKind::AccountHandoff),
                request_identity: &request_identity,
                canonical_intent_digest: arkret_canonical::sha256_bytes(&canonical_intent),
                canonical_intent: &canonical_intent,
                target_session_grant_id: None,
                grant_not_before: Some(now),
                grant_expires_at: Some(now + depot.arkret_config()?.session_grant_ttl),
                retained_until: now + chrono::Duration::days(7),
            },
        )
        .await?;
    let operation = match reserved {
        coauth_data::SessionGrantReserveOutcome::Reserved(operation)
        | coauth_data::SessionGrantReserveOutcome::Pending(operation) => operation,
        coauth_data::SessionGrantReserveOutcome::Replay(operation) => {
            let bytes = operation.canonical_outcome.ok_or_else(|| {
                failed_precondition("initial grant replay has no retained outcome")
            })?;
            let outcome: AccountRegisterResponseBody = serde_json::from_slice(&bytes)?;
            outcome.validate_against_request(&body)?;
            repo.cancel().await.ok();
            let checked_at = clock.now();
            require_current_authority_fresh(admission_deadline, checked_at)?;
            require_outer_dpop_fresh(dpop_valid_through, checked_at)?;
            return Ok(Json(outcome));
        }
        coauth_data::SessionGrantReserveOutcome::Conflict(_) => {
            repo.cancel().await.ok();
            return Err(duplicate_conflict(
                "initial grant request identity conflicts",
            ));
        }
        coauth_data::SessionGrantReserveOutcome::Indeterminate(_) => {
            repo.save().await?;
            return Err(ArkretRouteError::coded(
                StatusCode::SERVICE_UNAVAILABLE,
                arkret_wire::ErrorCode::SESSION_GRANT_REPLAY_INDETERMINATE,
                "initial grant outcome is no longer available",
            ));
        }
    };
    let issuance_seed = SessionGrantIssuanceSeed::from_operation(&operation)?;
    let material = issue_session_grant_for_audience(
        &issuance_seed,
        &depot.arkret_config()?,
        HumanGrantIssuance {
            browser_session: &browser_session,
            session_public_key,
            audience_id: initial.audience_id.clone(),
            device_id: initial.device_id.clone(),
            scopes: STANDARD_INITIAL_SESSION_GRANT_OPERATIONS
                .iter()
                .map(|operation| operation.as_str().to_owned())
                .collect(),
            subject_override: Some(&body.principal_id),
            account_id: &account_id,
            dpop_jkt: grant.cnf_jkt.clone(),
            device_binding,
            proof_kind: arkret_models_identity::SessionGrantProofKind::AccountHandoff,
        },
    )?;
    let issued_session = SessionGrantResponseBody {
        issuer_id: material.issuer_id.clone(),
        account_id: material.account_id.clone(),
        device_id: Some(initial.device_id.clone()),
        session_grant: material.session_grant.clone(),
        expires_at: material.expires_at_timestamp,
        session_grant_id: material.grant_id.clone(),
        session_public_key: initial.session_public_key.clone(),
        audience_id: initial.audience_id.clone(),
        granted_scope: material.scopes.clone(),
        previous_session_grant_id: None,
    };
    let outcome = AccountRegisterResponseBody {
        principal_id: body.principal_id.clone(),
        state: AccountStatus::Active,
        devices: Vec::new(),
        primary_handle_claim: None,
        primary_handle_claim_ref: None,
        handle_claim_digests: Vec::new(),
        profile: None,
        registration_audit: None,
        binding_receipt: receipt,
        pcr_genesis_commits: pcr_outcome.commits,
        issued_session,
    };
    outcome
        .validate_against_request(&body)
        .inspect_err(|error| {
            tracing::error!(%error, "identity-creation outcome validation failed");
        })?;
    let canonical_outcome = arkret_canonical::canonical_json_bytes(&outcome)?;
    let checkpoint = serde_json::json!({"kind":"identity_creation_initial_session","request_digest":request_digest});
    match commit_session_grant_issuance(
        &mut repo,
        &mut *rng,
        &*clock,
        IssuanceCommit {
            operation_id: operation.id,
            proof: coauth_data::SessionGrantProofAuthorization {
                authorization_ref: &request_identity,
                checkpoint: &checkpoint,
                proof_expires_at: admission_deadline.min(material.expires_at_timestamp),
            },
            canonical_outcome: &canonical_outcome,
            browser_session_id: Some(browser_session.id),
            material: &material,
        },
    )
    .await?
    {
        coauth_data::SessionGrantCommitOutcome::Committed(_) => {}
        coauth_data::SessionGrantCommitOutcome::AuthorizationExpired(_) => {
            repo.cancel().await.ok();
            return Err(failed_precondition(
                "initial grant handoff expired before commit",
            ));
        }
        coauth_data::SessionGrantCommitOutcome::Replay(_)
        | coauth_data::SessionGrantCommitOutcome::Indeterminate(_) => {
            repo.cancel().await.ok();
            return Err(ArkretRouteError::coded(
                StatusCode::SERVICE_UNAVAILABLE,
                arkret_wire::ErrorCode::SESSION_GRANT_REPLAY_INDETERMINATE,
                "initial grant commit requires its original retained outcome",
            ));
        }
    }
    let completion = repo
        .account_handoff()
        .mark_completed(&context, &request_digest, &outcome, now)
        .await?;
    let outcome = match completion {
        IdentityCreationBindingCommit::Committed => outcome,
        IdentityCreationBindingCommit::Replay(stored) => {
            repo.cancel().await.ok();
            return Ok(Json(*stored));
        }
        IdentityCreationBindingCommit::DuplicateConflict => {
            repo.cancel().await.ok();
            return Err(duplicate_conflict(
                "identity-creation register request lost a race to a different canonical request",
            ));
        }
        IdentityCreationBindingCommit::Stale => {
            repo.cancel().await.ok();
            return Err(failed_precondition(
                "account-bound identity could not commit its initial Standard grant",
            ));
        }
    };
    if !repo.account_handoff().consume_grant(&grant, now).await? {
        repo.cancel().await.ok();
        return Err(failed_precondition("account handoff was already consumed"));
    }
    let checked_at = clock.now();
    let final_window = (|| {
        require_current_authority_fresh(admission_deadline, checked_at)?;
        require_outer_dpop_fresh(dpop_valid_through, checked_at)?;
        Ok::<(), ArkretRouteError>(())
    })();
    if let Err(error) = final_window {
        repo.cancel().await.ok();
        return Err(error);
    }
    repo.save().await?;
    Ok(Json(outcome))
}

fn validate_registration_transcript(
    context: &IdentityCreationRegistrationContext,
    registration: &arkret_models_identity::IdentityCreationRegistration,
) -> Result<(), ArkretRouteError> {
    let reserved = context
        .lease
        .reserved_identity
        .as_ref()
        .ok_or_else(|| failed_precondition("identity creation operation is not reserved"))?;
    let proof = &registration.control_proof;
    let challenge = &context.challenge;
    if challenge.account_subject != proof.account_subject {
        return Err(failed_precondition(
            "reason_code=account_binding_principal_mismatch; identity-creation proof changed the authenticated account subject",
        ));
    }
    if reserved.principal_registration_anchor != registration.principal_registration_anchor
        || arkret_identifiers::project_did_to_core_id(&registration.did)
            .map_err(|error| proof_invalid(error.to_string()))?
            != proof.principal_id
        || registration.did != proof.did
        || reserved.registration_anchor_digest != proof.registration_anchor_digest
        || challenge.challenge_id != proof.challenge_id
        || challenge.challenge != proof.challenge
        || challenge.purpose != proof.purpose
        || challenge.principal_id != proof.principal_id
        || challenge.did != proof.did
        || challenge.registration_anchor_digest != proof.registration_anchor_digest
        || challenge.did_version_id != proof.did_version_id
        || challenge.method_history_head
            != registration
                .principal_registration_anchor
                .declared_method_history_head()
                .map_err(|error| proof_invalid(error.to_string()))?
        || challenge.control_key_digest != proof.control_key_digest
        || challenge.pcr_realm_id != proof.pcr_realm_id
        || challenge.realm_create_payload_digest != proof.realm_create_payload_digest
        || challenge.founding_authorize_payload_digest != proof.founding_authorize_payload_digest
        || challenge.initial_session_request_digest != proof.initial_session_request_digest
        || challenge.lease_id != proof.identity_creation_lease_id
        || challenge.lease_fence != proof.lease_fence
        || challenge.dpop_jkt != proof.dpop_jkt
        || challenge.audience_id != proof.audience_id
        || challenge.origin != proof.origin
        || challenge.trust_domain != proof.trust_domain
        || challenge.issued_at != proof.issued_at
        || challenge.expires_at != proof.expires_at
        || registration.identity_creation_lease_id != proof.identity_creation_lease_id
        || registration.lease_fence != proof.lease_fence
    {
        return Err(proof_invalid(
            "identity-creation control proof does not exactly replay the durable challenge transcript",
        ));
    }
    if proof.expires_at - proof.issued_at > chrono::Duration::minutes(5) {
        return Err(proof_invalid(
            "identity-creation challenge exceeds the 300 second freshness ceiling",
        ));
    }
    Ok(())
}

fn sign_account_binding_receipt(
    receipt: &mut AccountBindingReceipt,
    keyring: &coauth_keyring::Keyring,
) -> Result<(), ArkretRouteError> {
    let payload_digest = receipt.canonical_payload_digest()?;
    receipt.proof.payload_digest = Some(payload_digest);
    let payload = receipt.canonical_proof_binding_bytes()?;
    let signing_seed = keyring
        .account_authority_seed()
        .map_err(|error| ArkretRouteError::Internal(Box::new(error)))?;
    let signing_key = crate::arkret_key_bridge::sdk_signing_key_from_seed_bytes(&signing_seed);
    receipt.proof.jws = Some(
        arkret_signatures::sign_ed25519_detached_jws(&signing_key, &payload)
            .map_err(|error| ArkretRouteError::Internal(Box::new(error)))?,
    );
    Ok(receipt.validate_shape()?)
}

fn canonical_register_request_digest(
    body: &AccountRegisterRequestBody,
) -> Result<arkret_identifiers::Hash, ArkretRouteError> {
    Ok(arkret_identifiers::Hash::new(
        arkret_canonical::canonical_sha256(body)
            .map_err(|_| schema_violation("account register body is not canonicalizable"))?,
    )?)
}

struct StationTarget {
    endpoint: url::Url,
    service_id: arkret_identifiers::DidCoreId,
    bearer: Option<String>,
    internal_authority_shared_secret: Option<String>,
}

fn station_target(depot: &Depot, audience: &str) -> Result<StationTarget, ArkretRouteError> {
    let config = depot.arkret_config()?;
    let server = config
        .stations
        .iter()
        .find(|server| {
            crate::services::station_trust::effective_audience_shared(server)
                .as_ref()
                .is_some_and(|candidate| candidate.as_str() == audience)
        })
        .ok_or_else(|| failed_precondition("handoff audience has no configured Station"))?;
    let service_id = crate::services::station_trust::effective_audience_shared(server)
        .ok_or_else(|| failed_precondition("Station identity is unavailable or stale"))?;
    Ok(StationTarget {
        endpoint: server.endpoint.clone(),
        service_id,
        bearer: server
            .embedded_webvh_registration_bearer
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned),
        internal_authority_shared_secret: server
            .internal_authority_shared_secret()
            .map(ToOwned::to_owned),
    })
}

fn validate_initial_session_request(
    registration: &arkret_models_identity::IdentityCreationRegistration,
    grant: &coauth_data::account_handoff::AccountHandoffGrant,
) -> Result<(), ArkretRouteError> {
    let initial = &registration.initial_session;
    if initial.audience_id.as_str() != grant.audience_id {
        return Err(failed_precondition(
            "initial SessionGrant audience does not match the account handoff audience",
        ));
    }
    initial
        .validate()
        .map_err(|error| failed_precondition(error.to_string()))?;
    let jkt = initial
        .session_public_key
        .thumbprint_sha256()
        .map_err(|error| proof_invalid(error.to_string()))?;
    if jkt != grant.cnf_jkt || jkt != registration.control_proof.dpop_jkt {
        return Err(proof_invalid(
            "initial SessionGrant key thumbprint does not match the authenticated holder",
        ));
    }
    Ok(())
}

fn map_peer_error(error: PeerProtocolClientError) -> ArkretRouteError {
    ArkretRouteError::coded(
        StatusCode::SERVICE_UNAVAILABLE,
        arkret_wire::ErrorCode::SERVICE_UNAVAILABLE,
        format!("Station PCR genesis submission failed: {error}"),
    )
}

fn schema_violation(message: impl Into<String>) -> ArkretRouteError {
    ArkretRouteError::coded(
        StatusCode::UNPROCESSABLE_ENTITY,
        arkret_wire::ErrorCode::SCHEMA_VIOLATION,
        message,
    )
}

fn proof_invalid(message: impl Into<String>) -> ArkretRouteError {
    ArkretRouteError::coded(
        StatusCode::UNAUTHORIZED,
        arkret_wire::ErrorCode::SIGNATURE_INVALID,
        format!("reason_code=proof_invalid; {}", message.into()),
    )
}

fn failed_precondition(message: impl Into<String>) -> ArkretRouteError {
    ArkretRouteError::coded(
        StatusCode::CONFLICT,
        arkret_wire::ErrorCode::FAILED_PRECONDITION,
        message,
    )
}

fn duplicate_conflict(message: impl Into<String>) -> ArkretRouteError {
    ArkretRouteError::coded(
        StatusCode::CONFLICT,
        arkret_wire::ErrorCode::DUPLICATE_CONFLICT,
        message,
    )
}

#[cfg(test)]
mod tests {
    use coauth_keyring::{JsonWebKey, JsonWebKeySet, Keyring, PrivateKey};
    use rand_chacha::ChaChaRng;
    use rand_core::SeedableRng as _;

    use super::*;

    fn account_authority_keyring() -> Keyring {
        let mut rng = ChaChaRng::seed_from_u64(43);
        let key = JsonWebKey::new(PrivateKey::generate_ed25519(&mut rng))
            .with_kid(coauth_keyring::ACCOUNT_AUTHORITY_KEY_ID);
        Keyring::new(JsonWebKeySet::new(vec![key]))
    }

    #[test]
    fn account_binding_receipt_uses_the_sdk_canonical_detached_jws_carrier() {
        let mut receipt = coauth_storage_postgres::test_utils::account_binding_receipt(
            "did:webvh:zaccountauthority:account.example",
            arkret_identifiers::Did::new("did:webvh:zfixturereceipt:principal.example").unwrap(),
            "1-fixture",
            arkret_identifiers::Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
        );
        let keyring = account_authority_keyring();
        sign_account_binding_receipt(&mut receipt, &keyring).unwrap();

        let jws = receipt.proof.jws.as_deref().expect("signed detached jws");
        let parts = jws.split('.').collect::<Vec<_>>();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[1].len(), 0);
        assert_eq!(
            arkret_canonical::base64url_decode(parts[0]).unwrap(),
            br#"{"alg":"Ed25519"}"#
        );

        let signing_seed = keyring.account_authority_seed().unwrap();
        let signing_key = crate::arkret_key_bridge::sdk_signing_key_from_seed_bytes(&signing_seed);
        let material = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: signing_key.verifying_key().to_bytes().to_vec(),
        };
        let transcript = receipt.canonical_proof_binding_bytes().unwrap();
        let verifier = arkret_signatures::Ed25519DetachedJwsVerifier::new();
        verifier
            .verify_detached_jws(jws, &transcript, &material)
            .unwrap();

        let attached = jws.replacen("..", ".YXR0YWNoZWQ.", 1);
        assert!(
            verifier
                .verify_detached_jws(&attached, &transcript, &material)
                .is_err()
        );
        let mut tampered = transcript;
        tampered[0] ^= 1;
        assert!(
            verifier
                .verify_detached_jws(jws, &tampered, &material)
                .is_err()
        );
    }
}
