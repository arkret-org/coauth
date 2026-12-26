//! Canonical account-first identity creation and binding.
mod intent;
use arkret_models_identity::{
    AccountBindingKind, AccountBindingReceipt, AccountHandoffAllowedOperation,
    DidOperationSubmitResponseBody, DidOperationSubmitStatus, IdentityCreationLeaseState,
    IdentityCreationOperationStatus, STANDARD_INITIAL_SESSION_GRANT_OPERATIONS,
};
use arkret_models_kernel::account_operations::{
    AccountRegisterRequestBody, AccountRegisterResponseBody,
};
use arkret_models_kernel::objects::account_status::AccountStatus;
use arkret_models_kernel::principal_operations::PcrGenesisAdmissionInput;
use arkret_models_kernel::session_grants::SessionGrantResponseBody;
use coauth_data::RepositoryAccess as _;
use coauth_data::account_handoff::{
    IdentityCreationBindingCommit, IdentityCreationRegisterReplay,
    IdentityCreationRegistrationContext,
};
use coauth_data::storage::user::BrowserSessionRepository as _;
use coauth_data::user::{
    PrincipalDidRepository as _, UserRepository as _, VerifiedPrincipalDidBindingInput,
};
use intent::{RegistrationIntent, verify_control};
use salvo::prelude::*;

use super::account_handoff::{
    authenticate_account_handoff_state, enforce_handoff_operation, proof_invalid,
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
use crate::services::peer_protocol_client::{
    InternalAuthorityChannel, PeerProtocolClient, PeerProtocolClientError,
};
use crate::services::session_grant::{
    HumanGrantIssuance, IssuanceCommit, SessionGrantIssuanceSeed, commit_session_grant_issuance,
    issue_session_grant_for_audience,
};
use crate::services::station_trust::owning_station_id_for;

const PRIVATE_PRINCIPAL_GENESIS_PATH: &str = "/_coland/account-authority/principal-genesis/admit";

/// `POST /_arkret/gate/account/register` identity-creation branch.
#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(request_body = AccountRegisterRequestBody))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub async fn account_register_endpoint(
    req: &mut Request,
    depot: &Depot,
) -> Result<Json<AccountRegisterResponseBody>, ArkretRouteError> {
    // Exact outcome replay accepts a consumed handoff, but each HTTP request
    // still proves fresh possession and consumes its own DPoP nonce.
    let (grant, replay_dpop) = authenticate_account_handoff_state(req, depot).await?;
    enforce_handoff_operation(&grant, AccountHandoffAllowedOperation::Register)?;

    let body: AccountRegisterRequestBody = req
        .parse_json()
        .await
        .map_err(|_| schema_violation("invalid account register body"))?;
    // Check canonical replay before checking the control proof against the
    // incoming bytes. A changed signed field cannot replace a frozen request.
    let (lease_id, fence) = match (
        &body.identity_creation,
        &body.published_identity,
        &body.proof,
    ) {
        (Some(new), None, None) => (&new.identity_creation_lease_handle, new.lease_fence),
        (None, Some(existing), Some(_)) => (
            &existing.identity_creation_lease_handle,
            existing.lease_fence,
        ),
        _ => {
            return Err(schema_violation(
                "expected one complete registration branch",
            ));
        }
    };
    let request_digest = canonical_register_request_digest(&body)?;
    // The former challenge table is an internal reservation ledger. Its key
    // now derives from the complete canonical request, never from client input.
    let registration_key = request_digest
        .as_str()
        .strip_prefix("sha256:")
        .ok_or_else(|| schema_violation("registration digest suite"))?;

    let mut repo = depot.repo().await?;
    let replay = repo
        .account_handoff()
        .registration_replay(&grant, lease_id, fence, registration_key, &request_digest)
        .await?;
    match replay {
        IdentityCreationRegisterReplay::Unauthorized => {
            repo.cancel().await.ok();
            return Err(ArkretRouteError::coded(
                StatusCode::UNAUTHORIZED,
                arkret_wire::ErrorCode::UNAUTHENTICATED,
                "registration handoff is no longer authorized",
            ));
        }
        IdentityCreationRegisterReplay::Pending => {
            repo.cancel().await.ok();
            if grant.consumed_at.is_some() {
                return Err(failed_precondition(
                    "registration requires an active account handoff",
                ));
            }
        }
        IdentityCreationRegisterReplay::Replay(outcome) => {
            repo.cancel().await.ok();
            return Ok(Json(*outcome));
        }
        IdentityCreationRegisterReplay::DuplicateConflict => {
            repo.cancel().await.ok();
            return Err(duplicate_conflict(
                "identity-creation register request differs from the frozen request",
            ));
        }
    }
    body.validate()
        .map_err(|error| proof_invalid(error.to_string()))?;
    let intent = &RegistrationIntent::from_request(&body)?;
    let published = intent.binding_kind == AccountBindingKind::PublishedDid;
    let clock = make_clock();
    let now = arkret_canonical::normalize_timestamp_canonical(clock.now());
    let mut repo = depot.repo().await?;
    let context = repo
        .account_handoff()
        .registration_context(
            &grant,
            &intent.identity_creation_lease_handle,
            intent.lease_fence,
            registration_key,
        )
        .await?;
    let context = if matches!(
        context,
        coauth_data::IdentityCreationRegistrationAdmission::ChallengeMismatch
    ) {
        // Reserve in the established quota -> grant -> lease order. The
        // reservation transaction independently rechecks every authority.
        repo.cancel().await.ok();
        repo = depot.repo().await?;
        use coauth_data::{IdentityBindingChallengeInput, IdentityBindingChallengeIssue};
        let proof = intent;
        let config = depot.arkret_config()?;
        let urls = depot.url_builder()?;
        let subject = super::account_handoff::account_subject(
            &crate::services::station_trust::owning_station_id_for(&config),
            grant.local_account_id,
        )?;
        let origin = urls.http_base().origin().ascii_serialization();
        let trust_domain = super::trust_domain_for(&urls, &config);
        if proof.account_subject != subject
            || proof.dpop_jkt != grant.cnf_jkt
            || proof.audience_id.as_str() != grant.audience_id
            || proof.origin.as_str() != origin
            || proof.trust_domain.as_str() != trust_domain
        {
            return Err(proof_invalid(
                "registration proof differs from the authenticated Account handoff",
            ));
        }
        let anchor = intent.principal_registration_anchor;
        let validated = arkret_identity::validate_principal_registration_anchor(anchor)
            .map_err(|e| proof_invalid(e.to_string()))?;
        verify_control(&body, &validated)?;
        let input = IdentityBindingChallengeInput {
            binding_kind: intent.binding_kind,
            request_id: grant.request_id.clone(),
            request_digest: request_digest.clone(),
            local_account_id: grant.local_account_id,
            audience_id: proof.audience_id.clone(),
            lease_id: intent.identity_creation_lease_handle.clone(),
            lease_fence: intent.lease_fence,
            holder_jkt: grant.cnf_jkt.clone(),
            principal_registration_anchor: anchor.clone(),
            principal_id: proof.principal_id.clone(),
            did: proof.did.clone(),
            registration_anchor_digest: proof.registration_anchor_digest.clone(),
            account_subject: subject,
            did_version_id: proof.did_version_id.clone(),
            method_history_head: anchor
                .declared_method_history_head()
                .map_err(|e| proof_invalid(e.to_string()))?,
            control_key_digest: proof.control_key_digest.clone(),
            pcr_realm_id: proof.pcr_realm_id.clone(),
            realm_create_payload_digest: proof.realm_create_payload_digest.clone(),
            founding_authorize_payload_digest: proof.founding_authorize_payload_digest.clone(),
            initial_session_request_digest: proof.initial_session_request_digest.clone(),
            challenge_id: registration_key.to_owned(),
            origin: proof.origin.clone(),
            trust_domain: proof.trust_domain.clone(),
            handoff_grant_id: grant.id,
        };
        // This row and the first dispatch fence commit in a single transaction.
        // Replays use the frozen row and never extend an expired lease.
        match repo
            .account_handoff()
            .reserve_and_issue_challenge(input)
            .await?
        {
            IdentityBindingChallengeIssue::Issued(_) | IdentityBindingChallengeIssue::Replay(_) => {
            }
            IdentityBindingChallengeIssue::DuplicateConflict
            | IdentityBindingChallengeIssue::ReservationConflict => {
                return Err(duplicate_conflict(
                    "identity reservation conflicts with the frozen registration",
                ));
            }
            IdentityBindingChallengeIssue::RiskRejected => {
                return Err(ArkretRouteError::coded(
                    StatusCode::FORBIDDEN,
                    arkret_wire::ReasonCode::ACCOUNT_DEACTIVATED,
                    "account is not active",
                ));
            }
            IdentityBindingChallengeIssue::RateLimited { .. } => {
                return Err(ArkretRouteError::coded(
                    StatusCode::TOO_MANY_REQUESTS,
                    arkret_wire::ErrorCode::RATE_LIMITED,
                    "registration quota exceeded",
                ));
            }
            _ => {
                return Err(lease_fenced(
                    "identity registration lease or fence is stale",
                ));
            }
        }
        repo.account_handoff()
            .registration_context(
                &grant,
                &intent.identity_creation_lease_handle,
                intent.lease_fence,
                registration_key,
            )
            .await?
    } else {
        context
    };
    let context = match context {
        coauth_data::IdentityCreationRegistrationAdmission::Ready(context) => *context,
        coauth_data::IdentityCreationRegistrationAdmission::AccountInactive => {
            return Err(ArkretRouteError::coded(
                StatusCode::FORBIDDEN,
                arkret_wire::ReasonCode::ACCOUNT_DEACTIVATED,
                "account is not active",
            ));
        }
        coauth_data::IdentityCreationRegistrationAdmission::ExecutionAuthorityInvalid
        | coauth_data::IdentityCreationRegistrationAdmission::ChallengeMismatch
        | coauth_data::IdentityCreationRegistrationAdmission::ChallengeReplaced => {
            return Err(super::account_handoff::identity_creation_error(
                arkret_wire::ReasonCode::IDENTITY_CREATION_LEASE_FENCED,
                "registration lease, holder or reservation is stale",
            ));
        }
    };
    if let Some(reservation) = context.lease.register_reservation.as_ref() {
        if reservation.challenge_id != registration_key
            || reservation.request_digest != request_digest
        {
            repo.cancel().await.ok();
            return Err(duplicate_conflict(
                "identity-creation dispatch is frozen to another request",
            ));
        }
    } else if context.lease.state != IdentityCreationLeaseState::Reserved {
        repo.cancel().await.ok();
        return Err(lease_fenced(
            "identity-creation saga has no durable register request fence",
        ));
    }

    validate_registration_transcript(&context, intent)?;
    let create_event = intent.pcr_genesis_unit.create();
    if arkret_identifiers::RealmId::from_event_id(&create_event.event_id) != intent.pcr_realm_id
        || create_event.scope_ref != arkret_wire::ScopeRef::RealmGenesis
    {
        return Err(proof_invalid(
            "PCR realm_id is not the root-signed create event_id retyped as a realm",
        ));
    }
    validate_initial_session_request(intent, &grant)?;
    // Resolve the exact Station once for the whole registration
    // transaction. The same owning Station identity is the handoff/session audience,
    // the PCR submission target, and the server pinned by the resulting
    // AccountId.
    let station = station_target(depot, &grant.audience_id)?;
    if station.service_id != owning_station_id_for(&depot.arkret_config()?) {
        return Err(proof_invalid(
            "registration audience differs from the owning Station",
        ));
    }
    verify_founding_generation(
        &intent.pcr_genesis_unit.events[1],
        intent.principal_registration_anchor,
        &arkret_wire::AccountId::new(intent.principal_id.clone(), station.service_id.clone()),
        now,
    )
    .map_err(|e| proof_invalid(e.to_string()))?;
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
        intent.principal_registration_anchor,
    )
    .map_err(|error| proof_invalid(error.to_string()))?;
    verify_control(&body, &validated)?;
    if validated.principal_id != intent.principal_id {
        return Err(proof_invalid(
            "validated inception principal does not match the registration principal",
        ));
    }
    let registration_did_operation = match intent.principal_registration_anchor {
        arkret_models_identity::PrincipalRegistrationAnchor::WebvhRegistration {
            registration_did_operation,
            ..
        } => registration_did_operation.as_ref(),
    };
    arkret_signatures::webvh::verify_registration_did_evidence_draft(
        &validated,
        intent.registration_did_evidence_draft,
    )
    .map_err(|error| proof_invalid(error.to_string()))?;

    let (operation_status, registration_did_evidence) = match context.lease.state {
        IdentityCreationLeaseState::Reserved => {
            let dispatch_now = clock.now();
            if context.grant.expires_at <= dispatch_now
                || (context.lease.register_reservation.is_none()
                    && context.lease.expires_at <= dispatch_now)
            {
                return Err(lease_fenced(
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
                    return Err(lease_fenced(
                        "identity creation lost its lease or dispatch fence",
                    ));
                }
            }
            // Commit the exact request fence before the first external effect.
            // A response-loss retry can now distinguish recovery from a new,
            // expired first attempt without holding a database transaction
            // open across network I/O.
            repo.save().await?;
            if published {
                let resolver = depot.did_resolver_service()?;
                crate::services::did_resolver::observe_registration_head(
                    resolver.resolver_egress_policy(),
                    intent.principal_registration_anchor,
                    &station.endpoint,
                    &depot.arkret_config()?,
                )
                .await
                .map_err(|e| proof_invalid(e.to_string()))?;
                // The observation begins once the independently fetched pair has verified.
                let observed_at = std::time::Instant::now();
                // Do not hold a DB lock over network I/O. Reacquire the
                // authenticated grant, quota and exact lease before acceptance.
                let mut repo = depot.repo().await?;
                let coauth_data::IdentityCreationRegistrationAdmission::Ready(live) = repo
                    .account_handoff()
                    .registration_context(
                        &grant,
                        &intent.identity_creation_lease_handle,
                        intent.lease_fence,
                        registration_key,
                    )
                    .await?
                else {
                    return Err(lease_fenced(
                        "registration authority changed during DID resolution",
                    ));
                };
                validate_registration_transcript(&live, intent)?;
                if registration_observation_stale(observed_at.elapsed()) {
                    return Err(failed_precondition("webvh_witness_evidence_stale"));
                }
                let validated_at = arkret_canonical::normalize_timestamp_canonical(clock.now());
                let evidence = intent
                    .registration_did_evidence_draft
                    .clone()
                    .finalize_published(validated_at)
                    .map_err(|e| proof_invalid(e.to_string()))?;
                if live.lease.state != IdentityCreationLeaseState::Reserved
                    || !repo
                        .account_handoff()
                        .mark_did_validated(
                            &live,
                            &request_digest,
                            &validated.method_history_head,
                            &evidence,
                            validated_at,
                        )
                        .await?
                {
                    return Err(lease_fenced(
                        "registration validation lost its authority fence",
                    ));
                }
                repo.save().await?;
                (IdentityCreationOperationStatus::Accepted, evidence)
            } else {
                let outcome = PeerProtocolClient::new_for_owning_station(
                    &depot.arkret_config()?,
                    &depot.http_client()?,
                    &keyring,
                )
                .map_err(map_did_operation_error)?
                .submit_did_operation(registration_did_operation)
                .await
                .map_err(map_did_operation_error)?;
                outcome
                    .validate_accepted_for_request(registration_did_operation)
                    .map_err(|error| failed_precondition(error.to_string()))?;
                let registration_did_evidence = intent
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
                    return Err(lease_fenced(
                        "identity creation lost its lease or reservation fence",
                    ));
                }
                repo.save().await?;
                (registration_status(&outcome)?, registration_did_evidence)
            }
        }
        IdentityCreationLeaseState::DidValidated
        | IdentityCreationLeaseState::PcrAccepted
        | IdentityCreationLeaseState::AccountBound
            if published =>
        {
            repo.cancel().await.ok();
            let evidence = context
                .lease
                .registration_did_evidence
                .clone()
                .ok_or_else(|| failed_precondition("missing durable registration validation"))?;
            if evidence.validated_at().is_none()
                || evidence.accepted_at().is_some()
                || context.lease.registry_receipt.is_some()
            {
                return Err(failed_precondition(
                    "registration evidence differs from the frozen branch",
                ));
            }
            (IdentityCreationOperationStatus::Accepted, evidence)
        }
        IdentityCreationLeaseState::DidValidated => {
            return Err(failed_precondition("unexpected external validation state"));
        }
        IdentityCreationLeaseState::DidPublished
        | IdentityCreationLeaseState::PcrAccepted
        | IdentityCreationLeaseState::AccountBound => {
            if published {
                return Err(failed_precondition(
                    "external DID cannot have a registry dispatch",
                ));
            }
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
            if registration_did_evidence.accepted_at() != Some(outcome.accepted_at) {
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
                    return Err(lease_fenced(
                        "published identity recovery lost its current fence",
                    ));
                }
                repo.save().await?;
            }
            (registration_status(&outcome)?, registration_did_evidence)
        }
        IdentityCreationLeaseState::Active => {
            return Err(failed_precondition(
                "identity creation operation has not been reserved",
            ));
        }
        IdentityCreationLeaseState::Completed => {
            return Err(duplicate_conflict(
                "completed registration is missing its exact replay result",
            ));
        }
    };

    let pcr_request = PcrGenesisAdmissionInput {
        account_subject: intent.account_subject.clone(),
        identity_creation_lease_handle: intent.identity_creation_lease_handle.clone(),
        lease_fence: intent.lease_fence,
        initial_session: intent.initial_session.clone(),
        account_authority_id: owning_station_id_for(&depot.arkret_config()?),
        principal_id: intent.principal_id.clone(),
        did: intent.did.clone(),
        pcr_realm_id: intent.pcr_realm_id.clone(),
        idempotency_key: arkret_wire::IdempotencyKey::new(format!(
            "pcr-genesis:{}",
            request_digest.as_str()
        ))
        .map_err(schema_violation)?,
        registration_request_digest: request_digest.clone(),
        did_version_id: intent.did_version_id.clone(),
        control_key_digest: intent.control_key_digest.clone(),
        principal_registration_anchor: intent.principal_registration_anchor.clone(),
        registration_did_evidence,
        identity_creation_control_proof: body
            .identity_creation
            .as_ref()
            .map(|r| r.control_proof.clone()),
        account_registration_control_proof: body.proof.clone(),
        genesis_unit: intent.pcr_genesis_unit.clone(),
    };
    pcr_request
        .validate()
        .map_err(|error| proof_invalid(error.to_string()))?;
    let pcr_request_digest = pcr_request.canonical_request_digest()?;
    let pcr_outcome = if matches!(
        context.lease.state,
        IdentityCreationLeaseState::Reserved
            | IdentityCreationLeaseState::DidPublished
            | IdentityCreationLeaseState::DidValidated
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
            return Err(lease_fenced(
                "PCR dispatch no longer matches its active frozen registration",
            ));
        }
        repo.save().await?;
        let outcome: arkret_models_kernel::principal_operations::PcrGenesisAdmissionResponseBody =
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
        verify_pcr_commits(depot, &station.service_id, &outcome.commits).await?;
        let mut repo = depot.repo().await?;
        if !repo
            .account_handoff()
            .mark_pcr_accepted(&context, &pcr_request_digest, &outcome, now)
            .await?
        {
            repo.cancel().await.ok();
            return Err(lease_fenced(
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
        verify_pcr_commits(depot, &station.service_id, &outcome.commits).await?;
        outcome
    };
    // Both the fresh and persisted response were checked against the frozen
    // request and the current owning Station assertion keys before binding.
    let account_id =
        arkret_wire::AccountId::new(intent.principal_id.clone(), station.service_id.clone());

    let log_head_digest = validated.method_history_head.clone();
    let frozen = match (context.lease.state, context.lease.binding_receipt.as_ref()) {
        (IdentityCreationLeaseState::AccountBound, Some(receipt)) => Some(receipt),
        (IdentityCreationLeaseState::AccountBound, None) | (_, Some(_)) => {
            return Err(failed_precondition(
                "inconsistent durable account binding receipt",
            ));
        }
        _ => None,
    };
    let receipt = AccountBindingReceipt {
        binding_kind: intent.binding_kind,
        account_authority_id: owning_station_id_for(&depot.arkret_config()?),
        account_subject: context.challenge.account_subject.clone(),
        principal_id: intent.principal_id.clone(),
        did: intent.did.clone(),
        did_version_id: intent.did_version_id.clone(),
        control_key_digest: intent.control_key_digest.clone(),
        identity_creation_lease_handle: intent.identity_creation_lease_handle.clone(),
        lease_fence: intent.lease_fence,
        operation_status,
        registration_anchor_digest: validated.registration_anchor_digest,
        issued_at: frozen.map_or(now, |receipt| receipt.issued_at),
    };
    receipt.validate_shape()?;
    if frozen.is_some_and(|original| original != &receipt) {
        return Err(failed_precondition(
            "durable account binding receipt differs from registration",
        ));
    }
    let mut rng = make_rng();
    let mut repo = depot.repo().await?;
    if context.lease.state != IdentityCreationLeaseState::AccountBound {
        if !repo
            .account_handoff()
            .mark_account_bound(&context, &receipt, now)
            .await?
        {
            repo.cancel().await.ok();
            return Err(lease_fenced(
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
                if existing.principal_id == intent.principal_id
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
                            principal_id: intent.principal_id.clone(),
                            key_log_head: log_head_digest,
                            verified_did: intent.did.clone(),
                            verified_version_id: intent.did_version_id.clone(),
                            binding_receipt: receipt.clone(),
                            accepted_id: station.service_id.clone(),
                            binding_revision: 1,
                            binding_receipt_digest: arkret_identifiers::Hash::new(
                                arkret_canonical::canonical_sha256(&receipt)?,
                            )?,
                            account_id: account_id.clone(),
                            principal_control_realm_id: intent.pcr_realm_id.clone(),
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
        principal_id: intent.principal_id.clone(),
        did: intent.did.clone(),
    };
    ensure_coland_account_registered(
        &depot.http_client()?,
        Some(station.endpoint.as_str()),
        &verified_principal,
        station.internal_authority_shared_secret.as_deref(),
        browser_session.user.display_name.as_deref(),
        Some(intent.initial_session.device_id.as_str()),
        browser_session.user.localpart.as_str(),
    )
    .await
    .map_err(|error| {
        failed_precondition(format!(
            "principal account projection must complete before initial grant issuance: {error}"
        ))
    })?;
    repo = depot.repo().await?;

    let initial = intent.initial_session;
    let session_public_key: coauth_jose::jwk::PublicJsonWebKey =
        serde_json::from_str(initial.session_public_key.as_str())
            .map_err(|error| proof_invalid(error.to_string()))?;
    // The request began before PCR acceptance. The first grant must be
    // checked against the generation that actually exists after projection.
    let grant_at = arkret_canonical::normalize_timestamp_canonical(clock.now());
    require_current_authority_fresh(grant.expires_at, grant_at)?;
    let device_admission = acquire_private_current_device_admission(
        depot,
        &account_id,
        initial.device_id.clone(),
        arkret_wire::DeviceRevocationDeniedAction::SessionGrantIssueOrRefresh,
        None,
        None,
        request_digest.clone(),
        &*clock,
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
                grant_not_before: Some(grant_at),
                grant_expires_at: Some(grant_at + depot.arkret_config()?.session_grant_ttl),
                retained_until: grant_at + jiff::SignedDuration::from_hours((7) * 24),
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
                arkret_wire::ReasonCode::SERVICE_UNAVAILABLE,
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
            subject_override: Some(&intent.principal_id),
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
        state: AccountStatus::Active,
        devices: Vec::new(),
        primary_handle_claim: None,
        primary_handle_claim_ref: None,
        handle_claim_digests: Default::default(),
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
                arkret_wire::ReasonCode::SERVICE_UNAVAILABLE,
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
            return Err(lease_fenced(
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

fn registration_status(
    outcome: &DidOperationSubmitResponseBody,
) -> Result<IdentityCreationOperationStatus, ArkretRouteError> {
    match outcome.status {
        DidOperationSubmitStatus::Accepted => Ok(IdentityCreationOperationStatus::Accepted),
        DidOperationSubmitStatus::Duplicate => Ok(IdentityCreationOperationStatus::Duplicate),
        _ => Err(failed_precondition(
            "registry did not accept the DID operation",
        )),
    }
}

fn validate_registration_transcript(
    context: &IdentityCreationRegistrationContext,
    registration: &RegistrationIntent<'_>,
) -> Result<(), ArkretRouteError> {
    let reserved = context
        .lease
        .reserved_identity
        .as_ref()
        .ok_or_else(|| failed_precondition("identity creation operation is not reserved"))?;
    let proof = registration;
    let challenge = &context.challenge;
    if challenge.account_subject != proof.account_subject {
        return Err(super::account_handoff::identity_creation_error(
            arkret_wire::ReasonCode::ACCOUNT_BINDING_PRINCIPAL_MISMATCH,
            "identity-creation proof changed the authenticated account subject",
        ));
    }
    if reserved.binding_kind != registration.binding_kind
        || challenge.binding_kind != registration.binding_kind
        || &reserved.principal_registration_anchor != registration.principal_registration_anchor
        || arkret_identifiers::project_did_to_core_id(&registration.did)
            .map_err(|error| proof_invalid(error.to_string()))?
            != proof.principal_id
        || reserved.registration_anchor_digest != proof.registration_anchor_digest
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
        || challenge.lease_id != proof.identity_creation_lease_handle
        || challenge.lease_fence != proof.lease_fence
        || challenge.dpop_jkt != proof.dpop_jkt
        || challenge.audience_id != proof.audience_id
        || challenge.origin != proof.origin
        || challenge.trust_domain != proof.trust_domain
    {
        return Err(proof_invalid(
            "identity-creation control proof does not exactly replay the durable registration transcript",
        ));
    }
    Ok(())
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
    internal_authority_shared_secret: Option<String>,
}

async fn verify_pcr_commits(
    depot: &Depot,
    station: &arkret_wire::DidCoreId,
    commits: &[arkret_wire::StreamCommit; 3],
) -> Result<(), ArkretRouteError> {
    use crate::services::{did_binding, station_trust};
    let config = depot.arkret_config()?;
    let signer = station_trust::owning_station_did_for(&config);
    if station != &owning_station_id_for(&config) {
        return Err(proof_invalid("PCR issuer differs from the owning Station"));
    }
    let mut repo = depot.repo().await?;
    let authority = did_binding::authority_document(
        &depot.http_client()?,
        &depot.url_builder()?,
        &config,
        &depot.keyring()?,
        &mut repo,
        depot.did_resolver_service()?.as_ref(),
        depot.verified_did_binding_store()?.as_ref(),
        signer.as_str(),
        arkret_identity::DidBindingPurpose::Controller,
        did_binding::controller_freshness(),
        make_clock().now(),
    )
    .await
    .map_err(|_| failed_precondition("current owning Station keys unavailable"))?;
    let document = authority.accepted.document();
    for commit in commits {
        let method = &commit.signature.verification_method;
        arkret_identity::validate_verification_method_relationship(
            document,
            method,
            &signer,
            arkret_identity::DidVerificationRelationship::AssertionMethod,
        )
        .map_err(|e| proof_invalid(e.to_string()))?;
        let key = arkret_identity::resolve_verification_method_key_from_document(
            document,
            method.as_str(),
        )
        .map_err(|e| proof_invalid(e.to_string()))?;
        arkret_signatures::detached_object::verify_detached_object_signature(
            &commit.signature,
            &arkret_canonical::canonical::unsigned_value(commit, &["signature"])
                .map_err(|e| proof_invalid(e.to_string()))?,
            arkret_wire::DetachedSignatureContext::StreamCommit,
            &key.public_key,
        )
        .map_err(|_| proof_invalid("invalid PCR Station commit signature"))?;
    }
    repo.save().await?;
    Ok(())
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
        internal_authority_shared_secret: server
            .internal_authority_shared_secret()
            .map(ToOwned::to_owned),
    })
}

fn validate_initial_session_request(
    registration: &RegistrationIntent<'_>,
    grant: &coauth_data::account_handoff::AccountHandoffGrant,
) -> Result<(), ArkretRouteError> {
    let initial = registration.initial_session;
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
    if jkt != grant.cnf_jkt || jkt != registration.dpop_jkt {
        return Err(proof_invalid(
            "initial SessionGrant key thumbprint does not match the authenticated holder",
        ));
    }
    Ok(())
}

fn map_did_operation_error(error: PeerProtocolClientError) -> ArkretRouteError {
    // A failed transport has no downstream Problem to translate. Never
    // expose the internal endpoint or the HTTP client's diagnostic.
    if matches!(error, PeerProtocolClientError::Http(_)) {
        return ArkretRouteError::coded(
            StatusCode::SERVICE_UNAVAILABLE,
            arkret_wire::ReasonCode::SERVICE_UNAVAILABLE,
            "principal registry is unreachable",
        );
    }
    if let PeerProtocolClientError::Status {
        status,
        ref problem,
    } = error
    {
        let relation = arkret_wire::coordination_relation_descriptor(
            arkret_wire::CoordinationRelation::AccountAuthorityDidInceptionPublish,
        );
        for rule in relation.error_translations {
            if rule.sub_operation == "ak.root.identity.did_operation.command.submit.v1"
                && rule.downstream_http_status == status
                && (status == 429
                    || problem
                        .as_ref()
                        .is_some_and(|problem| problem.code() == rule.downstream_error_code))
            {
                let message = format!("principal registry rejected identity creation: {error}");
                return match (rule.entry_http_status, rule.entry_error_code) {
                    (409, arkret_wire::ErrorCode::DUPLICATE_CONFLICT) => {
                        duplicate_conflict(message)
                    }
                    (429, arkret_wire::ErrorCode::RATE_LIMITED) => {
                        ArkretRouteError::rate_limited(message, 1_000)
                    }
                    _ => ArkretRouteError::coded(
                        StatusCode::SERVICE_UNAVAILABLE,
                        arkret_wire::ErrorCode::TEMPORARILY_UNAVAILABLE,
                        message,
                    ),
                };
            }
        }
    }
    ArkretRouteError::coded(
        StatusCode::SERVICE_UNAVAILABLE,
        arkret_wire::ErrorCode::TEMPORARILY_UNAVAILABLE,
        format!("principal registry rejected identity creation: {error}"),
    )
}

fn map_peer_error(error: PeerProtocolClientError) -> ArkretRouteError {
    // A failed transport has no downstream Problem to translate. Never
    // expose the internal endpoint or the HTTP client's diagnostic.
    if matches!(error, PeerProtocolClientError::Http(_)) {
        return ArkretRouteError::coded(
            StatusCode::SERVICE_UNAVAILABLE,
            arkret_wire::ReasonCode::SERVICE_UNAVAILABLE,
            "Station PCR authority is unreachable",
        );
    }
    if let PeerProtocolClientError::Status {
        status,
        problem: Some(ref problem),
    } = error
    {
        let relation = arkret_wire::coordination_relation_descriptor(
            arkret_wire::CoordinationRelation::AccountAuthorityPcrGenesisAdmission,
        );
        for rule in relation.error_translations {
            if rule.sub_operation == "ak.peer.events.command.submit.v1"
                && rule.downstream_http_status == status
                && rule.downstream_error_code == problem.code()
                && rule.downstream_reason_code.is_none_or(|reason| {
                    problem
                        .extensions
                        .get("reason_code")
                        .and_then(serde_json::Value::as_str)
                        == Some(reason)
                })
            {
                let message = format!("Station PCR genesis submission failed: {error}");
                return match (
                    rule.entry_http_status,
                    rule.entry_error_code,
                    rule.entry_reason_code,
                ) {
                    (409, code, Some(reason)) => ArkretRouteError::CodedDetailed {
                        status: StatusCode::CONFLICT,
                        code,
                        message,
                        details: vec![("reason_code", serde_json::Value::String(reason.into()))],
                    },
                    (409, arkret_wire::ErrorCode::DUPLICATE_CONFLICT, None) => {
                        duplicate_conflict(message)
                    }
                    _ => ArkretRouteError::coded(
                        StatusCode::SERVICE_UNAVAILABLE,
                        arkret_wire::ErrorCode::TEMPORARILY_UNAVAILABLE,
                        message,
                    ),
                };
            }
        }
    }
    ArkretRouteError::coded(
        StatusCode::SERVICE_UNAVAILABLE,
        arkret_wire::ErrorCode::TEMPORARILY_UNAVAILABLE,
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

fn lease_fenced(message: impl Into<String>) -> ArkretRouteError {
    super::account_handoff::identity_creation_error(
        arkret_wire::ReasonCode::IDENTITY_CREATION_LEASE_FENCED,
        message,
    )
}

fn registration_observation_stale(age: std::time::Duration) -> bool {
    age > crate::services::did_binding::HIGH_RISK_MAX_AGE.unsigned_abs()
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
    #[tokio::test]
    async fn registration_transport_failure_is_retryable_without_disclosing_the_peer() {
        use salvo::prelude::{Response, Scribe as _};
        use salvo::test::ResponseExt as _;

        for translate in [super::map_did_operation_error, super::map_peer_error] {
            let mut response = Response::new();
            translate(super::PeerProtocolClientError::Http(
                "send failed https://private.example/registry".into(),
            ))
            .render(&mut response);
            let body = response.take_string().await.unwrap();
            assert!(!body.contains("private.example"));
            let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(response.status_code.unwrap().as_u16(), 503);
            assert_eq!(problem["status"], 503);
            assert_eq!(
                problem["type"],
                "https://arkret.org/problems/temporarily_unavailable"
            );
            assert_eq!(problem["reason_code"], "service_unavailable");
            assert_eq!(problem["recovery_class"], "retry_exact_backoff");
        }
    }

    #[test]
    fn published_registration_observation_expires_only_after_the_limit() {
        let limit = crate::services::did_binding::HIGH_RISK_MAX_AGE.unsigned_abs();
        assert!(!super::registration_observation_stale(limit));
        assert!(super::registration_observation_stale(
            limit + std::time::Duration::from_nanos(1)
        ));
    }

    #[test]
    fn binding_metadata_must_match_authenticated_principal() {
        let mut receipt = coauth_storage_postgres::test_utils::account_binding_receipt(
            "did:webvh:zaccountauthority:account.example",
            arkret_identifiers::Did::new("did:webvh:zfixturereceipt:principal.example").unwrap(),
            "1-fixture",
            arkret_identifiers::Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
        );
        receipt.validate_shape().unwrap();
        receipt.principal_id =
            arkret_wire::DidCoreId::new("ak:did_core:web:unrelated.example").unwrap();
        assert!(receipt.validate_shape().is_err());
    }
}

/// The AA verifies both holder signatures before dispatching any DID operation.
/// Station admission still verifies the same originals in its PCR transaction.
fn verify_founding_generation(
    event: &arkret_wire::Event,
    anchor: &arkret_models_identity::PrincipalRegistrationAnchor,
    account: &arkret_wire::AccountId,
    at: arkret_canonical::Timestamp,
) -> arkret_wire::Result<()> {
    use arkret_wire::{
        EndpointAuthBundle, EndpointAuthorityMethod, EndpointGenerationEntry, WireError,
    };
    let invalid = || WireError::Protocol("invalid founding endpoint certificate".into());
    let p: arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizePayload =
        serde_json::from_value(serde_json::to_value(&event.payload).map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
    let cert = p.account_generation_certificate.ok_or_else(invalid)?;
    let proof = &cert.authority_proof;
    let arkret_models_identity::PrincipalRegistrationAnchor::WebvhRegistration {
        normalized_did_document,
        log_entries,
        witness_records,
        ..
    } = anchor;
    let history = arkret_identity::build_webvh_method_history_evidence(
        normalized_did_document,
        log_entries
            .iter()
            .map(serde_json::to_value)
            .collect::<Result<_, _>>()
            .map_err(|_| invalid())?,
        witness_records
            .iter()
            .map(serde_json::to_value)
            .collect::<Result<_, _>>()
            .map_err(|_| invalid())?,
    )
    .map_err(|_| invalid())?;
    let bundle = EndpointAuthBundle {
        service_resolutions: Vec::new(),
        account_id: account.clone(),
        did_webvh_control_proof: history,
        generation_entries: vec![EndpointGenerationEntry {
            certificate: cert.clone(),
            policy_updates: vec![],
        }],
        capability_certificates: vec![],
    };
    bundle.validate_shape()?;
    let device = arkret_canonical::decode_ed25519_multibase(
        p.device_public_key_did
            .as_str()
            .strip_prefix("did:key:")
            .ok_or_else(invalid)?,
    )
    .map_err(|_| invalid())?;
    let hpke =
        arkret_canonical::decode_multibase_base58btc(p.hpke_key.as_str()).map_err(|_| invalid())?;
    if p.endpoint_capability_certificate.is_some()
        || cert.account_id != *account
        || cert.device_generation != 1
        || p.authorized_device_generation != 1
        || cert.anchor_device_id != p.device_id
        || cert.anchor_signing_key.as_str() != arkret_canonical::base64url_encode(device)
        || cert.anchor_hpke_key.as_str()
            != arkret_canonical::base64url_encode(
                hpke.strip_prefix(&[0xec, 1]).ok_or_else(invalid)?,
            )
        || !cert
            .anchor_algorithms
            .iter()
            .map(String::as_str)
            .eq(p.algorithms.iter().map(|v| v.as_str()))
        || cert.issued_at != p.not_before
        || cert.issued_at > at
        || proof.method != EndpointAuthorityMethod::DidRoot
        || proof.signer_kids.len() != 1
        || proof.signatures.len() != 1
    {
        return Err(invalid());
    }
    let subject = arkret_wire::EndpointSubject::HumanDevice {
        device_id: p.device_id,
        signing_key: cert.anchor_signing_key,
        hpke_key: cert.anchor_hpke_key,
        algorithms: cert.anchor_algorithms,
    };
    let entry = arkret_wire::EndpointAuthBundleEntry {
        endpoint_bundle_ref: bundle.content_ref()?,
        bundle,
    };
    let pins = arkret_wire::EndpointAuthPins::default();
    let verifier = arkret_identity::WebvhEndpointVerifier::new(&entry, account, at, &pins)
        .map_err(|_| invalid())?;
    arkret_signatures::endpoint_auth::verify_endpoint_auth_bundle(
        &entry, account, &subject, at, &verifier,
    )?;
    Ok(())
}
