//! Canonical account-first handoff, lease, and identity-binding operations.
use arkret_models_identity::{
    ACCOUNT_HANDOFF_ALLOWED_OPERATIONS, AccountHandoffAllowedOperation, AccountHandoffBinding,
    AccountHandoffRequestBody, AccountOnboardingGoal, AccountOnboardingState,
    IdentityAbandonmentRequestBody,
};
use arkret_signatures::dpop::VerifiedDpopProof;
use coauth_data::{
    AccountHandoffAuthorizationCheckpoint, AccountHandoffGrant, IdentityAbandonmentCommit,
    IdentityAbandonmentCommitInput, NewAccountHandoffCreationAttempt, RepositoryAccess as _,
};
use jiff::SignedDuration;
use salvo::prelude::*;

use super::session_grant::map_oidc_exchange_error;
#[cfg(test)]
use super::trust_domain_for;
use super::{ArkretRouteError, DepotExt};
use crate::handlers::account::auth::DpopSessionBinding;
use crate::handlers::account::auth::oidc_bridge::{
    OidcCodeExchangeInput, authenticate_local_handoff_code, exchange_oidc_code_for_account_handoff,
};
use crate::handlers::make_clock;
use crate::services::account_handoff::{
    AuthorizationCheckpoint, CreationReservation, canonical_account_handle,
    classify_authorization_checkpoint, classify_reservation, commit_authorized_handoff,
    creation_binding, finalize_handoff_creation, indeterminate_handoff_replay,
    redacted_handoff_intent, sha256_hash,
};
pub(crate) use crate::services::account_handoff::{account_subject, random_opaque};
use crate::services::dpop::{DpopVerifier, dpop_header_from_request, dpop_htu, dpop_replay_record};

const HANDOFF_ATTEMPT_RETENTION: SignedDuration = jiff::SignedDuration::from_hours((7) * 24);

use super::canonical_response::ArkretCanonicalJson;

/// `POST /_arkret/gate/account/authentication-handoffs`.
#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(request_body = AccountHandoffRequestBody, responses((status_code = 200, description = "Accepted", body = arkret_models_identity::AccountHandoffResponseBody))))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub async fn create_account_handoff(
    req: &mut Request,
    depot: &Depot,
) -> Result<ArkretCanonicalJson, ArkretRouteError> {
    if req.headers().contains_key(http::header::AUTHORIZATION) {
        return Err(ArkretRouteError::coded(
            StatusCode::UNAUTHORIZED,
            arkret_wire::ErrorCode::UNAUTHENTICATED,
            "account handoff creation must not carry an Authorization credential",
        ));
    }
    let url_builder = depot.url_builder()?;
    let arkret_config = depot.arkret_config()?;
    let header = dpop_header_from_request(req)
        .ok_or_else(|| proof_invalid("account handoff creation requires a DPoP proof"))?;
    let clock = make_clock();
    let now = clock.now();
    let htu = dpop_htu(&url_builder.http_base(), req);
    let verified =
        DpopVerifier::verify_without_replay(&header, req.method().as_str(), &htu, now, None)
            .map_err(|_| proof_invalid("invalid account handoff DPoP"))?;
    let valid_through = crate::services::dpop::verified_proof_valid_through(&verified)
        .map_err(|_| proof_invalid("invalid proof timestamp"))?;
    let body: AccountHandoffRequestBody = req
        .parse_json()
        .await
        .map_err(|_| ArkretRouteError::BadRequest("invalid json body".to_owned()))?;
    let request_digest = body
        .canonical_request_digest()
        .map_err(|error| ArkretRouteError::BadRequest(error.to_string()))?;
    if verified.claims.ath.is_some()
        || verified.claims.canonical_request_digest.as_ref() != Some(&request_digest)
    {
        return Err(proof_invalid(
            "account handoff DPoP must bind the complete request without ath",
        ));
    }
    body.validate()
        .map_err(|_| proof_invalid("invalid account handoff parameters"))?;
    let dpop_binding = DpopSessionBinding {
        jti: verified.claims.jti,
        jkt: verified.jkt,
        public_jwk: verified.public_jwk,
        valid_through,
    };
    if body.challenge != body.nonce {
        return Err(proof_invalid(
            "account handoff challenge does not match the authorization transaction nonce",
        ));
    }

    let canonical_intent = redacted_handoff_intent(&body, &dpop_binding.jkt)?;
    let canonical_intent_digest = sha256_hash(&canonical_intent)?;
    let authorization_code_digest = sha256_hash(body.authorization_code.as_bytes())?;
    let dpop_jti_digest = sha256_hash(dpop_binding.jti.as_bytes())?;
    // Fence each HTTP attempt before either the replay lookup or the code exchange.
    // A failed business transaction must not make a used HTTP proof fresh again.
    let mut replay_repo = depot.repo().await?;
    let now = clock.now();
    crate::services::dpop::require_proof_fresh_at(valid_through, now)
        .map_err(|_| proof_invalid("account handoff proof expired during admission"))?;
    if !replay_repo
        .dpop_replay()
        .consume_jti(dpop_replay_record(&dpop_binding.jti, now))
        .await?
    {
        replay_repo.cancel().await.ok();
        return Err(proof_invalid("account handoff DPoP was already used"));
    }
    // A concurrent insert may have kept us waiting on the JTI lock.
    if crate::services::dpop::require_proof_fresh_at(valid_through, clock.now()).is_err() {
        replay_repo.cancel().await.ok();
        return Err(proof_invalid(
            "account handoff proof expired during admission",
        ));
    }
    replay_repo.save().await?;

    // The local-issuer path owns every piece of state the proof touches, so
    // it authenticates in-process and commits once; the federated path keeps
    // its durable fence around the external OIDC exchange. This is exactly
    // the `UpstreamOidcExchangeMode::LocalCoauth` condition of
    // `exchange_mode_for_issuer`; an unparseable issuer falls through to the
    // federated path, which rejects it as `proof_invalid` like before.
    if url::Url::parse(body.issuer_uri.trim())
        .is_ok_and(|issuer| issuer == url_builder.oidc_issuer())
    {
        return create_local_account_handoff(
            req,
            depot,
            &dpop_binding,
            &body,
            canonical_intent,
            canonical_intent_digest,
            authorization_code_digest,
            dpop_jti_digest,
            request_digest,
        )
        .await;
    }

    let mut reserve_repo = depot.repo().await?;
    let reservation = reserve_repo
        .account_handoff()
        .reserve_creation_attempt(NewAccountHandoffCreationAttempt {
            request_id: body.request_id.clone(),
            request_digest: request_digest.clone(),
            canonical_intent_digest: canonical_intent_digest.clone(),
            canonical_intent,
            holder_jkt: dpop_binding.jkt.clone(),
            issuer: body.issuer_uri.clone(),
            client_id: body.client_id.clone(),
            authorization_code_digest,
            dpop_jti_digest,
            retained_until: now + HANDOFF_ATTEMPT_RETENTION,
            now,
        })
        .await?;
    match classify_reservation(reservation) {
        Ok(CreationReservation::Fresh) => reserve_repo.save().await?,
        Ok(CreationReservation::Authorized(authorized)) => {
            let (attempt, checkpoint) = *authorized;
            reserve_repo.cancel().await.ok();
            return commit_authorized_handoff(
                depot.repo_factory()?,
                &depot.arkret_config()?,
                attempt,
                checkpoint,
            )
            .await
            .map(ArkretCanonicalJson);
        }
        Ok(CreationReservation::Completed(bytes)) => {
            reserve_repo.cancel().await.ok();
            return Ok(ArkretCanonicalJson(bytes));
        }
        Err(error) => {
            reserve_repo.cancel().await.ok();
            return Err(error);
        }
    }

    let proof = &body;
    let input = OidcCodeExchangeInput {
        authorization_code: proof.authorization_code.clone(),
        code_verifier: proof.code_verifier.clone(),
        redirect_uri: proof.redirect_uri.clone(),
        issuer: proof.issuer_uri.clone(),
        client_id: proof.client_id.clone(),
        state: proof.state.clone(),
        nonce: proof.nonce.clone(),
        requested_audience: Some(proof.audience_id.to_string()),
    };
    let authenticated =
        exchange_oidc_code_for_account_handoff(req, depot, dpop_binding.clone(), input)
            .await
            .map_err(|error| {
                tracing::error!(
                    error_code = error.code,
                    error_message = %error.message,
                    "OIDC exchange failed while creating an account handoff",
                );
                map_oidc_exchange_error(error)
            })?;
    if authenticated.audience != proof.audience_id.as_str() {
        return Err(ArkretRouteError::coded(
            StatusCode::BAD_REQUEST,
            arkret_wire::ReasonCode::AUDIENCE_MISMATCH,
            "authenticated handoff audience does not match the request proof",
        ));
    }
    let account_handle = canonical_account_handle(
        &authenticated.user.localpart,
        url_builder.public_hostname(),
        arkret_config.trust_domain.as_deref(),
    )?;
    let preferred_locale = authenticated.user.preferred_locale;
    let checkpoint = AccountHandoffAuthorizationCheckpoint {
        local_account_id: authenticated.user.id.to_string(),
        browser_session_id: authenticated.browser_session_id.map(|id| id.to_string()),
        audience_id: arkret_identifiers::DidCoreId::new(authenticated.audience)
            .map_err(|error| failed_precondition(error.to_string()))?,
        account_handle: account_handle.to_string(),
        preferred_locale: preferred_locale.map(|locale| locale.code().to_owned()),
    };
    let checkpoint_now = clock.now();
    let mut checkpoint_repo = depot.repo().await?;
    let checkpoint_result = {
        let mut handoff_repo = checkpoint_repo.account_handoff();
        handoff_repo
            .checkpoint_creation_authorization(
                &body.request_id,
                &canonical_intent_digest,
                &checkpoint,
                checkpoint_now,
            )
            .await?
    };
    let authorized_attempt = match classify_authorization_checkpoint(checkpoint_result) {
        Ok(AuthorizationCheckpoint::Authorized(attempt)) => {
            checkpoint_repo.save().await?;
            *attempt
        }
        Ok(AuthorizationCheckpoint::Completed(outcome)) => {
            return replay_live_handoff(
                checkpoint_repo,
                outcome,
                &body.request_id,
                &dpop_binding.jkt,
            )
            .await;
        }
        Err(error) => {
            checkpoint_repo.cancel().await.ok();
            return Err(error);
        }
    };
    commit_authorized_handoff(
        depot.repo_factory()?,
        &arkret_config,
        authorized_attempt,
        checkpoint,
    )
    .await
    .map(ArkretCanonicalJson)
}

/// A fresh DPoP proof can recover the original bytes only while the
/// original grant is still usable. Never extend its lifetime on retry.
async fn replay_live_handoff(
    mut repo: coauth_data::BoxRepository,
    bytes: Vec<u8>,
    request_id: &arkret_identifiers::RequestId,
    holder_jkt: &str,
) -> Result<ArkretCanonicalJson, ArkretRouteError> {
    let outcome: arkret_models_identity::AccountHandoffResponseBody =
        serde_json::from_slice(&bytes)?;
    let live = repo
        .account_handoff()
        .get_active_by_token(
            &outcome.account_handoff_grant,
            arkret_canonical::Timestamp::now(),
        )
        .await?;
    repo.cancel().await.ok();
    if !live.is_some_and(|grant| grant.cnf_jkt == holder_jkt && &grant.request_id == request_id) {
        return Err(ArkretRouteError::coded(
            StatusCode::UNAUTHORIZED,
            arkret_wire::ErrorCode::UNAUTHENTICATED,
            "handoff no longer live",
        ));
    }
    Ok(ArkretCanonicalJson(bytes))
}

/// Local-issuer business effects share a transaction after the HTTP JTI fence.
///
/// Unlike the federated path — which needs the durable `Reserved` fence
/// around the external OIDC token exchange — every effect of the local path
/// lives in this coauth's own persistence domain, so the attempt reservation,
/// authorization-code consumption, handoff/lease
/// creation, and the exact canonical outcome all commit — or roll back —
/// together. No outbound HTTP happens between the first write and the single
/// `save()` at the end.
#[allow(clippy::too_many_arguments)]
async fn create_local_account_handoff(
    req: &Request,
    depot: &Depot,
    dpop_binding: &DpopSessionBinding,
    body: &AccountHandoffRequestBody,
    canonical_intent: Vec<u8>,
    canonical_intent_digest: arkret_identifiers::Hash,
    authorization_code_digest: arkret_identifiers::Hash,
    dpop_jti_digest: arkret_identifiers::Hash,
    request_digest: arkret_identifiers::Hash,
) -> Result<ArkretCanonicalJson, ArkretRouteError> {
    let url_builder = depot.url_builder()?;
    let arkret_config = depot.arkret_config()?;
    let clock = make_clock();
    let now = clock.now();
    let mut repo = depot.repo().await?;
    let reservation = repo
        .account_handoff()
        .reserve_creation_attempt(NewAccountHandoffCreationAttempt {
            request_id: body.request_id.clone(),
            request_digest,
            canonical_intent_digest: canonical_intent_digest.clone(),
            canonical_intent,
            holder_jkt: dpop_binding.jkt.clone(),
            issuer: body.issuer_uri.clone(),
            client_id: body.client_id.clone(),
            authorization_code_digest,
            dpop_jti_digest,
            retained_until: now + HANDOFF_ATTEMPT_RETENTION,
            now,
        })
        .await?;
    match classify_reservation(reservation) {
        Ok(CreationReservation::Fresh) => {}
        Ok(CreationReservation::Authorized(authorized)) => {
            let (attempt, checkpoint) = *authorized;
            repo.cancel().await.ok();
            return commit_authorized_handoff(
                depot.repo_factory()?,
                &depot.arkret_config()?,
                attempt,
                checkpoint,
            )
            .await
            .map(ArkretCanonicalJson);
        }
        Ok(CreationReservation::Completed(bytes)) => {
            repo.cancel().await.ok();
            return Ok(ArkretCanonicalJson(bytes));
        }
        Err(error) => {
            repo.cancel().await.ok();
            return Err(error);
        }
    }

    let proof = body;
    let input = OidcCodeExchangeInput {
        authorization_code: proof.authorization_code.clone(),
        code_verifier: proof.code_verifier.clone(),
        redirect_uri: proof.redirect_uri.clone(),
        issuer: proof.issuer_uri.clone(),
        client_id: proof.client_id.clone(),
        state: proof.state.clone(),
        nonce: proof.nonce.clone(),
        requested_audience: Some(proof.audience_id.to_string()),
    };
    let authenticated =
        match authenticate_local_handoff_code(depot, &mut repo, &clock, &input).await {
            Ok(authenticated) => authenticated,
            Err(error) => {
                repo.cancel().await.ok();
                tracing::error!(
                    error_code = error.code,
                    error_message = %error.message,
                    "local OIDC authentication failed while creating an account handoff",
                );
                return Err(map_oidc_exchange_error(error));
            }
        };
    if authenticated.audience != proof.audience_id.as_str() {
        repo.cancel().await.ok();
        return Err(ArkretRouteError::coded(
            StatusCode::BAD_REQUEST,
            arkret_wire::ReasonCode::AUDIENCE_MISMATCH,
            "authenticated handoff audience does not match the request proof",
        ));
    }

    // Consume the authorization code in the same transaction. A concurrent
    // consumer of the same code serialized on the grant row lock taken during
    // validation and has already lost.
    repo.oauth_authorization_grant()
        .exchange(&clock, authenticated.authorization_grant)
        .await?;

    let account_handle = canonical_account_handle(
        &authenticated.user.localpart,
        url_builder.public_hostname(),
        arkret_config.trust_domain.as_deref(),
    )?;
    let checkpoint = AccountHandoffAuthorizationCheckpoint {
        local_account_id: authenticated.user.id.to_string(),
        browser_session_id: Some(authenticated.browser_session_id.to_string()),
        audience_id: arkret_identifiers::DidCoreId::new(authenticated.audience)
            .map_err(|error| failed_precondition(error.to_string()))?,
        account_handle: account_handle.to_string(),
        preferred_locale: authenticated
            .user
            .preferred_locale
            .map(|locale| locale.code().to_owned()),
    };
    let checkpoint_result = repo
        .account_handoff()
        .checkpoint_creation_authorization(
            &body.request_id,
            &canonical_intent_digest,
            &checkpoint,
            now,
        )
        .await?;
    let authorized_attempt = match classify_authorization_checkpoint(checkpoint_result) {
        Ok(AuthorizationCheckpoint::Authorized(attempt)) => *attempt,
        Ok(AuthorizationCheckpoint::Completed(outcome)) => {
            return replay_live_handoff(repo, outcome, &body.request_id, &dpop_binding.jkt).await;
        }
        Err(error) => {
            repo.cancel().await.ok();
            return Err(error);
        }
    };

    let bytes = match finalize_handoff_creation(
        &mut repo,
        &arkret_config,
        &authorized_attempt,
        &checkpoint,
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(error) => {
            repo.cancel().await.ok();
            return Err(error);
        }
    };
    repo.save().await?;

    // Replace the activity side effect the removed self-call produced on the
    // token/introspection/userinfo handlers; recorded once, after the commit.
    crate::handlers::account::extract_bound_activity_tracker(req, depot)
        .record_oauth_session(&clock, &authenticated.oauth_session)
        .await;
    Ok(ArkretCanonicalJson(bytes))
}

/// Read-only reconciliation surface for an unexpired account handoff. The
/// Account Authority reloads the durable lease/binding state on every call;
/// no client checkpoint participates in the projection. A handoff consumed by
/// its completed register command remains valid for this read-only projection
/// until its original expiry so response-loss recovery can observe `bound`.
#[cfg_attr(feature = "openapi", salvo::oapi::endpoint)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub async fn account_onboarding_state(
    req: &Request,
    depot: &Depot,
) -> Result<Json<AccountOnboardingState>, ArkretRouteError> {
    let (grant, _dpop) = authenticate_account_handoff_state(req, depot).await?;
    let observed_at = make_clock().now();
    let owning_station_id =
        crate::services::station_trust::owning_station_id_for(&depot.arkret_config()?);
    let account_subject = account_subject(&owning_station_id, grant.local_account_id)?;
    let mut repo = depot.read_repo().await?;
    let creation = repo
        .account_handoff()
        .resolve_creation(&grant, observed_at)
        .await?;
    let (resolved_grant, binding) = creation_binding(creation)?;
    if resolved_grant.id != grant.id || resolved_grant.request_id != grant.request_id {
        repo.cancel().await.ok();
        return Err(indeterminate_handoff_replay());
    }
    let goal = AccountOnboardingGoal::CompleteIdentity;
    repo.cancel().await.ok();
    let current_endpoint_auth_bundle = match &binding {
        AccountHandoffBinding::Bound { principal_id, .. } => {
            let account_id =
                arkret_wire::AccountId::new(principal_id.clone(), owning_station_id.clone());
            Some(
                super::session_grant::acquire_private_current_endpoint_auth_bundle(
                    depot,
                    &account_id,
                    observed_at,
                )
                .await?,
            )
        }
        AccountHandoffBinding::IdentityCreationActive { .. }
        | AccountHandoffBinding::IdentityCreationBusy { .. } => None,
    };
    let snapshot = AccountOnboardingState {
        handoff_request_id: grant.request_id,
        account_subject,
        observed_at,
        binding,
        goal,
        current_endpoint_auth_bundle,
    };
    snapshot.validate()?;
    let (binding_state, lease_state) = match &snapshot.binding {
        AccountHandoffBinding::IdentityCreationActive {
            identity_creation_lease,
        } => (
            "identity_creation_active",
            Some(identity_creation_lease.state.as_str()),
        ),
        AccountHandoffBinding::IdentityCreationBusy { .. } => ("identity_creation_busy", None),
        AccountHandoffBinding::Bound { .. } => ("bound", None),
    };
    tracing::info!(
        handoff_request_id = %snapshot.handoff_request_id,
        binding_state,
        lease_state,
        goal = ?snapshot.goal.kind(),
        "projected authoritative account onboarding state"
    );
    Ok(Json(snapshot))
}

/// `POST /_arkret/gate/account/identity-creations/abandon`.
#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(request_body = IdentityAbandonmentRequestBody))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub async fn abandon_identity_creation(
    req: &mut Request,
    depot: &Depot,
) -> Result<Json<arkret_models_identity::IdentityAbandonmentResponseBody>, ArkretRouteError> {
    let (grant, _dpop) = authenticate_account_handoff(
        req,
        depot,
        AccountHandoffAllowedOperation::AbandonIdentityCreation,
    )
    .await?;
    let body: IdentityAbandonmentRequestBody = req
        .parse_json()
        .await
        .map_err(|_| ArkretRouteError::BadRequest("invalid json body".to_owned()))?;
    body.validate()
        .map_err(|error| ArkretRouteError::BadRequest(error.to_string()))?;
    let request_digest = body
        .canonical_request_digest()
        .map_err(|error| ArkretRouteError::BadRequest(error.to_string()))?;
    let audience = arkret_identifiers::DidCoreId::new(grant.audience_id.clone())
        .map_err(|error| failed_precondition(error.to_string()))?;
    let mut repo = depot.repo().await?;
    let commit = repo
        .account_handoff()
        .abandon_identity_creation(IdentityAbandonmentCommitInput {
            request_id: body.request_id,
            request_digest,
            confirming_handoff_grant_id: grant.id,
            local_account_id: grant.local_account_id,
            audience_id: audience,
            holder_jkt: grant.cnf_jkt,
            lease_id: body.identity_creation_lease_handle,
            lease_fence: body.lease_fence,
            principal_id: body.principal_id,
            did_version_id: body.did_version_id,
            account_subject: account_subject(
                &crate::services::station_trust::owning_station_id_for(&depot.arkret_config()?),
                grant.local_account_id,
            )?,
        })
        .await?;
    match commit {
        IdentityAbandonmentCommit::Abandoned(outcome)
        | IdentityAbandonmentCommit::Replay(outcome) => {
            repo.save().await?;
            Ok(Json(outcome))
        }
        IdentityAbandonmentCommit::DuplicateConflict => {
            repo.cancel().await.ok();
            Err(ArkretRouteError::coded(
                StatusCode::CONFLICT,
                arkret_wire::ErrorCode::DUPLICATE_CONFLICT,
                "request_id was reused with a different abandonment intent",
            ))
        }
        IdentityAbandonmentCommit::AuthenticationRequired => {
            repo.cancel().await.ok();
            Err(proof_invalid(
                "abandonment requires a successful account authentication after identity reservation",
            ))
        }
        IdentityAbandonmentCommit::DispatchUncertain => {
            repo.cancel().await.ok();
            Err(failed_precondition(
                "PCR dispatch has no verified terminal; reconcile the exact registration before abandonment",
            ))
        }
        IdentityAbandonmentCommit::LeaseFenced => {
            repo.cancel().await.ok();
            Err(identity_creation_error(
                arkret_wire::ReasonCode::IDENTITY_CREATION_LEASE_FENCED,
                "identity-creation lease is absent, expired, held by another key, or fenced",
            ))
        }
        IdentityAbandonmentCommit::AlreadyAccepted => {
            repo.cancel().await.ok();
            Err(identity_creation_error(
                arkret_wire::ReasonCode::IDENTITY_CREATION_ALREADY_ACCEPTED,
                "the Principal Control Realm has already been accepted",
            ))
        }
        IdentityAbandonmentCommit::CheckpointMismatch => {
            repo.cancel().await.ok();
            Err(failed_precondition(
                "abandonment does not match the authenticated holder and frozen identity",
            ))
        }
    }
}

/// Re-authenticate possession of a presented handoff token without requiring
/// its mutable active/consumed row. Exact replay uses this before consulting
/// the issuer ledger; only a fresh Reserved operation subsequently loads and
/// consumes the active handoff row.
pub(crate) fn verify_account_handoff_holder_without_lookup(
    req: &Request,
    depot: &Depot,
) -> Result<(String, VerifiedDpopProof), ArkretRouteError> {
    let token = account_handoff_authorization(req)?.to_owned();
    let now = arkret_canonical::Timestamp::now();
    let dpop = dpop_header_from_request(req)
        .ok_or_else(|| proof_invalid("account handoff request requires a DPoP proof"))?;
    let htu = dpop_htu(&depot.url_builder()?.http_base(), req);
    let verification =
        DpopVerifier::verify_without_replay(&dpop, req.method().as_str(), &htu, now, Some(&token))
            .map_err(|error| {
                proof_invalid(format!("account handoff DPoP proof failed: {error}"))
            })?;
    Ok((token, verification))
}

pub(crate) async fn authenticate_account_handoff(
    req: &Request,
    depot: &Depot,
    operation: AccountHandoffAllowedOperation,
) -> Result<(AccountHandoffGrant, VerifiedDpopProof), ArkretRouteError> {
    let token = account_handoff_authorization(req)?;
    let now = arkret_canonical::Timestamp::now();
    let mut repo = depot.read_repo().await?;
    let grant = repo
        .account_handoff()
        .get_active_by_token(token, now)
        .await?
        .ok_or_else(|| {
            ArkretRouteError::coded(
                StatusCode::UNAUTHORIZED,
                arkret_wire::ErrorCode::UNAUTHENTICATED,
                "account handoff is expired, revoked, consumed, or unknown",
            )
        })?;
    enforce_handoff_operation(&grant, operation)?;
    repo.cancel().await.ok();

    let dpop = dpop_header_from_request(req)
        .ok_or_else(|| proof_invalid("account handoff request requires a DPoP proof"))?;
    let htu = dpop_htu(&depot.url_builder()?.http_base(), req);
    let verification = depot
        .dpop_verifier()?
        .verify(&dpop, req.method().as_str(), &htu, now, Some(token))
        .await
        .map_err(|error| proof_invalid(format!("account handoff DPoP proof failed: {error}")))?;
    if verification.jkt != grant.cnf_jkt {
        return Err(proof_invalid(
            "account handoff DPoP key does not match the credential cnf.jkt",
        ));
    }
    Ok((grant, verification))
}

pub(super) async fn authenticate_account_handoff_state(
    req: &Request,
    depot: &Depot,
) -> Result<(AccountHandoffGrant, VerifiedDpopProof), ArkretRouteError> {
    let token = account_handoff_authorization(req)?;
    let now = arkret_canonical::Timestamp::now();
    let mut repo = depot.read_repo().await?;
    let grant = repo
        .account_handoff()
        .get_by_token(token, now)
        .await?
        .ok_or_else(|| {
            ArkretRouteError::coded(
                StatusCode::UNAUTHORIZED,
                arkret_wire::ErrorCode::UNAUTHENTICATED,
                "account handoff is expired, revoked, or unknown",
            )
        })?;
    if grant.allowed_operations != ACCOUNT_HANDOFF_ALLOWED_OPERATIONS {
        repo.cancel().await.ok();
        return Err(ArkretRouteError::Forbidden(
            "account handoff has a non-canonical operation set".to_owned(),
        ));
    }
    repo.cancel().await.ok();

    let dpop = dpop_header_from_request(req)
        .ok_or_else(|| proof_invalid("account handoff request requires a DPoP proof"))?;
    let htu = dpop_htu(&depot.url_builder()?.http_base(), req);
    let verification = depot
        .dpop_verifier()?
        .verify(&dpop, req.method().as_str(), &htu, now, Some(token))
        .await
        .map_err(|error| proof_invalid(format!("account handoff DPoP proof failed: {error}")))?;
    if verification.jkt != grant.cnf_jkt {
        return Err(proof_invalid(
            "account handoff DPoP key does not match the credential cnf.jkt",
        ));
    }
    Ok((grant, verification))
}

pub(crate) fn enforce_handoff_operation(
    grant: &AccountHandoffGrant,
    operation: AccountHandoffAllowedOperation,
) -> Result<(), ArkretRouteError> {
    if grant.allowed_operations != ACCOUNT_HANDOFF_ALLOWED_OPERATIONS
        || !grant.allowed_operations.contains(&operation)
    {
        return Err(ArkretRouteError::Forbidden(
            "account handoff does not authorize this operation".to_owned(),
        ));
    }
    Ok(())
}

fn account_handoff_authorization(req: &Request) -> Result<&str, ArkretRouteError> {
    crate::services::dpop::dpop_authorization_token(req).ok_or_else(|| {
        ArkretRouteError::coded(
            StatusCode::UNAUTHORIZED,
            arkret_wire::ErrorCode::UNAUTHENTICATED,
            "Authorization: DPoP <account_handoff_grant> is required",
        )
    })
}

pub(super) fn proof_invalid(message: impl Into<String>) -> ArkretRouteError {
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

fn failed_precondition(message: impl Into<String>) -> ArkretRouteError {
    ArkretRouteError::coded(
        StatusCode::CONFLICT,
        arkret_wire::ErrorCode::FAILED_PRECONDITION,
        message,
    )
}

pub(super) fn identity_creation_error(
    reason_code: &'static str,
    message: impl Into<String>,
) -> ArkretRouteError {
    ArkretRouteError::CodedDetailed {
        status: StatusCode::CONFLICT,
        code: arkret_wire::ErrorCode::FAILED_PRECONDITION,
        message: message.into(),
        details: vec![("reason_code", serde_json::json!(reason_code))],
    }
}

#[cfg(test)]
mod tests;
