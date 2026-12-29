use arkret_canonical::Timestamp;
use arkret_identifiers::DidCoreId;
use arkret_models_identity::SessionGrantAdminIntrospectionStatus;
use arkret_models_kernel::session_grants::{
    SessionGrantHolderProof, SessionGrantHolderProofClaims, SessionGrantValidationInput,
    SessionGrantValidationMetadata, SessionGrantValidationResponseBody,
};
use coauth_data::user::PrincipalDidRepository as _;
use coauth_data::{BrowserSession, SessionGrant, User};
use coauth_jose::jwk::{PublicJsonWebKey, PublicJsonWebKeySet};
use coauth_jose::jwt::Jwt;
use salvo::prelude::*;

use crate::handlers::arkret::*;

fn introspection_grant_record(
    grant: &SessionGrant,
    _browser_session: Option<&BrowserSession>,
) -> Result<SessionGrantValidationMetadata, ArkretRouteError> {
    let revocation_ref = grant.browser_session_id.map_or_else(
        || {
            format!(
                "org.arkret.coauth.session_grant:{}:{}",
                grant.issuer_id, grant.grant_id
            )
        },
        |id| format!("org.arkret.coauth.browser_session:{id}"),
    );
    let record = SessionGrantValidationMetadata {
        metadata: grant.metadata.clone(),
        revoked_at: grant.revoked_at,
        revocation_ref,
    };
    record.validate().map_err(|error| {
        ArkretRouteError::Internal(Box::<dyn std::error::Error + Send + Sync>::from(format!(
            "stored session grant introspection projection is invalid: {error}"
        )))
    })?;
    Ok(record)
}

pub(crate) fn introspection_status(
    grant: &SessionGrant,
    user: Option<&User>,
    now: Timestamp,
    audience_id: Option<&str>,
    recovery_policy: Option<&coauth_config::ArkretConfig>,
) -> SessionGrantAdminIntrospectionStatus {
    if audience_id.is_some_and(|audience_id| audience_id != grant.audience_id.as_str()) {
        return SessionGrantAdminIntrospectionStatus::AudienceMismatch;
    }

    match grant.lifecycle_state {
        coauth_data::SessionGrantLifecycleState::Revoked => {
            return SessionGrantAdminIntrospectionStatus::Revoked;
        }
        coauth_data::SessionGrantLifecycleState::Superseded => {
            return SessionGrantAdminIntrospectionStatus::Superseded;
        }
        coauth_data::SessionGrantLifecycleState::Active => {}
    }

    if now < grant.metadata.not_before {
        return SessionGrantAdminIntrospectionStatus::InvalidProof;
    }
    if grant.expires_at <= now {
        return SessionGrantAdminIntrospectionStatus::Expired;
    }

    if let Some(user) = user {
        let recovery_candidate_allowed = recovery_policy.is_some_and(|policy| {
            grant.metadata.credential_class == arkret_models_identity::SessionGrantCredentialClass::RecoverySession
                && matches!(grant.metadata.holder_binding, arkret_models_identity::SessionGrantHolderBinding::RecoveryCandidateDevice { .. })
                && crate::services::account_handoff::recovery_candidate_status_allowed(
                    user.status, policy.allow_recovery_reactivation, policy.allow_restricted_recovery_candidates,
                )
                && (user.locked_at.is_none() || policy.allow_restricted_recovery_candidates)
                && (user.deactivated_at.is_none() || policy.allow_recovery_reactivation || policy.allow_restricted_recovery_candidates)
        });
        if recovery_candidate_allowed {
            return SessionGrantAdminIntrospectionStatus::Active;
        }
        if user.locked_at.is_some() {
            return SessionGrantAdminIntrospectionStatus::Locked;
        }

        if user.deactivated_at.is_some() {
            return SessionGrantAdminIntrospectionStatus::Suspended;
        }
        use arkret_models_kernel::objects::account_status::AccountStatus;
        match user.status {
            AccountStatus::Active => {}
            AccountStatus::Locked => return SessionGrantAdminIntrospectionStatus::Locked,
            AccountStatus::SoftLoggedOut => return SessionGrantAdminIntrospectionStatus::Revoked,
            AccountStatus::Suspended
            | AccountStatus::Deactivated
            | AccountStatus::ErasurePending => {
                return SessionGrantAdminIntrospectionStatus::Suspended;
            }
        }
    }

    SessionGrantAdminIntrospectionStatus::Active
}

fn verify_session_grant_introspection_proof(
    grant: &SessionGrant,
    proof: &SessionGrantHolderProof,
    now: Timestamp,
) -> SessionGrantAdminIntrospectionStatus {
    if proof.challenge.trim().is_empty() || proof.proof_jwt.trim().is_empty() {
        return SessionGrantAdminIntrospectionStatus::InvalidProof;
    }

    let Ok(jwt) = Jwt::<SessionGrantHolderProofClaims>::try_from(proof.proof_jwt.as_str()) else {
        return SessionGrantAdminIntrospectionStatus::InvalidProof;
    };
    let Ok(public_key) = serde_json::from_str::<PublicJsonWebKey>(&grant.session_public_key) else {
        return SessionGrantAdminIntrospectionStatus::InvalidProof;
    };
    let jwks = PublicJsonWebKeySet::new(vec![public_key]);
    if jwt.verify_with_jwks(&jwks).is_err() {
        return SessionGrantAdminIntrospectionStatus::InvalidProof;
    }

    if jwt
        .payload()
        .validate_binding(
            &grant.metadata.grant_ref(),
            &grant.session_grant,
            &grant.audience_id,
            &proof.challenge,
            now,
        )
        .is_err()
    {
        return SessionGrantAdminIntrospectionStatus::InvalidProof;
    }

    SessionGrantAdminIntrospectionStatus::Active
}

#[handler]
pub async fn introspect_session_grant(
    req: &mut Request,
    depot: &Depot,
    res: &mut Response,
) -> Result<(), ArkretRouteError> {
    static DURATION: std::sync::LazyLock<opentelemetry::metrics::Histogram<f64>> =
        std::sync::LazyLock::new(|| {
            crate::telemetry::METER
                .f64_histogram("coauth.introspect.duration")
                .with_unit("s")
                .build()
        });
    let start = std::time::Instant::now();
    let outcome = introspect(req, depot, res).await;
    let status = match &outcome {
        Ok(status) => format!("{status:?}"),
        Err(_) => "error".to_owned(),
    };
    DURATION.record(
        start.elapsed().as_secs_f64(),
        &[opentelemetry::KeyValue::new("status", status)],
    );
    outcome.map(|_| ())
}

async fn introspect(
    req: &mut Request,
    depot: &Depot,
    res: &mut Response,
) -> Result<SessionGrantAdminIntrospectionStatus, ArkretRouteError> {
    use arkret_signatures::internal_introspection::{Fields, sign_response, verify_request};

    use crate::services::dpop::dpop_replay_record;
    use crate::services::station_trust;
    let denied =
        || ArkretRouteError::Unauthorized("invalid internal introspection authentication".into());
    let unavailable = || {
        ArkretRouteError::coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "internal authentication unavailable",
        )
    };
    if req.uri().query().is_some() || req.headers().contains_key("content-encoding") {
        return Err(denied());
    }
    let raw = req.payload().await.map_err(|_| denied())?.clone();
    let header = |name: &'static str| {
        let mut values = req.headers().get_all(name).iter();
        let value = values
            .next()
            .and_then(|v| v.to_str().ok())
            .ok_or_else(denied)?;
        if values.next().is_some() || value.contains(',') {
            return Err(denied());
        }
        Ok(value)
    };
    let config = depot.arkret_config()?;
    let (station, audience) =
        station_internal_channel_caller(&config, request_bearer(req).ok_or_else(denied)?)
            .ok_or_else(denied)?;
    let key = station_trust::shared()
        .signing_key(&station.endpoint, &audience)
        .ok_or_else(unavailable)?;
    let fields = Fields {
        signature_input: header("signature-input")?.to_owned(),
        signature: header("signature")?.to_owned(),
        content_digest: header("content-digest")?.to_owned(),
    };
    let now = Timestamp::now();
    let nonce = verify_request(
        &fields,
        req.uri().path(),
        header("authorization")?,
        &raw,
        now.as_second(),
        &key,
    )
    .map_err(|_| denied())?;
    // A single conditional UPSERT is the durable replay fence.
    let mut replay = depot.read_repo().await?;
    let replay_id = format!("internal.introspection.v1/{audience}/{nonce}");
    let accepted = replay
        .dpop_replay()
        .consume_jti(dpop_replay_record(&replay_id, now))
        .await?;
    drop(replay);
    if !accepted {
        return Err(denied());
    }
    let caller = SessionGrantCaller::station(vec![audience.to_string()]);
    let raw_body: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|_| ArkretRouteError::BadRequest("invalid json body".into()))?;
    let body: SessionGrantValidationInput = serde_json::from_value(raw_body).map_err(|_| {
        ArkretRouteError::coded(
            StatusCode::UNPROCESSABLE_ENTITY,
            arkret_wire::ErrorCode::SCHEMA_VIOLATION,
            "invalid introspection input",
        )
    })?;
    let mut repo = depot.read_repo().await?;
    let result = inspect_input(depot, &mut repo, &caller, body).await?;
    repo.cancel().await?;
    if station_trust::shared().signing_key(&station.endpoint, &audience) != Some(key)
        || now.as_second().abs_diff(Timestamp::now().as_second()) > 30
    {
        return Err(unavailable());
    }
    let bytes = serde_json::to_vec(&result).map_err(|_| unavailable())?;
    let signing_key = crate::arkret_key_bridge::sdk_signing_key_from_seed_bytes(
        &depot
            .keyring()?
            .account_authority_seed()
            .map_err(|_| unavailable())?,
    );
    let signed = sign_response(
        &fields.signature,
        &bytes,
        Timestamp::now().as_second(),
        &signing_key,
    )
    .map_err(|_| unavailable())?;
    for (name, value) in signed.headers() {
        res.headers_mut()
            .insert(name, value.parse().map_err(|_| unavailable())?);
    }
    res.headers_mut().insert(
        "content-type",
        http::HeaderValue::from_static("application/json"),
    );
    res.headers_mut().insert(
        "cache-control",
        http::HeaderValue::from_static("no-store, no-transform"),
    );
    res.write_body(bytes).map_err(|_| unavailable())?;
    Ok(result.status)
}

fn agent_fact<T>(
    result: Result<T, crate::handlers::account::agents::AgentAuthRejection>,
) -> Result<Option<T>, ArkretRouteError> {
    match result {
        Err(crate::handlers::account::agents::AgentAuthRejection::PolicyUnavailable) => {
            Err(ArkretRouteError::Coded {
                status: http::StatusCode::SERVICE_UNAVAILABLE,
                code: "temporarily_unavailable",
                message: "agent authority evidence unavailable".into(),
            })
        }
        Err(error @ crate::handlers::account::agents::AgentAuthRejection::AuthorityRateLimited) => {
            Err(super::issue::agent_session_rejection(error))
        }
        other => Ok(other.ok()),
    }
}

#[cfg(test)]
#[test]
fn introspection_preserves_retryable_agent_authority_failure() {
    use crate::handlers::account::agents::AgentAuthRejection;
    assert!(matches!(
        agent_fact::<()>(Err(AgentAuthRejection::PolicyUnavailable)),
        Err(ArkretRouteError::Coded {
            status: http::StatusCode::SERVICE_UNAVAILABLE,
            ..
        })
    ));
    assert_eq!(
        agent_fact::<()>(Err(AgentAuthRejection::AgentDeactivated)).unwrap(),
        None
    );
}

pub(super) async fn inspect_input(
    depot: &Depot,
    repo: &mut coauth_data::BoxRepository,
    caller: &SessionGrantCaller,
    body: SessionGrantValidationInput,
) -> Result<SessionGrantValidationResponseBody, ArkretRouteError> {
    let clock = crate::handlers::make_clock();
    let arkret_config = depot.arkret_config()?;
    let http_client = depot.http_client()?;

    let issuer_id = crate::services::station_trust::owning_station_id_for(&arkret_config);
    let exact = matches!(&body, SessionGrantValidationInput::BySecret(_));
    let (grant, requested_audience, presented_proof) = match body {
        SessionGrantValidationInput::ById(body) => (
            repo.oauth_session_grant()
                .lookup_by_grant_id(&issuer_id, &body.id)
                .await?,
            body.audience_id,
            body.proof,
        ),
        SessionGrantValidationInput::BySecret(body) => (
            repo.oauth_session_grant()
                .lookup_by_secret(&issuer_id, &body.session_grant)
                .await?,
            Some(body.audience_id),
            body.proof,
        ),
    };

    let Some(grant) = grant else {
        return Ok(SessionGrantValidationResponseBody {
            active: false,
            evaluated_at: None,
            status: SessionGrantAdminIntrospectionStatus::NotFound,
            proof_required: false,
            one_time_use_consumed: false,
            grant: None,
        });
    };

    // SEC-SG-ENUM: a Station caller may only introspect grants for an
    // audience_id it is authorized for. A grant minted for any other audience_id is
    // reported as an audience_id mismatch (with no grant metadata) so a Station
    // cannot probe grants belonging to other audiences.
    if let Some(allowed) = caller.allowed_audiences.as_deref()
        && !allowed
            .iter()
            .any(|audience_id| audience_id == grant.audience_id.as_str())
    {
        return Ok(SessionGrantValidationResponseBody {
            active: false,
            evaluated_at: None,
            status: SessionGrantAdminIntrospectionStatus::AudienceMismatch,
            proof_required: false,
            one_time_use_consumed: false,
            grant: None,
        });
    }

    let browser_session = if let Some(browser_session_id) = grant.browser_session_id {
        repo.browser_session().lookup(browser_session_id).await?
    } else {
        None
    };

    let controller = grant
        .metadata
        .scope_details
        .as_ref()
        .map(|scope| &scope.controller_principal_id);
    let bound_principal = controller.unwrap_or(&grant.subject_id);
    let principal_binding = repo
        .principal_did()
        .get_by_principal_id_and_audience(bound_principal.as_str(), grant.audience_id.as_str())
        .await?;
    let binding_matches = principal_binding.as_ref().is_some_and(|binding| {
        binding.principal_id == *bound_principal
            && binding.account_id.station_id == grant.metadata.account_id.station_id
            && (controller.is_some() || binding.account_id == grant.metadata.account_id)
            && binding.user_id.to_string() == grant.local_account_id.as_str()
    });
    let user = if let Some(binding) = principal_binding.as_ref().filter(|_| binding_matches) {
        match browser_session.as_ref() {
            Some(session) if session.user.id == binding.user_id => Some(session.user.clone()),
            Some(_) => None,
            None => repo.user().lookup(binding.user_id).await?,
        }
    } else {
        None
    };
    let evaluated_at = clock.now();
    let mut status = introspection_status(
        &grant,
        user.as_ref(),
        evaluated_at,
        requested_audience.as_ref().map(DidCoreId::as_str),
        Some(&arkret_config),
    );
    if !binding_matches || user.is_none() {
        status = SessionGrantAdminIntrospectionStatus::Revoked;
    }
    let proof_required = false;
    // Without a presented proof the resource server checks the actual request
    // DPoP independently against the authenticated issuer's key binding.
    if status == SessionGrantAdminIntrospectionStatus::Active
        && let Some(proof) = presented_proof.as_ref()
    {
        status = verify_session_grant_introspection_proof(&grant, proof, evaluated_at);
    }
    let mut active = status == SessionGrantAdminIntrospectionStatus::Active;

    // The grant's authentication context (browser session) being logged out
    // MUST make the grant read inactive here, even if this grant row was not
    // individually revoked — otherwise a grant rotated out just before logout
    // could keep introspecting `active` until self-expiry. Account Authority fail
    // closed per account-lifecycle §4.1.
    if active && grant.browser_session_id.is_some() {
        let logged_out = browser_session
            .as_ref()
            .is_none_or(|session| session.finished_at.is_some());
        if logged_out {
            status = SessionGrantAdminIntrospectionStatus::Revoked;
            active = false;
        }
    }

    // Agent session use-time gate (key-management §3.6.1): a grant issued
    // from an agent key MUST fail closed once that key authorization is
    // revoked (pause / deactivate / runtime replacement supersede) — it MUST
    // NOT live out its natural TTL. Introspection is the per-request use-time
    // check, so the revocation freshness window collapses to one lookup. The
    // issuing authorization ref belongs to the immutable issuer record's
    // `scope_details`; an agent grant without it (or whose authorization row
    // is gone) fails closed too.
    if active {
        let payload = &grant.metadata;
        let is_agent_grant = payload.proof_kind
            == Some(arkret_models_identity::SessionGrantProofKind::AgentKeyProof);
        if is_agent_grant {
            use crate::handlers::account::agents::{
                current_agent_authorization, fetch_authoritative_agent_view,
                validate_authoritative_agent_session_evidence,
            };
            let mut key_alive = false;
            if let arkret_models_identity::SessionGrantHolderBinding::AgentRuntime {
                agent_id,
                agent_key_authorization_ref,
                verification_method,
            } = &payload.holder_binding
                && *agent_id == grant.subject_id
                && payload.scope_details.as_ref().is_some_and(|scope| {
                    scope.agent_key_authorization_ref.as_str()
                        == agent_key_authorization_ref.as_str()
                })
                && let Some(view) = agent_fact(
                    fetch_authoritative_agent_view(
                        &http_client,
                        &arkret_config,
                        grant.subject_id.as_str(),
                        agent_key_authorization_ref,
                    )
                    .await,
                )?
                && view.agent_account_id == payload.account_id
                && let Some(authorization) = agent_fact(current_agent_authorization(
                    &view,
                    agent_key_authorization_ref.as_str(),
                    agent_id.as_str(),
                    verification_method.as_str(),
                    clock.now(),
                ))?
            {
                key_alive = agent_fact(validate_authoritative_agent_session_evidence(
                    &authorization,
                    &view,
                    &payload.scopes,
                    &depot.encrypter()?,
                    &arkret_config,
                    clock.now(),
                ))?
                .is_some();
            }
            if !key_alive {
                status = SessionGrantAdminIntrospectionStatus::Revoked;
                active = false;
            }
        }
    }

    // Non-secret grant metadata (account / device / audience / scopes /
    // expiry / session_public_key / cnf_jkt) is returned over this authenticated
    // S2S channel so the Station can bind the request DPoP to `cnf_jkt`.
    // NotFound and AudienceMismatch withhold metadata.
    let grant_record = (status != SessionGrantAdminIntrospectionStatus::NotFound
        && status != SessionGrantAdminIntrospectionStatus::AudienceMismatch)
        .then(|| introspection_grant_record(&grant, browser_session.as_ref()))
        .transpose()?;

    // Exact issuer lookup is read-only; only the atomic refresh endpoint supersedes a predecessor.

    Ok(SessionGrantValidationResponseBody {
        active,
        evaluated_at: (active && exact).then_some(evaluated_at),
        status,
        proof_required,
        one_time_use_consumed: false,
        grant: grant_record,
    })
}
