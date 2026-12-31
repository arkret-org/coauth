//! Account DID binding administration endpoints.

use arkret_identifiers::Did;
use coauth_admin_types::{
    AdminAccountDidBinding as AccountDidBinding,
    AdminAccountDidBindingsMeta as AccountDidBindingsMeta,
    AdminAccountDidBindingsOutcome as AccountDidBindingsOutcome, DidBindingKind,
    DidBindingResolverDescriptor, DidBindingResolverMode, DidBindingState,
    DidBindingVerificationStatus,
};
use coauth_config::ArkretConfig;
use coauth_data::{BoxRepository, RepositoryAccess, User};
use salvo::prelude::*;
use serde::Deserialize;

use crate::handlers::admin::audit_helper::GovernanceOperation;
use crate::handlers::admin::call_context::extract_call_context;
use crate::handlers::admin::parameters::extract_ulid_param;
use crate::handlers::common::DepotExt;
use crate::salvo_utils::endpoint;
use crate::services::did_resolver::DidResolverService;
use crate::{AppError, JsonResult};

#[derive(Default, Deserialize)]
#[cfg_attr(
    feature = "openapi",
    derive(schemars::JsonSchema, salvo::oapi::ToSchema)
)]
#[serde(rename = "RemoveAccountDidBindingRequestBody")]
pub struct RemoveAccountDidBindingRequestBody {
    /// Operator-supplied reason for revoking the binding.
    reason: Option<String>,

    /// Optional approval proof for destructive or high-risk removals.
    approval_proof: Option<String>,

    /// Timestamp covered by `approval_proof`.
    #[serde(default)]
    approval_approved_at: Option<arkret_canonical::Timestamp>,

    /// One-time nonce covered by `approval_proof` to prevent replay.
    #[serde(default)]
    approval_nonce: Option<String>,

    /// Whether active sessions tied to the DID should be revoked as follow-up.
    revoke_related_sessions: Option<bool>,

    /// Solved CAPTCHA token. Verified when the deployment has a CAPTCHA
    /// provider configured (`site.captcha`). Optional and ignored when
    /// no provider is configured.
    #[serde(default)]
    captcha_token: Option<String>,
}

#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.account_dids.list", skip_all)]
pub async fn list_account_dids(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<AccountDidBindingsOutcome> {
    let call_context = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext { mut repo, .. } = call_context;
    let id = extract_ulid_param(req)?;
    let arkret_config = depot.arkret_config()?;
    let did_resolver = depot.did_resolver_service()?;
    let user = repo
        .user()
        .lookup(id)
        .await?
        .ok_or_else(|| AppError::not_found(format!("Account ID {id} not found")))?;
    let data =
        binding_records_for_user(&mut repo, &user, &arkret_config, did_resolver.as_ref()).await?;
    repo.cancel().await?;

    Ok(Json(AccountDidBindingsOutcome {
        data,
        meta: did_bindings_meta(&arkret_config, did_resolver.as_ref()),
    }))
}

#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.account_dids.remove", skip_all)]
pub async fn remove_account_did(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<AccountDidBindingsOutcome> {
    let body: RemoveAccountDidBindingRequestBody =
        if req.payload().await.map_err(AppError::internal)?.is_empty() {
            RemoveAccountDidBindingRequestBody::default()
        } else {
            req.parse_json()
                .await
                .map_err(|_| AppError::bad_request("invalid DID removal body"))?
        };
    let id = extract_ulid_param(req)?;
    let did = req
        .param::<String>("did_id")
        .ok_or_else(|| AppError::bad_request("missing did"))?;
    enforce_did_binding_rate_limit(req, depot, id).await?;
    enforce_captcha(req, depot, body.captcha_token.as_deref()).await?;
    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext {
        mut repo,
        clock,
        user: admin_user,
        ..
    } = ctx;
    let arkret_config = depot.arkret_config()?;
    let did_resolver = depot.did_resolver_service()?;
    let user = repo
        .user()
        .lookup(id)
        .await?
        .ok_or_else(|| AppError::not_found(format!("Account ID {id} not found")))?;
    let mut data =
        binding_records_for_user(&mut repo, &user, &arkret_config, did_resolver.as_ref()).await?;
    let Some(binding) = data.iter_mut().find(|binding| binding.did == did) else {
        repo.cancel().await?;
        return Err(AppError::not_found("account DID binding not found"));
    };
    if binding.state == DidBindingState::Revoked {
        repo.cancel().await?;
        return Err(AppError::conflict("account DID binding is already revoked"));
    }
    let Some(admin_user) = admin_user.as_ref() else {
        repo.cancel().await?;
        return Err(AppError::forbidden(
            "account DID binding removal requires a user-bound admin token",
        ));
    };
    // High-risk: a supplied approval_proof MUST be a real detached JWS
    // bound to the admin DID over the canonical revocation transcript,
    // rather than recorded as a bare `approval_proof_present` boolean.
    let reason = body.reason.as_deref().unwrap_or_default();
    let approval_verification_method =
        crate::handlers::admin::v1::revocation_approval::verify_revocation_approval_proof(
            depot,
            &mut repo,
            &*clock,
            admin_user,
            "account_did_binding.revoke",
            &did,
            Some(&user.id.to_string()),
            reason,
            body.approval_proof.as_deref(),
            body.approval_approved_at,
            body.approval_nonce.as_deref(),
        )
        .await?;
    let core = arkret_identifiers::project_did_to_core_id(
        &Did::new(did.clone()).map_err(|_| AppError::bad_request("invalid DID"))?,
    )
    .map_err(|_| AppError::bad_request("invalid DID"))?;
    let station = crate::services::station_trust::owning_station_id_for(&arkret_config);
    repo.account_status_ledger()
        .current_for_gate(station.as_str(), &id.to_string())
        .await?;
    let user = repo
        .user()
        .lookup_for_gate(id)
        .await?
        .ok_or_else(|| AppError::not_found("account not found"))?;
    let current = repo
        .principal_did()
        .get_by_principal_id_and_audience_for_gate(core.as_str(), station.as_str())
        .await?
        .filter(|row| row.user_id == id && row.verified_did.as_str() == did)
        .ok_or_else(|| AppError::conflict("DID binding changed"))?;
    let revoked_at = clock.now();
    let mut rng = crate::handlers::account::make_rng();
    repo.principal_did()
        .remove_for_user_and_core(&user, current.principal_id.as_str())
        .await?;
    let revoke_sessions = body.revoke_related_sessions.unwrap_or(true);
    let revoked_grants = repo
        .oauth_session_grant()
        .revoke_local_account(&*clock, id)
        .await?;
    if revoke_sessions {
        repo.browser_session()
            .finish_bulk(
                &*clock,
                coauth_data::user::BrowserSessionFilter::new()
                    .for_user(&user)
                    .active_only(),
            )
            .await?;
        repo.oauth_session()
            .finish_bulk(
                &*clock,
                coauth_data::oauth::OAuthSessionFilter::new()
                    .for_user(&user)
                    .active_only(),
            )
            .await?;
    }
    crate::handlers::admin::audit_helper::record_admin_operation_signed(
        &crate::handlers::admin::audit_helper::RequestAudit::new(req, depot)?,
        &mut repo,
        &mut rng,
        &*clock,
        Some(admin_user),
        GovernanceOperation::AccountDidRevoked.into(),
        "account",
        Some(id),
        serde_json::json!({
                    "revoked_grants": revoked_grants,
                    "transition_kind": "did_binding_revoked",
                    "did": did,
                    "kind": did_binding_kind_wire(binding.kind),
                    "previous_state": did_binding_state_wire(binding.state),
                    "next_state": "revoked",
                    "reason": body.reason,
                    "approval_proof_present": body.approval_proof.as_ref().is_some_and(|value| !value.trim().is_empty()),
                    "approval_verification_method": approval_verification_method,
                    "revoke_related_sessions": revoke_sessions,
                    "revoked_by": admin_user.id,
                    "revoked_by_handle": admin_user.localpart,
        }),
    )
    .await?;
    repo.save().await?;

    binding.state = DidBindingState::Revoked;
    binding.active = false;
    binding.primary = false;
    binding.verification_status = DidBindingVerificationStatus::Rejected;
    binding.revoked_at = Some(revoked_at);

    Ok(Json(AccountDidBindingsOutcome {
        data,
        meta: did_bindings_meta(&arkret_config, did_resolver.as_ref()),
    }))
}

/// Verify the supplied CAPTCHA token, if the deployment has a CAPTCHA
/// provider configured. Returns `400` on failure so the admin / client
/// surface gets a clear signal rather than the generic 501 the
/// downstream stub returns. No-op when no provider is configured (the
/// helper itself short-circuits).
async fn enforce_captcha(
    req: &Request,
    depot: &Depot,
    captcha_token: Option<&str>,
) -> Result<(), AppError> {
    let site_config = depot.site_config().map_err(AppError::internal)?;
    if site_config.captcha.is_none() && captcha_token.is_none() {
        return Ok(());
    }
    let url_builder = depot.url_builder().map_err(AppError::internal)?;
    let http_client = depot.http_client().map_err(AppError::internal)?;
    let activity_tracker = crate::handlers::account::extract_bound_activity_tracker(req, depot);

    crate::services::captcha::verify_token(
        activity_tracker.ip(),
        &http_client,
        url_builder.public_hostname(),
        site_config.captcha.as_ref(),
        captcha_token,
    )
    .await
    .map_err(|error| {
        tracing::warn!(error = %error, "CAPTCHA verification failed on DID-binding admin write");
        AppError::bad_request(format!("captcha_failed: {error}"))
    })
}

/// Apply the DID-binding rate limit (per source IP and per target
/// account) before any expensive work runs. Surfaces a 429 with the
/// configured limiter's reason, and degrades to "no limiter
/// configured" by allowing the request.
async fn enforce_did_binding_rate_limit(
    req: &Request,
    depot: &Depot,
    account_id: ulid::Ulid,
) -> Result<(), AppError> {
    let limiter = match depot.limiter() {
        Ok(limiter) => limiter,
        Err(_) => return Ok(()),
    };
    let activity_tracker = crate::handlers::account::extract_bound_activity_tracker(req, depot);
    let requester = activity_tracker.ip().map_or(
        crate::handlers::RequesterFingerprint::EMPTY,
        crate::handlers::RequesterFingerprint::new,
    );

    limiter
        .check_did_binding(requester, account_id)
        .await
        .map_err(|error| AppError::too_many_requests(error.to_string()))
}

pub(crate) async fn primary_did_for_user(
    repo: &mut BoxRepository,
    user: &User,
    arkret_config: &ArkretConfig,
    did_resolver: &dyn DidResolverService,
) -> Result<Option<Did>, AppError> {
    let station_id = crate::services::station_trust::owning_station_id_for(arkret_config);
    match did_resolver
        .primary_did_for_user(repo, &station_id, user)
        .await
    {
        Ok(did) => Ok(Some(did)),
        Err(crate::services::session_grant::SessionGrantError::PrincipalUnknown) => Ok(None),
        Err(error) => Err(AppError::bad_request(format!(
            "principal_id_policy: {error}"
        ))),
    }
}

async fn binding_records_for_user(
    repo: &mut BoxRepository,
    user: &User,
    arkret_config: &ArkretConfig,
    did_resolver: &dyn DidResolverService,
) -> Result<Vec<AccountDidBinding>, AppError> {
    let Some(primary_did) = primary_did_for_user(repo, user, arkret_config, did_resolver).await?
    else {
        return Ok(Vec::new());
    };
    let created_at = Some(user.created_at);
    let last_verified_at = Some(user.updated_at);
    let revoked_at = user.deactivated_at;
    let active = revoked_at.is_none();
    let state = if active {
        DidBindingState::Active
    } else {
        DidBindingState::Revoked
    };
    let verification_status = if active {
        DidBindingVerificationStatus::Verified
    } else {
        DidBindingVerificationStatus::Rejected
    };
    let resolver = resolver_descriptor(arkret_config, did_resolver);

    Ok(vec![AccountDidBinding {
        id: format!("acctdid-{}", binding_slug(&user.id.to_string())),
        account_id: user.id.to_string(),
        did: primary_did.to_string(),
        kind: DidBindingKind::Primary,
        state,
        primary: true,
        active,
        verification_status,
        resolver,
        created_at,
        last_verified_at,
        last_resolver_receipt_id: Some(format!(
            "resolver-preview-{}",
            binding_slug(&user.id.to_string())
        )),
        revoked_at,
    }])
}

fn did_binding_kind_wire(kind: DidBindingKind) -> &'static str {
    match kind {
        DidBindingKind::Primary => "primary",
        DidBindingKind::Recovery => "recovery",
        DidBindingKind::Pairwise => "pairwise",
    }
}

fn did_binding_state_wire(state: DidBindingState) -> &'static str {
    match state {
        DidBindingState::PendingProof => "pending_proof",
        DidBindingState::Active => "active",
        DidBindingState::Revoked => "revoked",
        DidBindingState::Rejected => "rejected",
    }
}

fn did_bindings_meta(
    arkret_config: &ArkretConfig,
    did_resolver: &dyn DidResolverService,
) -> AccountDidBindingsMeta {
    AccountDidBindingsMeta {
        resolver: resolver_descriptor(arkret_config, did_resolver),
        supported_verification_methods: Vec::new(),
        supports_write_operations: true,
    }
}

fn resolver_descriptor(
    _arkret_config: &ArkretConfig,
    _did_resolver: &dyn DidResolverService,
) -> DidBindingResolverDescriptor {
    DidBindingResolverDescriptor {
        mode: DidBindingResolverMode::LocalBindings,
        proof_required_for_pairwise: true,
    }
}

fn binding_slug(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    out.trim_matches('-').to_owned()
}
